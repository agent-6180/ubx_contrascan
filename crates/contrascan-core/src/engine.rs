//! Async TCP-connect discovery with bounded concurrency, per-destination limits,
//! a rate governor, pause/stop, and streamed identification + detection.
//!
//! Pipeline: producer (lazy target x port iteration, admission control)
//!   -> probe tasks (connect, identify, detect; bounded by semaphores)
//!   -> aggregator (counters, dedup, coalesced progress, ordered events)
//!   -> bounded event channel to the caller (backpressure propagates upstream).

use crate::contracts::*;
use crate::detectors::{self, DETECTOR_PACK};
use crate::identify::{identify, IdentifyConfig};
use crate::scope::{Authorization, ScopeError, TargetSet};
use chrono::Utc;
use std::collections::{BTreeMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, timeout, Instant};
use tokio_util::sync::CancellationToken;

const HOST_STRIPES: usize = 1024;
const PROGRESS_EVERY: Duration = Duration::from_millis(250);

/// A fully specified, validated job.
#[derive(Debug, Clone)]
pub struct JobSpec {
    pub label: Option<String>,
    pub targets: TargetSet,
    pub port_profile: String,
    pub ports: Vec<u16>,
    pub settings: ScanSettings,
    /// Threat-intel pack for tiers; None = the pack bundled with this build.
    pub intel: Option<Arc<crate::intel::IntelPack>>,
    /// Coverage caveats the front end knows and the engine cannot, such as an
    /// inside-view vantage. Recorded verbatim in the report's coverage gaps.
    pub caveats: Vec<String>,
}

impl JobSpec {
    pub fn total_probes(&self) -> u64 {
        self.targets.len() * self.ports.len() as u64
    }
}

/// Cloneable control surface for a running job.
#[derive(Clone)]
pub struct JobControl {
    cancel: CancellationToken,
    pause: Arc<watch::Sender<bool>>,
}

impl JobControl {
    pub fn pause(&self) {
        let _ = self.pause.send(true);
    }
    pub fn resume(&self) {
        let _ = self.pause.send(false);
    }
    /// Stop admitting work and cancel in-flight probes. The job then reports `stopped`.
    pub fn stop(&self) {
        self.cancel.cancel();
    }
    pub fn is_paused(&self) -> bool {
        *self.pause.borrow()
    }
    pub fn is_stopping(&self) -> bool {
        self.cancel.is_cancelled()
    }
}

pub struct JobHandle {
    pub job: JobInfo,
    pub control: JobControl,
    pub events: mpsc::Receiver<EventEnvelope>,
    pub join: JoinHandle<JobSummary>,
}

enum Internal {
    Probe(Box<ProbeResult>),
    State(JobState),
    Log(LogLevel, String),
}

struct ProbeResult {
    ip: IpAddr,
    state: Option<PortState>, // None = cancelled before completion
    observation: Option<Observation>,
}

/// Validate authorization and start a job on the current Tokio runtime.
///
/// The authorization check lives here, in the engine, so no front end can skip it.
pub fn start_job(spec: JobSpec, auth: &Authorization) -> Result<JobHandle, ScopeError> {
    let used = auth.check(&spec.targets).map_err(|uncovered| {
        let list: Vec<String> = uncovered.iter().take(8).map(|r| r.to_string()).collect();
        let more = if uncovered.len() > 8 {
            format!(" (+{} more)", uncovered.len() - 8)
        } else {
            String::new()
        };
        ScopeError::NotAuthorized(format!("targets outside the authorized scope: {}{more}", list.join(", ")))
    })?;
    if spec.ports.is_empty() {
        return Err(ScopeError::Invalid("ports".into(), "no ports selected".into()));
    }

    let job = JobInfo {
        job_id: format!("cs-{}", uuid::Uuid::new_v4().simple()),
        schema_version: SCHEMA_VERSION.to_string(),
        engine_version: ENGINE_VERSION.to_string(),
        detector_pack: DETECTOR_PACK.to_string(),
        started_at: Utc::now(),
        label: spec.label.clone(),
        targets: spec.targets.inputs.clone(),
        exclusions: spec.targets.exclusions.clone(),
        address_count: spec.targets.len(),
        port_profile: spec.port_profile.clone(),
        ports: spec.ports.clone(),
        total_probes: spec.total_probes(),
        settings: spec.settings.clone(),
        authorization: used,
        intel_pack: Some(spec.intel.clone().unwrap_or_else(crate::intel::bundled).pack_version.clone()),
        mitigation_pack: spec
            .intel
            .clone()
            .unwrap_or_else(crate::intel::bundled)
            .mitigations
            .as_ref()
            .map(|m| m.pack_version.clone()),
    };

    let (event_tx, event_rx) = mpsc::channel::<EventEnvelope>(4096);
    let (pause_tx, pause_rx) = watch::channel(false);
    let cancel = CancellationToken::new();
    let control = JobControl {
        cancel: cancel.clone(),
        pause: Arc::new(pause_tx),
    };

    let job_for_task = job.clone();
    let join = tokio::spawn(run_job(job_for_task, spec, cancel, pause_rx, event_tx));
    Ok(JobHandle {
        job,
        control,
        events: event_rx,
        join,
    })
}

struct Emitter {
    tx: mpsc::Sender<EventEnvelope>,
    seq: u64,
}

impl Emitter {
    async fn emit(&mut self, event: Event) {
        self.seq += 1;
        let env = EventEnvelope {
            schema_version: SCHEMA_VERSION.into(),
            seq: self.seq,
            at: Utc::now(),
            event,
        };
        // If the consumer went away we keep running to a clean stop; events are dropped.
        let _ = self.tx.send(env).await;
    }
}

async fn run_job(
    job: JobInfo,
    spec: JobSpec,
    cancel: CancellationToken,
    pause_rx: watch::Receiver<bool>,
    event_tx: mpsc::Sender<EventEnvelope>,
) -> JobSummary {
    let mut em = Emitter { tx: event_tx, seq: 0 };
    let job_id = job.job_id.clone();
    em.emit(Event::JobStarted { job: job.clone() }).await;
    em.emit(Event::StateChanged {
        job_id: job_id.clone(),
        state: JobState::Running,
    })
    .await;
    for note in &spec.targets.notes {
        em.emit(Event::Log {
            job_id: job_id.clone(),
            level: LogLevel::Info,
            message: note.clone(),
        })
        .await;
    }

    let started = Instant::now();
    let pack = spec.intel.clone().unwrap_or_else(crate::intel::bundled);
    let today = Utc::now().date_naive();
    let dispatched = Arc::new(AtomicU64::new(0));
    let (itx, mut irx) = mpsc::channel::<Internal>(1024);

    let producer = tokio::spawn(produce(spec.clone(), cancel.clone(), pause_rx, itx, dispatched.clone()));

    // ---- aggregator ----
    let total = spec.total_probes();
    let mut p = Progress {
        total,
        ..Default::default()
    };
    let mut responding: HashSet<IpAddr> = HashSet::new();
    let mut seen_assessments: HashSet<(String, IpAddr, u16)> = HashSet::new();
    let mut by_outcome: BTreeMap<String, u64> = BTreeMap::new();
    let (mut identified, mut unidentified, mut id_incomplete, mut open_services) = (0u64, 0u64, 0u64, 0u64);
    let mut cancelled_probes = 0u64;
    let mut last_progress = Instant::now();

    let snapshot = |p: &mut Progress, started: Instant, responding: &HashSet<IpAddr>, d: u64, cancelled: u64| {
        let el = started.elapsed();
        p.elapsed_ms = el.as_millis() as u64;
        p.rate_pps = if el.as_secs_f64() > 0.0 { d as f64 / el.as_secs_f64() } else { 0.0 };
        p.hosts_responding = responding.len() as u64;
        p.in_flight = d.saturating_sub(p.completed + cancelled);
    };

    loop {
        let msg = tokio::select! {
            m = irx.recv() => m,
            _ = tokio::time::sleep(PROGRESS_EVERY) => {
                snapshot(&mut p, started, &responding, dispatched.load(Ordering::Relaxed), cancelled_probes);
                em.emit(Event::Progress { job_id: job_id.clone(), progress: p.clone() }).await;
                last_progress = Instant::now();
                continue;
            }
        };
        let Some(msg) = msg else { break };
        match msg {
            Internal::State(s) => {
                em.emit(Event::StateChanged {
                    job_id: job_id.clone(),
                    state: s,
                })
                .await;
            }
            Internal::Log(level, message) => {
                em.emit(Event::Log {
                    job_id: job_id.clone(),
                    level,
                    message,
                })
                .await
            }
            Internal::Probe(r) => {
                let Some(state) = r.state else {
                    cancelled_probes += 1;
                    continue;
                };
                p.completed += 1;
                match state {
                    PortState::Open => {
                        p.open += 1;
                        responding.insert(r.ip);
                    }
                    PortState::Closed => {
                        p.closed += 1;
                        responding.insert(r.ip);
                    }
                    PortState::Filtered => p.filtered += 1,
                    PortState::Error => p.errors += 1,
                }
                if let Some(obs) = r.observation {
                    open_services += 1;
                    if obs.facts.contains_key("identification") {
                        id_incomplete += 1;
                    }
                    if obs.service.is_some() && obs.id_method != "port_convention" {
                        identified += 1;
                    } else {
                        unidentified += 1;
                    }
                    let mut assessments = detectors::assess(&obs);
                    assessments.extend(crate::intel::assess(&obs, &pack, today));
                    if let Some(m) = &pack.mitigations {
                        m.apply(&mut assessments);
                    }
                    em.emit(Event::Service {
                        job_id: job_id.clone(),
                        observation: obs,
                    })
                    .await;
                    for a in assessments {
                        if seen_assessments.insert(a.key()) {
                            *by_outcome.entry(format!("{:?}", a.outcome).to_lowercase()).or_default() += 1;
                            em.emit(Event::Assessment {
                                job_id: job_id.clone(),
                                assessment: a,
                            })
                            .await;
                        }
                    }
                }
            }
        }
        if last_progress.elapsed() >= PROGRESS_EVERY {
            snapshot(&mut p, started, &responding, dispatched.load(Ordering::Relaxed), cancelled_probes);
            em.emit(Event::Progress {
                job_id: job_id.clone(),
                progress: p.clone(),
            })
            .await;
            last_progress = Instant::now();
        }
    }
    let producer_error = match producer.await {
        Ok(()) => None,
        Err(e) => Some(format!("producer task failed: {e}")),
    };

    snapshot(&mut p, started, &responding, dispatched.load(Ordering::Relaxed), cancelled_probes);
    p.in_flight = 0;
    em.emit(Event::Progress {
        job_id: job_id.clone(),
        progress: p.clone(),
    })
    .await;

    let state = if producer_error.is_some() {
        JobState::Failed
    } else if cancel.is_cancelled() {
        JobState::Stopped
    } else {
        JobState::Completed
    };

    let mut gaps: Vec<String> = spec.caveats.clone();
    let not_sent = total.saturating_sub(p.completed);
    if not_sent > 0 {
        gaps.push(format!(
            "{not_sent} of {total} planned probes were not completed (job {}).",
            state.label().to_lowercase()
        ));
    }
    if p.filtered > 0 {
        gaps.push(format!(
            "{} probes timed out without a reply: these ports are unassessed, not closed.",
            p.filtered
        ));
        if cfg!(windows) && spec.settings.connect_timeout_ms < WINDOWS_MIN_CONNECT_TIMEOUT_MS {
            gaps.push(format!(
                "Connect timeout {} ms is below {} ms: on Windows, refused (closed) ports can also appear as no reply.",
                spec.settings.connect_timeout_ms, WINDOWS_MIN_CONNECT_TIMEOUT_MS
            ));
        }
    }
    if lossy_path_suspected(&p, spec.settings.concurrency) {
        gaps.push(format!(
            "Almost nothing answered ({} open of {} probes) and no port was refused at {} in flight. A NAT, VPN, \
             virtual-machine network or home gateway on this path may be dropping traffic at this rate: re-run with \
             Polite speed (or lower concurrency) and compare before treating these ports as filtered.",
            p.open, p.completed, spec.settings.concurrency
        ));
    }
    if p.errors > 0 {
        gaps.push(format!(
            "{} probes failed with local/network errors (unreachable, resource limits).",
            p.errors
        ));
    }
    if unidentified > 0 {
        gaps.push(format!(
            "{unidentified} open services were not positively identified (port convention or unknown)."
        ));
    }
    if id_incomplete > 0 {
        gaps.push(format!("{id_incomplete} open services hit the identification time budget."));
    }
    if let Some(n) = by_outcome.get("notassessed") {
        gaps.push(format!(
            "{n} identified edge products have no advisory-specific detector in {DETECTOR_PACK}."
        ));
    }
    gaps.push(
        "Not covered by this engine version: UDP (IKE/IPsec, SNMP, DNS), IPv6, hostname/SNI virtual hosts, authenticated checks."
            .to_string(),
    );

    let coverage = Coverage {
        probes_planned: total,
        probes_completed: p.completed,
        probes_not_sent: not_sent,
        filtered_or_timed_out: p.filtered,
        errors: p.errors,
        services_open: open_services,
        services_identified: identified,
        services_unidentified: unidentified,
        identification_incomplete: id_incomplete,
        assessments_by_outcome: by_outcome,
        discovery_complete: state == JobState::Completed && not_sent == 0 && id_incomplete == 0,
        gaps,
    };
    let summary = JobSummary {
        job_id: job_id.clone(),
        state,
        started_at: job.started_at,
        finished_at: Utc::now(),
        duration_ms: started.elapsed().as_millis() as u64,
        progress: p,
        coverage,
        error: producer_error,
    };
    em.emit(Event::StateChanged {
        job_id: job_id.clone(),
        state,
    })
    .await;
    em.emit(Event::JobFinished { summary: summary.clone() }).await;
    summary
}

fn stripe(ip: IpAddr) -> usize {
    let v: u32 = match ip {
        IpAddr::V4(a) => u32::from(a),
        IpAddr::V6(a) => {
            let o = a.octets();
            u32::from_be_bytes([o[12], o[13], o[14], o[15]])
        }
    };
    (v.wrapping_mul(2_654_435_761) >> 22) as usize % HOST_STRIPES
}

async fn produce(
    spec: JobSpec,
    cancel: CancellationToken,
    mut pause_rx: watch::Receiver<bool>,
    itx: mpsc::Sender<Internal>,
    dispatched: Arc<AtomicU64>,
) {
    let s = &spec.settings;
    let global = Arc::new(Semaphore::new(s.concurrency.max(1)));
    let per_host: Arc<Vec<Arc<Semaphore>>> = Arc::new(
        (0..HOST_STRIPES)
            .map(|_| Arc::new(Semaphore::new(s.per_host_concurrency.max(1))))
            .collect(),
    );
    let interval = if s.rate_limit_pps > 0 {
        Some(Duration::from_secs_f64(1.0 / s.rate_limit_pps as f64))
    } else {
        None
    };
    let mut next_slot = Instant::now();
    let connect_timeout = Duration::from_millis(s.connect_timeout_ms);
    let id_cfg = Arc::new(IdentifyConfig {
        connect_timeout,
        banner_wait: Duration::from_millis(s.banner_wait_ms),
        io_timeout: Duration::from_millis((s.banner_wait_ms * 2).max(1500)),
        total: Duration::from_millis(s.identify_timeout_ms),
        intel: Some(spec.intel.clone().unwrap_or_else(crate::intel::bundled)),
    });
    let identify_services = s.identify_services;

    // Port-major order spreads consecutive probes across hosts.
    'outer: for &port in &spec.ports {
        for ip4 in spec.targets.iter() {
            // Pause gate: no new admissions while paused.
            if *pause_rx.borrow() {
                let _ = itx.send(Internal::State(JobState::Paused)).await;
                while *pause_rx.borrow() {
                    tokio::select! {
                        r = pause_rx.changed() => if r.is_err() { break },
                        _ = cancel.cancelled() => break,
                    }
                }
                if !cancel.is_cancelled() {
                    let _ = itx.send(Internal::State(JobState::Running)).await;
                }
            }
            if cancel.is_cancelled() {
                break 'outer;
            }
            if let Some(iv) = interval {
                let now = Instant::now();
                if next_slot > now + Duration::from_millis(2) {
                    tokio::select! {
                        _ = sleep_until(next_slot) => {},
                        _ = cancel.cancelled() => break 'outer,
                    }
                }
                next_slot = next_slot.max(now) + iv;
            }
            let ip = IpAddr::V4(ip4);
            let g = tokio::select! {
                p = global.clone().acquire_owned() => p.expect("semaphore"),
                _ = cancel.cancelled() => break 'outer,
            };
            let h = tokio::select! {
                p = per_host[stripe(ip)].clone().acquire_owned() => p.expect("semaphore"),
                _ = cancel.cancelled() => break 'outer,
            };
            dispatched.fetch_add(1, Ordering::Relaxed);
            let itx = itx.clone();
            let cancel = cancel.clone();
            let id_cfg = id_cfg.clone();
            tokio::spawn(async move {
                let _permits = (g, h);
                let r = probe(ip, port, connect_timeout, identify_services, &id_cfg, &cancel).await;
                let _ = itx.send(Internal::Probe(Box::new(r))).await;
            });
        }
    }
    if cancel.is_cancelled() {
        let _ = itx.send(Internal::State(JobState::Stopping)).await;
        let _ = itx
            .send(Internal::Log(
                LogLevel::Info,
                "stop requested: admission halted, cancelling in-flight probes".into(),
            ))
            .await;
    }
    // Dropping our sender lets the aggregator finish once in-flight tasks report.
}

async fn probe(
    ip: IpAddr,
    port: u16,
    connect_timeout: Duration,
    identify_services: bool,
    id_cfg: &IdentifyConfig,
    cancel: &CancellationToken,
) -> ProbeResult {
    let addr = SocketAddr::new(ip, port);
    let t0 = Instant::now();
    let res = tokio::select! {
        r = timeout(connect_timeout, TcpStream::connect(addr)) => r,
        _ = cancel.cancelled() => return ProbeResult { ip, state: None, observation: None },
    };
    let rtt_ms = t0.elapsed().as_secs_f32() * 1000.0;
    match res {
        Err(_) => ProbeResult {
            ip,
            state: Some(PortState::Filtered),
            observation: None,
        },
        Ok(Err(e)) => {
            let state = match e.kind() {
                ErrorKind::ConnectionRefused => PortState::Closed,
                ErrorKind::TimedOut => PortState::Filtered,
                _ => PortState::Error,
            };
            ProbeResult {
                ip,
                state: Some(state),
                observation: None,
            }
        }
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            let obs = if identify_services {
                tokio::select! {
                    o = identify(ip, port, rtt_ms, stream, id_cfg) => o,
                    _ = cancel.cancelled() => {
                        let mut o = minimal_observation(ip, port, rtt_ms);
                        o.facts.insert("identification".into(), "incomplete: job stopped".into());
                        o
                    }
                }
            } else {
                drop(stream);
                let mut o = minimal_observation(ip, port, rtt_ms);
                if let Some(s) = crate::identify::service_by_port(port) {
                    o.service = Some(s.into());
                    o.id_method = "port_convention".into();
                    o.id_confidence = Confidence::Low;
                }
                o
            };
            ProbeResult {
                ip,
                state: Some(PortState::Open),
                observation: Some(obs),
            }
        }
    }
}

fn minimal_observation(ip: IpAddr, port: u16, rtt_ms: f32) -> Observation {
    Observation {
        ip,
        port,
        transport: "tcp".into(),
        rtt_ms,
        service: None,
        product: None,
        version: None,
        id_confidence: Confidence::Unknown,
        id_method: "none".into(),
        banner: None,
        tls: None,
        http: None,
        facts: BTreeMap::new(),
        observed_at: Utc::now(),
    }
}

/// Heuristic for a lossy local path: a large, high-concurrency job where essentially nothing replied and nothing
/// was refused. Seen on QEMU user-mode NAT and residential gateways; a dropping firewall alone still lets the open
/// ports through, so the open ratio is the tell. It only adds a coverage note; results are left as observed.
pub fn lossy_path_suspected(p: &Progress, concurrency: usize) -> bool {
    p.completed >= 20_000 && p.closed == 0 && p.open * 2_000 < p.completed && concurrency >= 512
}
