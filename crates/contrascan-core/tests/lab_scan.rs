//! End-to-end: real sockets against the local fixture lab (127.0.0.1 only).

use contrascan_core::export::{write_dir, write_zip, ReportBuilder};
use contrascan_core::lab;
use contrascan_core::*;
use std::time::Duration;

fn spec_for(lab: &lab::Lab, settings: ScanSettings) -> JobSpec {
    JobSpec {
        label: Some("lab".into()),
        targets: TargetSet::parse(lab.target(), "", 16).unwrap(),
        port_profile: "lab".into(),
        ports: lab.ports(),
        settings,
        intel: None,
        caveats: Vec::new(),
    }
}

fn fast() -> ScanSettings {
    ScanSettings {
        // Must exceed Windows' RST retry window (~2 s) to observe the closed port.
        connect_timeout_ms: 3000,
        banner_wait_ms: 600,
        identify_timeout_ms: 5000,
        rate_limit_pps: 0,
        ..SpeedProfile::Fast.settings()
    }
}

async fn run_to_end(mut h: JobHandle) -> (ReportBuilder, Vec<EventEnvelope>) {
    let mut rb = ReportBuilder::default();
    let mut all = Vec::new();
    while let Some(ev) = h.events.recv().await {
        rb.apply(&ev);
        all.push(ev);
    }
    let _ = h.join.await;
    (rb, all)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lab_scan_identifies_and_classifies() {
    let lab = lab::start().await.unwrap();
    let h = start_job(spec_for(&lab, fast()), &Authorization::new(true)).unwrap();
    let (rb, events) = tokio::time::timeout(Duration::from_secs(60), run_to_end(h))
        .await
        .expect("scan finished");
    let r = rb.report().unwrap();
    let s = r.summary.as_ref().unwrap();

    assert_eq!(s.state, JobState::Completed);
    assert_eq!(s.progress.completed, lab.ports().len() as u64);
    assert_eq!(s.progress.open, lab.services.len() as u64);
    assert_eq!(s.progress.closed, 1, "the dropped listener must be reported closed");
    assert!(s.coverage.discovery_complete, "gaps: {:?}", s.coverage.gaps);

    let svc = |name: &str| {
        let port = lab.port_of(name).unwrap();
        r.services
            .iter()
            .find(|o| o.port == port)
            .unwrap_or_else(|| panic!("{name} not found"))
    };
    let has = |name: &str, check: &str, outcome: Outcome| {
        let port = lab.port_of(name).unwrap();
        r.assessments
            .iter()
            .any(|a| a.port == port && a.check_id == check && a.outcome == outcome)
    };

    let ssh = svc("ssh-regresshion-range");
    assert_eq!(ssh.service.as_deref(), Some("ssh"));
    assert_eq!(ssh.version.as_deref(), Some("9.6p1"));
    assert!(has(
        "ssh-regresshion-range",
        "UBX-PA-OPENSSH-REGRESSHION",
        Outcome::PotentiallyAffected
    ));
    let patched_port = lab.port_of("ssh-patched").unwrap();
    assert!(!r
        .assessments
        .iter()
        .any(|a| a.port == patched_port && a.check_id == "UBX-PA-OPENSSH-REGRESSHION"));

    assert_eq!(
        svc("redis-no-auth").facts.get("redis_auth").map(String::as_str),
        Some("not_required")
    );
    assert!(has("redis-no-auth", "UBX-VER-REDIS-NOAUTH", Outcome::VerifiedFinding));
    assert!(has(
        "redis-auth-required",
        "UBX-VER-REDIS-NOAUTH",
        Outcome::NoFindingForCompletedChecks
    ));
    assert!(has("redis-no-auth", "UBX-EXP-DATASTORE", Outcome::ExposedService));

    let web = svc("http-nginx");
    assert_eq!(web.service.as_deref(), Some("http"));
    assert_eq!(web.product.as_deref(), Some("nginx"));
    assert_eq!(web.version.as_deref(), Some("1.24.0"));

    let tls = svc("https-expired-selfsigned");
    assert_eq!(tls.service.as_deref(), Some("https"), "tls fallback on a non-standard port");
    let t = tls.tls.as_ref().unwrap();
    assert!(t.expired && t.self_signed);
    assert!(has("https-expired-selfsigned", "UBX-VER-TLS-EXPIRED", Outcome::VerifiedFinding));

    assert!(has("http-edge-login", "UBX-GAP-EDGE-ADVISORIES", Outcome::NotAssessed));

    // Intel: this week's IIS / Exchange issues, over real sockets.
    let iis = svc("https-iis-aspnet");
    assert_eq!(
        iis.tls.as_ref().and_then(|t| t.alpn.as_deref()),
        Some("h2"),
        "ALPN probe must record HTTP/2"
    );
    for id in ["UBX-INTEL-NEMESIIS", "UBX-INTEL-IIS-FORMS-BYPASS", "UBX-INTEL-IIS2BLEED"] {
        assert!(has("https-iis-aspnet", id, Outcome::PotentiallyAffected), "{id}");
    }
    assert!(has("http-exchange-owa", "UBX-INTEL-EXCHANGE-OWA-XSS", Outcome::PotentiallyAffected));
    // Fingerprint probes (signed pack data): Exchange build + server name from EWS,
    // version label, end of support, ECP blocked.
    let ex = svc("http-exchange-owa");
    assert_eq!(ex.product.as_deref(), Some("Microsoft Exchange"));
    assert_eq!(ex.version.as_deref(), Some("15.1.2507.39"));
    assert_eq!(ex.facts.get("fp_exchange_server").map(String::as_str), Some("LAB-EXCH01"));
    assert_eq!(ex.facts.get("fp_owa_logon_status").map(String::as_str), Some("200"));
    assert_eq!(ex.facts.get("fp_owa_static_build").map(String::as_str), Some("15.1.2507"));
    assert!(ex.facts.get("version_label").unwrap().starts_with("Exchange 2016 CU23 (behind"));
    assert!(has("http-exchange-owa", "UBX-INTEL-EXCHANGE-EOS", Outcome::VerifiedFinding));
    assert!(has("http-exchange-owa", "UBX-INTEL-EXCHANGE-ECP-EXPOSED", Outcome::NotApplicable));
    let ns = svc("http-netscaler-gateway");
    assert_eq!(ns.facts.get("fp_netscaler_build_date").map(String::as_str), Some("2026-06-01"));
    assert!(has(
        "http-netscaler-gateway",
        "UBX-INTEL-NETSCALER-2026-RCE",
        Outcome::PotentiallyAffected
    ));
    assert!(!r
        .assessments
        .iter()
        .any(|a| a.check_id == "UBX-INTEL-NETSCALER-MGMT-EXPOSED" && a.port == ns.port));
    let jw = svc("http-juniper-jweb");
    assert_eq!(jw.product.as_deref(), Some("Juniper J-Web (Junos / SRX)"));
    assert!(has("http-juniper-jweb", "UBX-INTEL-JWEB-EXPOSED", Outcome::VerifiedFinding));
    assert!(has("http-exchange-owa", "UBX-INTEL-IIS2BLEED", Outcome::NotApplicable));
    assert!(r.job.intel_pack.is_some());
    let text = contrascan_core::export::summary_text(&r);
    assert!(text.contains("HOT RIGHT NOW"), "summary must lead with the hot list");
    assert!(
        text.contains(&contrascan_core::intel::bundled().cta.button),
        "summary carries the call to action"
    );
    assert_eq!(svc("telnet").service.as_deref(), Some("telnet"));
    assert!(has("telnet", "UBX-EXP-TELNET", Outcome::ExposedService));

    // Event stream is ordered and framed.
    assert!(matches!(events.first().unwrap().event, Event::JobStarted { .. }));
    assert!(matches!(events.last().unwrap().event, Event::JobFinished { .. }));
    assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));

    // Exports.
    let dir = tempfile::tempdir().unwrap();
    let files = write_dir(dir.path(), &r, None).unwrap();
    assert_eq!(files.len(), 5, "report, two CSVs, summary and the fix plan");
    assert!(dir.path().join("fix-plan.md").is_file());
    let back: JobReport = serde_json::from_str(&std::fs::read_to_string(dir.path().join("report.json")).unwrap()).unwrap();
    assert_eq!(back, r, "report.json must round-trip exactly");
    let zip_path = dir.path().join("out.zip");
    assert!(write_zip(&zip_path, &r).unwrap() > 0);
}

/// Loopback listeners that accept and never answer: probes hang in identification.
async fn tarpits(n: usize) -> (Vec<u16>, Vec<tokio::task::JoinHandle<()>>) {
    let mut ports = Vec::new();
    let mut tasks = Vec::new();
    for _ in 0..n {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(l.local_addr().unwrap().port());
        tasks.push(tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = l.accept().await {
                held.push(s); // keep open, say nothing
            }
        }));
    }
    (ports, tasks)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_halts_admission_and_reports_stopped() {
    let (ports, tasks) = tarpits(24).await;
    let settings = ScanSettings {
        concurrency: 4,
        per_host_concurrency: 4,
        rate_limit_pps: 0,
        banner_wait_ms: 30_000,
        identify_timeout_ms: 60_000,
        ..fast()
    };
    let spec = JobSpec {
        label: None,
        targets: TargetSet::parse("127.0.0.1", "", 4).unwrap(),
        port_profile: "custom".into(),
        ports,
        settings,
        intel: None,
        caveats: Vec::new(),
    };
    let total = spec.total_probes();
    let h = start_job(spec, &Authorization::new(true)).unwrap();
    let control = h.control.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        control.stop();
    });
    let t0 = std::time::Instant::now();
    let (rb, _) = tokio::time::timeout(Duration::from_secs(10), run_to_end(h))
        .await
        .expect("stop must end the job promptly");
    let s = rb.summary.clone().unwrap();
    assert_eq!(s.state, JobState::Stopped);
    assert!(t0.elapsed() < Duration::from_secs(5), "took {:?}", t0.elapsed());
    assert!(s.progress.completed < total);
    assert!(!s.coverage.discovery_complete);
    assert!(s.coverage.gaps.iter().any(|g| g.contains("not completed")));
    // Services caught mid-identification are kept and marked incomplete, not dropped.
    assert!(rb
        .services
        .iter()
        .all(|o| o.facts.get("identification").map(|v| v.contains("stopped")).unwrap_or(false)));
    for t in tasks {
        t.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pause_blocks_new_probes_until_resume() {
    let lab = lab::start().await.unwrap();
    let settings = ScanSettings {
        concurrency: 1,
        per_host_concurrency: 1,
        ..fast()
    };
    let h = start_job(spec_for(&lab, settings), &Authorization::new(true)).unwrap();
    let control = h.control.clone();
    control.pause();
    let mut events = h.events;
    let total = lab.ports().len() as u64;
    // Wait for the engine to acknowledge the pause.
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("paused event")
            .expect("open");
        if matches!(
            ev.event,
            Event::StateChanged {
                state: JobState::Paused,
                ..
            }
        ) {
            break;
        }
    }
    // After the acknowledgement, admitted work (completed + in flight) must not grow.
    let mut first: Option<u64> = None;
    let mut last = 0u64;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, events.recv()).await {
        if let Event::Progress { progress, .. } = ev.event {
            let admitted = progress.completed + progress.in_flight;
            first.get_or_insert(admitted);
            last = admitted;
            assert!(progress.completed < total, "job ran to completion while paused");
        }
    }
    let first = first.expect("progress heartbeats continue while paused");
    assert_eq!(first, last, "probes were admitted while paused");
    control.resume();
    let mut final_state = None;
    while let Some(ev) = events.recv().await {
        if let Event::JobFinished { summary } = ev.event {
            final_state = Some(summary.state);
        }
    }
    assert_eq!(final_state, Some(JobState::Completed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmation_made_from_one_scan_applies_to_the_next_scan_of_the_same_endpoint() {
    let lab = lab::start().await.unwrap();
    let (rb, _) = tokio::time::timeout(
        Duration::from_secs(60),
        run_to_end(start_job(spec_for(&lab, fast()), &Authorization::new(true)).unwrap()),
    )
    .await
    .expect("first scan finished");
    let first = rb.report().unwrap();
    let port = lab.port_of("ssh-regresshion-range").unwrap();
    let row = first
        .assessments
        .iter()
        .find(|a| a.port == port && a.check_id == "UBX-PA-OPENSSH-REGRESSHION")
        .expect("the banner is in the regreSSHion range")
        .clone();
    assert!(first.confirmations.is_empty());
    let open_before = first.serious_open_findings();
    assert!(open_before >= 1);

    let c = confirm::confirm(
        &row,
        &first.services,
        "tester",
        "distribution package carries the backported fix",
        chrono::Utc::now(),
    )
    .unwrap();
    assert_eq!(c.observed, "OpenSSH 9.6p1");

    // The front ends hand the stored confirmations to the builder before the job starts.
    let mut h = start_job(spec_for(&lab, fast()), &Authorization::new(true)).unwrap();
    let mut rb = ReportBuilder {
        confirmations: vec![c],
        ..Default::default()
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(ev) = h.events.recv().await {
            rb.apply(&ev);
        }
        let _ = h.join.await;
    })
    .await
    .expect("second scan finished");
    let second = rb.report().unwrap();
    assert_ne!(second.job.job_id, first.job.job_id);
    let again = second
        .assessments
        .iter()
        .find(|a| a.port == port && a.check_id == "UBX-PA-OPENSSH-REGRESSHION")
        .expect("the scan still sees it: nothing on the wire changed");
    assert_eq!(again.outcome, Outcome::PotentiallyAffected);
    assert!(second.confirmed_fixed(again), "{:?}", second.confirmations);
    assert_eq!(second.serious_open_findings(), open_before - 1);
    assert_eq!(second.confirmations.len(), 1);
}
