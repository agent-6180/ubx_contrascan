//! Versioned data contracts shared by the engine, CLI (NDJSON), GUI and exports.
//!
//! Compatibility rule (docs/DATA_CONTRACTS.md): additive fields bump the minor
//! version; renamed or re-meaning fields bump the major version. Large counters
//! are serialized as decimal strings so JavaScript dashboards keep full precision.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Schema version for every event and report produced by this engine.
pub const SCHEMA_VERSION: &str = "1.2";
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Serialize u64 counters as decimal strings, accept either form on input.
pub mod u64_str {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Either {
            S(String),
            N(u64),
        }
        match Either::deserialize(d)? {
            Either::S(s) => s.parse().map_err(de::Error::custom),
            Either::N(n) => Ok(n),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Ready,
    Running,
    Paused,
    Stopping,
    Stopped,
    Completed,
    Failed,
}

impl JobState {
    pub fn is_terminal(self) -> bool {
        matches!(self, JobState::Stopped | JobState::Completed | JobState::Failed)
    }
    pub fn label(self) -> &'static str {
        match self {
            JobState::Ready => "Ready",
            JobState::Running => "Running",
            JobState::Paused => "Paused",
            JobState::Stopping => "Stopping",
            JobState::Stopped => "Stopped",
            JobState::Completed => "Completed",
            JobState::Failed => "Failed",
        }
    }
}

/// Result of a single TCP connect probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    /// Handshake completed.
    Open,
    /// RST received. The host is reachable, the port is not listening.
    Closed,
    /// No answer before the deadline. Not evidence of anything; a coverage gap.
    Filtered,
    /// Local or network error (unreachable, socket exhaustion...).
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

/// Assessment outcomes, exactly as defined in docs/DATA_CONTRACTS.md section 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    VerifiedFinding,
    PotentiallyAffected,
    ExposedService,
    NoFindingForCompletedChecks,
    Inconclusive,
    NotApplicable,
    NotAssessed,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::VerifiedFinding => "Verified finding",
            Outcome::PotentiallyAffected => "Potentially affected",
            Outcome::ExposedService => "Exposed service",
            Outcome::NoFindingForCompletedChecks => "No finding (completed checks)",
            Outcome::Inconclusive => "Inconclusive",
            Outcome::NotApplicable => "Not applicable",
            Outcome::NotAssessed => "Not assessed",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TlsInfo {
    pub protocol_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub sans: Vec<String>,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub self_signed: bool,
    pub expired: bool,
    pub days_to_expiry: Option<i64>,
    /// Set when the handshake succeeded but the certificate could not be parsed.
    pub parse_error: Option<String>,
    /// Protocol chosen when we offered h2 and http/1.1 via ALPN (None = no ALPN agreed). Schema 1.1.
    #[serde(default)]
    pub alpn: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HttpInfo {
    pub status_line: Option<String>,
    pub server: Option<String>,
    pub location: Option<String>,
    /// Selected response headers useful for product identification (bounded).
    pub headers: Vec<(String, String)>,
}

/// An open TCP service and what was learned about it. Remote-controlled text
/// (banner, headers, certificate fields) is sanitized and truncated, and must be
/// rendered as inert text.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Observation {
    pub ip: IpAddr,
    pub port: u16,
    pub transport: String,
    pub rtt_ms: f32,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub id_confidence: Confidence,
    /// How identification was made: banner, http_probe, tls_handshake, port_convention...
    pub id_method: String,
    pub banner: Option<String>,
    pub tls: Option<TlsInfo>,
    pub http: Option<HttpInfo>,
    /// Extra protocol facts (e.g. redis_auth = "not_required").
    pub facts: BTreeMap<String, String>,
    pub observed_at: DateTime<Utc>,
}

impl Observation {
    pub fn target(&self) -> String {
        format!("{}:{}", self.ip, self.port)
    }
}

/// Threat tier from the intel pack (docs/INTEL.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Curated: being attacked now, fix first.
    Hot,
    /// On CISA KEV within the pack's hot window (default 180 days).
    Exploited,
    /// On CISA KEV, older than the window: still risky if unpatched.
    PreviouslyExploited,
    /// Not (yet) known exploited, but probed or trivially weaponizable.
    Risky,
}

impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Tier::Hot => "HOT",
            Tier::Exploited => "EXPLOITED",
            Tier::PreviouslyExploited => "PREV. EXPLOITED",
            Tier::Risky => "RISKY",
        }
    }
}

/// Threat-intel context attached to an assessment. Schema 1.1.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IntelTag {
    pub tier: Tier,
    pub exploited_in_wild: bool,
    pub kev_date_added: Option<String>,
    pub kev_due_date: Option<String>,
    pub ransomware_use: bool,
    pub pack_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Assessment {
    pub check_id: String,
    pub detector_version: String,
    pub ip: IpAddr,
    pub port: u16,
    pub outcome: Outcome,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    /// What was actually observed. Inert text.
    pub evidence: String,
    /// What this result does NOT establish.
    pub limitations: String,
    pub cves: Vec<String>,
    pub references: Vec<String>,
    pub remediation: String,
    pub observed_at: DateTime<Utc>,
    /// Present when the result comes from (or is enriched by) the intel pack. Schema 1.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel: Option<IntelTag>,
}

impl Assessment {
    pub fn target(&self) -> String {
        format!("{}:{}", self.ip, self.port)
    }
    /// Stable identity for deduplication: same check on the same endpoint.
    pub fn key(&self) -> (String, IpAddr, u16) {
        (self.check_id.clone(), self.ip, self.port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeedProfile {
    /// High concurrency for well-provisioned WAN paths. Still bounded.
    Fast,
    /// Low concurrency and longer deadlines for slow links, VPNs and fragile devices.
    Polite,
}

impl SpeedProfile {
    pub fn label(self) -> &'static str {
        match self {
            SpeedProfile::Fast => "Fast (high concurrency)",
            SpeedProfile::Polite => "Polite (slow links / fragile devices)",
        }
    }
    pub fn settings(self) -> ScanSettings {
        match self {
            SpeedProfile::Fast => ScanSettings {
                profile: self,
                concurrency: 1024,
                per_host_concurrency: 32,
                rate_limit_pps: 5000,
                // Windows retries the SYN after a RST, so "connection refused"
                // surfaces after ~2 s even on loopback (observed in CI on
                // windows-latest). Shorter deadlines report closed ports as
                // "no reply". Concurrency absorbs the longer deadline.
                connect_timeout_ms: if cfg!(windows) { WINDOWS_MIN_CONNECT_TIMEOUT_MS } else { 1200 },
                identify_timeout_ms: 4000,
                banner_wait_ms: 900,
                identify_services: true,
            },
            SpeedProfile::Polite => ScanSettings {
                profile: self,
                concurrency: 64,
                per_host_concurrency: 4,
                rate_limit_pps: 200,
                connect_timeout_ms: 3000,
                identify_timeout_ms: 8000,
                banner_wait_ms: 2000,
                identify_services: true,
            },
        }
    }
}

/// Minimum connect deadline on Windows that still distinguishes closed from filtered.
pub const WINDOWS_MIN_CONNECT_TIMEOUT_MS: u64 = 2500;

/// Tunables for one job. All limits are enforced by the engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScanSettings {
    pub profile: SpeedProfile,
    /// Max simultaneous probes across the whole job.
    pub concurrency: usize,
    /// Max simultaneous probes to one destination address.
    pub per_host_concurrency: usize,
    /// New connection attempts per second (0 = unlimited; not recommended).
    pub rate_limit_pps: u32,
    pub connect_timeout_ms: u64,
    /// Total budget for identifying one open service (all follow-up connections).
    pub identify_timeout_ms: u64,
    /// How long to wait for a server-first banner before sending a probe.
    pub banner_wait_ms: u64,
    pub identify_services: bool,
}

impl Default for ScanSettings {
    fn default() -> Self {
        SpeedProfile::Fast.settings()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JobInfo {
    pub job_id: String,
    pub schema_version: String,
    pub engine_version: String,
    pub detector_pack: String,
    pub started_at: DateTime<Utc>,
    pub label: Option<String>,
    pub targets: Vec<String>,
    pub exclusions: Vec<String>,
    #[serde(with = "u64_str")]
    pub address_count: u64,
    pub port_profile: String,
    pub ports: Vec<u16>,
    #[serde(with = "u64_str")]
    pub total_probes: u64,
    pub settings: ScanSettings,
    /// Where the authorization for each target range came from.
    pub authorization: Vec<String>,
    /// Intel pack version used for threat tiers. Schema 1.1.
    #[serde(default)]
    pub intel_pack: Option<String>,
    /// Mitigation pack version the remediation text came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitigation_pack: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Progress {
    #[serde(with = "u64_str")]
    pub completed: u64,
    #[serde(with = "u64_str")]
    pub total: u64,
    #[serde(with = "u64_str")]
    pub open: u64,
    #[serde(with = "u64_str")]
    pub closed: u64,
    #[serde(with = "u64_str")]
    pub filtered: u64,
    #[serde(with = "u64_str")]
    pub errors: u64,
    pub hosts_responding: u64,
    /// Measured connection attempts per second since start.
    pub rate_pps: f64,
    pub elapsed_ms: u64,
    pub in_flight: u64,
}

impl Progress {
    pub fn percent(&self) -> f32 {
        if self.total == 0 {
            100.0
        } else {
            (self.completed as f64 / self.total as f64 * 100.0) as f32
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Coverage {
    #[serde(with = "u64_str")]
    pub probes_planned: u64,
    #[serde(with = "u64_str")]
    pub probes_completed: u64,
    #[serde(with = "u64_str")]
    pub probes_not_sent: u64,
    #[serde(with = "u64_str")]
    pub filtered_or_timed_out: u64,
    #[serde(with = "u64_str")]
    pub errors: u64,
    pub services_open: u64,
    pub services_identified: u64,
    pub services_unidentified: u64,
    pub identification_incomplete: u64,
    pub assessments_by_outcome: BTreeMap<String, u64>,
    /// True only when every planned probe ran and every open service finished identification.
    pub discovery_complete: bool,
    pub gaps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JobSummary {
    pub job_id: String,
    pub state: JobState,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub progress: Progress,
    pub coverage: Coverage,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

/// Engine event stream. In CLI `--json` mode each event is one NDJSON line.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    JobStarted { job: JobInfo },
    StateChanged { job_id: String, state: JobState },
    Progress { job_id: String, progress: Progress },
    Service { job_id: String, observation: Observation },
    Assessment { job_id: String, assessment: Assessment },
    Log { job_id: String, level: LogLevel, message: String },
    JobFinished { summary: JobSummary },
}

/// Envelope written to NDJSON and stored in exports.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EventEnvelope {
    pub schema_version: String,
    #[serde(with = "u64_str")]
    pub seq: u64,
    pub at: DateTime<Utc>,
    #[serde(flatten)]
    pub event: Event,
}

/// An operator's statement that a finding was checked on the host and is fixed.
/// Never produced by the engine: the row it is about keeps its tier, outcome and
/// evidence. See [`crate::confirm`]. Schema 1.2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Confirmation {
    pub check_id: String,
    pub ip: IpAddr,
    pub port: u16,
    /// Title of the finding when it was confirmed.
    pub title: String,
    /// CVEs the finding listed when it was confirmed.
    pub cves: Vec<String>,
    /// Product and version the endpoint reported when it was confirmed ("" = not identified).
    pub observed: String,
    pub confirmed_by: String,
    pub confirmed_at: DateTime<Utc>,
    /// How it was checked on the host. Operator text.
    pub note: String,
    /// Why it no longer covers what the report shows. None = it applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lapsed: Option<String>,
}

impl Confirmation {
    /// Same check on the same endpoint.
    pub fn is_about(&self, a: &Assessment) -> bool {
        self.ip == a.ip && self.port == a.port && self.check_id == a.check_id
    }
    pub fn applies(&self) -> bool {
        self.lapsed.is_none()
    }
    /// One line for reports: who, when and how.
    pub fn statement(&self) -> String {
        format!(
            "confirmed fixed on the host by {} on {}: {}",
            self.confirmed_by,
            self.confirmed_at.format("%Y-%m-%d"),
            self.note
        )
    }
}

/// Complete, self-describing job report (report.json in exports).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JobReport {
    pub schema_version: String,
    pub job: JobInfo,
    pub summary: Option<JobSummary>,
    pub services: Vec<Observation>,
    pub assessments: Vec<Assessment>,
    pub log: Vec<String>,
    /// Call to action from the intel pack used for this job. Schema 1.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cta: Option<crate::intel::Cta>,
    /// Operator confirmations about rows of this report, applying or lapsed. Schema 1.2.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmations: Vec<Confirmation>,
}

impl JobReport {
    /// The operator confirmation about this row, applying or lapsed.
    pub fn confirmation(&self, a: &Assessment) -> Option<&Confirmation> {
        self.confirmations.iter().find(|c| c.is_about(a))
    }
    /// True when the operator confirmed this row fixed on the host and that still applies.
    pub fn confirmed_fixed(&self, a: &Assessment) -> bool {
        self.confirmation(a).map(Confirmation::applies).unwrap_or(false)
    }
    /// High and critical findings (verified or potential) still left to do: the ones the
    /// operator has not confirmed fixed on the host. The CLI exits with code 2 when there are any.
    pub fn serious_open_findings(&self) -> usize {
        self.assessments
            .iter()
            .filter(|a| matches!(a.outcome, Outcome::VerifiedFinding | Outcome::PotentiallyAffected))
            .filter(|a| matches!(a.severity, Severity::Critical | Severity::High))
            .filter(|a| !self.confirmed_fixed(a))
            .count()
    }
}

/// Strip control characters and cap length of remote-controlled text.
pub fn sanitize_remote_text(raw: &[u8], max_chars: usize) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(s.len().min(max_chars));
    for (count, ch) in s.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        let c = match ch {
            '\r' | '\n' | '\t' => ' ',
            '\u{FFFD}' => '·',
            c if c.is_control() => '·',
            c => c,
        };
        out.push(c);
    }
    out.trim().to_string()
}
