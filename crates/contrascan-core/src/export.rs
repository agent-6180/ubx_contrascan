//! Collect events into a report and export JSON / CSV / TXT / ZIP.
//! Exports always include coverage, so an empty findings list cannot be read
//! as a clean bill of health.

use crate::contracts::*;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Builds a `JobReport` from the event stream.
#[derive(Debug, Clone, Default)]
pub struct ReportBuilder {
    pub job: Option<JobInfo>,
    pub summary: Option<JobSummary>,
    pub services: Vec<Observation>,
    pub assessments: Vec<Assessment>,
    pub log: Vec<String>,
    pub progress: Progress,
    pub state: Option<JobState>,
    /// Call to action to embed in reports; None = the bundled pack's.
    pub cta: Option<crate::intel::Cta>,
    /// Operator confirmations to consider (this PC's store, or those carried by an
    /// opened report). Kept across job starts; each report states which apply.
    pub confirmations: Vec<Confirmation>,
}

impl ReportBuilder {
    /// Rebuild the live view from a finished report (e.g. a report.json produced by the CLI on another machine).
    pub fn from_report(r: JobReport) -> Self {
        ReportBuilder {
            state: r.summary.as_ref().map(|s| s.state),
            progress: r.summary.as_ref().map(|s| s.progress.clone()).unwrap_or_default(),
            job: Some(r.job),
            summary: r.summary,
            services: r.services,
            assessments: r.assessments,
            log: r.log,
            cta: r.cta,
            confirmations: r
                .confirmations
                .into_iter()
                .map(|mut c| {
                    c.lapsed = None;
                    c
                })
                .collect(),
        }
    }

    /// The operator confirmation about this row, marked with why it lapsed when it has.
    pub fn confirmation(&self, a: &Assessment) -> Option<Confirmation> {
        let mut c = self.confirmations.iter().find(|c| c.is_about(a))?.clone();
        c.lapsed = crate::confirm::lapse_reason(&c, a, &self.services);
        Some(c)
    }

    /// True when the operator confirmed this row fixed on the host and that still applies.
    pub fn confirmed_fixed(&self, a: &Assessment) -> bool {
        !self.confirmations.is_empty() && self.confirmation(a).map(|c| c.applies()).unwrap_or(false)
    }

    pub fn apply(&mut self, env: &EventEnvelope) {
        match &env.event {
            Event::JobStarted { job } => {
                *self = ReportBuilder {
                    job: Some(job.clone()),
                    confirmations: std::mem::take(&mut self.confirmations),
                    ..Default::default()
                };
            }
            Event::StateChanged { state, .. } => self.state = Some(*state),
            Event::Progress { progress, .. } => self.progress = progress.clone(),
            Event::Service { observation, .. } => self.services.push(observation.clone()),
            Event::Assessment { assessment, .. } => self.assessments.push(assessment.clone()),
            Event::Log { level, message, .. } => self.log.push(format!("{} [{level:?}] {message}", env.at.format("%H:%M:%S"))),
            Event::JobFinished { summary } => {
                self.progress = summary.progress.clone();
                self.state = Some(summary.state);
                self.summary = Some(summary.clone());
            }
        }
    }

    pub fn report(&self) -> Option<JobReport> {
        let job = self.job.clone()?;
        let mut services = self.services.clone();
        services.sort_by_key(|a| (a.ip, a.port));
        let mut assessments = self.assessments.clone();
        assessments.sort_by_key(|a| (a.outcome, a.severity, a.ip, a.port));
        let confirmations = crate::confirm::evaluate(&self.confirmations, &assessments, &services);
        Some(JobReport {
            schema_version: SCHEMA_VERSION.into(),
            job,
            summary: self.summary.clone(),
            services,
            assessments,
            log: self.log.clone(),
            cta: Some(self.cta.clone().unwrap_or_else(|| crate::intel::bundled().cta.clone())),
            confirmations,
        })
    }
}

fn csv_field(s: &str) -> String {
    // Neutralize spreadsheet formula injection from remote-controlled text.
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn services_csv(r: &JobReport) -> String {
    let mut out = String::from(
        "ip,port,transport,service,product,version,id_method,id_confidence,rtt_ms,tls_subject,tls_not_after,http_server,banner\n",
    );
    for s in &r.services {
        let row = [
            s.ip.to_string(),
            s.port.to_string(),
            s.transport.clone(),
            s.service.clone().unwrap_or_default(),
            s.product.clone().unwrap_or_default(),
            s.version.clone().unwrap_or_default(),
            s.id_method.clone(),
            format!("{:?}", s.id_confidence).to_lowercase(),
            format!("{:.1}", s.rtt_ms),
            s.tls.as_ref().and_then(|t| t.subject.clone()).unwrap_or_default(),
            s.tls.as_ref().and_then(|t| t.not_after).map(|d| d.to_rfc3339()).unwrap_or_default(),
            s.http.as_ref().and_then(|h| h.server.clone()).unwrap_or_default(),
            s.banner.clone().unwrap_or_default(),
        ];
        out.push_str(&row.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

pub fn assessments_csv(r: &JobReport) -> String {
    let mut out = String::from(
        "tier,kev_date_added,outcome,severity,confidence,check_id,ip,port,title,cves,evidence,limitations,remediation,detector_version,operator_confirmed_fixed,operator_confirmation_lapsed\n",
    );
    for a in &r.assessments {
        let c = r.confirmation(a);
        let row = [
            a.intel.as_ref().map(|i| i.tier.label().to_string()).unwrap_or_default(),
            a.intel.as_ref().and_then(|i| i.kev_date_added.clone()).unwrap_or_default(),
            format!("{:?}", a.outcome),
            a.severity.label().to_string(),
            format!("{:?}", a.confidence),
            a.check_id.clone(),
            a.ip.to_string(),
            a.port.to_string(),
            a.title.clone(),
            a.cves.join(" "),
            a.evidence.clone(),
            a.limitations.clone(),
            a.remediation.clone(),
            a.detector_version.clone(),
            c.filter(|c| c.applies()).map(|c| c.statement()).unwrap_or_default(),
            c.and_then(|c| c.lapsed.as_ref().map(|why| format!("{}; no longer applies: {why}", c.statement())))
                .unwrap_or_default(),
        ];
        out.push_str(&row.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

pub fn summary_text(r: &JobReport) -> String {
    let mut t = String::new();
    let j = &r.job;
    t.push_str("UBX ContraScan - exposure assessment\r\n");
    t.push_str("====================================\r\n");
    t.push_str(&format!("Job:            {}\r\n", j.job_id));
    if let Some(l) = &j.label {
        t.push_str(&format!("Label:          {l}\r\n"));
    }
    t.push_str(&format!(
        "Engine:         {} (schema {}, detectors {})\r\n",
        j.engine_version, j.schema_version, j.detector_pack
    ));
    t.push_str(&format!("Started:        {}\r\n", j.started_at.to_rfc3339()));
    t.push_str(&format!("Targets:        {}\r\n", j.targets.join(", ")));
    if !j.exclusions.is_empty() {
        t.push_str(&format!("Exclusions:     {}\r\n", j.exclusions.join(", ")));
    }
    t.push_str(&format!("Addresses:      {}\r\n", j.address_count));
    t.push_str(&format!("Ports:          {} ({} ports)\r\n", j.port_profile, j.ports.len()));
    t.push_str(&format!("Speed profile:  {}\r\n", j.settings.profile.label()));
    t.push_str(&format!("Authorization:  {}\r\n", j.authorization.join("; ")));
    if let Some(s) = &r.summary {
        let p = &s.progress;
        t.push_str(&format!(
            "Result:         {} in {:.1}s\r\n",
            s.state.label(),
            s.duration_ms as f64 / 1000.0
        ));
        t.push_str(&format!(
            "Probes:         {}/{} completed; open {}, closed {}, no reply {}, errors {}\r\n",
            p.completed, p.total, p.open, p.closed, p.filtered, p.errors
        ));
        t.push_str(&format!("Hosts replying: {}\r\n", p.hosts_responding));
        t.push_str(&format!(
            "Coverage:       discovery {}\r\n",
            if s.coverage.discovery_complete { "complete" } else { "INCOMPLETE" }
        ));
        for g in &s.coverage.gaps {
            t.push_str(&format!("  - {g}\r\n"));
        }
    } else {
        t.push_str("Result:         job still running when exported (partial)\r\n");
    }

    let hot: Vec<&Assessment> = r
        .assessments
        .iter()
        .filter(|a| a.intel.as_ref().map(|i| i.tier == Tier::Hot).unwrap_or(false))
        .filter(|a| matches!(a.outcome, Outcome::VerifiedFinding | Outcome::PotentiallyAffected))
        .filter(|a| !r.confirmed_fixed(a))
        .collect();
    if let Some(p) = &j.intel_pack {
        t.push_str(&format!("Threat intel:   definitions {p}\r\n"));
    }
    if let Some(p) = &j.mitigation_pack {
        t.push_str(&format!("                mitigations {p}\r\n"));
    }
    if !hot.is_empty() {
        t.push_str(&format!(
            "\r\n*** HOT RIGHT NOW: {} item(s) match flaws attackers are using this week ***\r\n",
            hot.len()
        ));
        for a in &hot {
            let i = a.intel.as_ref().expect("filtered");
            t.push_str(&format!(
                "  {}:{}  {}  {}{}\r\n",
                a.ip,
                a.port,
                a.cves.join(","),
                a.title,
                i.kev_date_added.as_deref().map(|d| format!("  [CISA KEV {d}]")).unwrap_or_default()
            ));
        }
    }

    let (applying, lapsed): (Vec<&Confirmation>, Vec<&Confirmation>) = r.confirmations.iter().partition(|c| c.applies());
    if !applying.is_empty() {
        t.push_str(&format!(
            "\r\n--- Confirmed fixed on the host ({}) ---\r\n\
             Operator statements, not scan results. The scan still sees what is listed below for each.\r\n",
            applying.len()
        ));
        for c in &applying {
            t.push_str(&format!("  {}:{}  {}\r\n", c.ip, c.port, c.title));
            t.push_str(&format!(
                "    {} on {}: {}\r\n",
                c.confirmed_by,
                c.confirmed_at.format("%Y-%m-%d"),
                c.note
            ));
        }
    }
    if !lapsed.is_empty() {
        t.push_str(&format!("\r\n--- Confirmations that no longer apply ({}) ---\r\n", lapsed.len()));
        for c in &lapsed {
            t.push_str(&format!(
                "  {}:{}  {}\r\n    {} on {}; no longer applies: {}\r\n",
                c.ip,
                c.port,
                c.title,
                c.confirmed_by,
                c.confirmed_at.format("%Y-%m-%d"),
                c.lapsed.as_deref().unwrap_or_default()
            ));
        }
    }

    let mut groups: BTreeMap<Outcome, Vec<&Assessment>> = BTreeMap::new();
    for a in &r.assessments {
        groups.entry(a.outcome).or_default().push(a);
    }
    for (outcome, list) in groups {
        t.push_str(&format!("\r\n--- {} ({}) ---\r\n", outcome.label(), list.len()));
        for a in list {
            let tier = a.intel.as_ref().map(|i| format!("[{}] ", i.tier.label())).unwrap_or_default();
            t.push_str(&format!("{tier}[{}] {} - {}:{}\r\n", a.severity.label(), a.title, a.ip, a.port));
            if !a.cves.is_empty() {
                t.push_str(&format!("    CVE: {}\r\n", a.cves.join(", ")));
            }
            t.push_str(&format!("    Confidence: {:?}\r\n", a.confidence));
            t.push_str(&format!("    Evidence: {}\r\n", a.evidence));
            t.push_str(&format!("    Limits: {}\r\n", a.limitations));
            t.push_str(&format!("    Remediation: {}\r\n", a.remediation));
            if let Some(c) = r.confirmation(a) {
                match &c.lapsed {
                    None => t.push_str(&format!("    Operator: {}\r\n", c.statement())),
                    Some(why) => t.push_str(&format!("    Operator: {}; no longer applies: {why}\r\n", c.statement())),
                }
            }
        }
    }
    t.push_str(&format!("\r\n--- Open services ({}) ---\r\n", r.services.len()));
    for s in &r.services {
        t.push_str(&format!(
            "{}:{}  {}  {}{}  [{} / {:?}]\r\n",
            s.ip,
            s.port,
            s.service.as_deref().unwrap_or("?"),
            s.product.as_deref().unwrap_or(""),
            s.version.as_deref().map(|v| format!(" {v}")).unwrap_or_default(),
            s.id_method,
            s.id_confidence
        ));
    }
    if let Some(c) = &r.cta {
        t.push_str(&format!(
            "\r\n--- {} ---\r\n{}\r\n{}: {} · {}\r\n",
            c.headline, c.body, c.button, c.url, c.email
        ));
    }
    t
}

/// Extra files that are derived from a report: the fix plan, and what changed
/// since `baseline` when one is given.
pub fn derived_files(r: &JobReport, baseline: Option<&JobReport>) -> Vec<(&'static str, String)> {
    let mut v = vec![("fix-plan.md", crate::fixplan::fix_plan_markdown(r))];
    if let Some(old) = baseline {
        v.push(("changes.txt", crate::diff::diff_text(&crate::diff::diff_reports(old, r))));
    }
    v
}

/// Write report.json, services.csv, assessments.csv, summary.txt and fix-plan.md
/// (and events.jsonl if given) into `dir`.
pub fn write_dir(dir: &Path, r: &JobReport, events_jsonl: Option<&str>) -> std::io::Result<Vec<PathBuf>> {
    write_dir_with(dir, r, events_jsonl, None)
}

/// As [`write_dir`], plus changes.txt against `baseline`.
pub fn write_dir_with(
    dir: &Path,
    r: &JobReport,
    events_jsonl: Option<&str>,
    baseline: Option<&JobReport>,
) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    let mut written = Vec::new();
    let mut put = |name: &str, body: &str| -> std::io::Result<()> {
        let p = dir.join(name);
        std::fs::write(&p, body)?;
        written.push(p);
        Ok(())
    };
    put("report.json", &serde_json::to_string_pretty(r).expect("serialize report"))?;
    put("services.csv", &services_csv(r))?;
    put("assessments.csv", &assessments_csv(r))?;
    put("summary.txt", &summary_text(r))?;
    for (name, body) in derived_files(r, baseline) {
        put(name, &body)?;
    }
    if let Some(ev) = events_jsonl {
        put("events.jsonl", ev)?;
    }
    Ok(written)
}

/// Same content as `write_dir`, bundled into one zip.
pub fn write_zip(path: &Path, r: &JobReport) -> Result<u64, String> {
    write_zip_with(path, r, None)
}

/// As [`write_zip`], plus changes.txt against `baseline`.
pub fn write_zip_with(path: &Path, r: &JobReport, baseline: Option<&JobReport>) -> Result<u64, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let file = std::fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    let mut zip = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut files = vec![
        ("report.json", serde_json::to_string_pretty(r).map_err(|e| e.to_string())?),
        ("services.csv", services_csv(r)),
        ("assessments.csv", assessments_csv(r)),
        ("summary.txt", summary_text(r)),
    ];
    files.extend(derived_files(r, baseline));
    for (name, body) in files {
        zip.start_file(name, opts).map_err(|e| e.to_string())?;
        zip.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    }
    let f = zip.finish().map_err(|e| e.to_string())?;
    Ok(f.metadata().map(|m| m.len()).unwrap_or(0))
}

/// `ContraScan-<label>-<job>-<yyyymmdd-hhmmss>` style base name, filesystem safe.
pub fn export_basename(r: &JobReport) -> String {
    let ts = r.job.started_at.format("%Y%m%d-%H%M%S");
    let label: String = r
        .job
        .label
        .clone()
        .unwrap_or_default()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let short = r.job.job_id.trim_start_matches("cs-").chars().take(8).collect::<String>();
    if label.is_empty() {
        format!("ContraScan-{ts}-{short}")
    } else {
        format!("ContraScan-{label}-{ts}-{short}")
    }
}
