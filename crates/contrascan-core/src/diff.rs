//! What changed between two scans of the same addresses.
//!
//! Only the part both scans actually covered is compared: the addresses in
//! both scopes and the ports in both port lists. A service missing from the
//! newer scan is reported as "no longer answering", never as closed or fixed:
//! a filtered probe and a firewall change look the same from here.

use crate::contracts::{Assessment, JobReport, Observation, Outcome};
use crate::scope::{merge, parse_spec, subtract, Ipv4Range, TargetSet};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ServiceChange {
    pub target: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReportDiff {
    pub baseline_job: String,
    pub baseline_started: DateTime<Utc>,
    pub compared_addresses: u64,
    pub compared_ports: usize,
    /// Why the comparison is partial, when it is.
    pub notes: Vec<String>,
    pub new_services: Vec<String>,
    pub gone_services: Vec<String>,
    pub changed_services: Vec<ServiceChange>,
    pub new_findings: Vec<String>,
    pub resolved_findings: Vec<String>,
}

impl ReportDiff {
    pub fn is_empty(&self) -> bool {
        self.new_services.is_empty()
            && self.gone_services.is_empty()
            && self.changed_services.is_empty()
            && self.new_findings.is_empty()
            && self.resolved_findings.is_empty()
    }

    pub fn headline(&self) -> String {
        let when = self.baseline_started.format("%Y-%m-%d %H:%M UTC");
        if self.compared_addresses == 0 || self.compared_ports == 0 {
            return format!("Not comparable with the scan from {when}: no addresses or ports in common.");
        }
        if self.is_empty() {
            return format!("No change since the scan from {when}.");
        }
        let mut parts = Vec::new();
        let mut add = |n: usize, one: &str, many: &str| {
            if n > 0 {
                parts.push(format!("{n} {}", if n == 1 { one } else { many }));
            }
        };
        add(self.new_services.len(), "new open service", "new open services");
        add(
            self.gone_services.len(),
            "service no longer answering",
            "services no longer answering",
        );
        add(self.changed_services.len(), "service changed", "services changed");
        add(self.new_findings.len(), "new finding", "new findings");
        add(
            self.resolved_findings.len(),
            "finding no longer observed",
            "findings no longer observed",
        );
        format!("Since the scan from {when}: {}.", parts.join(", "))
    }
}

fn scope_of(r: &JobReport) -> Option<Vec<Ipv4Range>> {
    let incl = parse_spec(&r.job.targets.join(",")).ok()?;
    let excl = parse_spec(&r.job.exclusions.join(",")).ok()?;
    Some(merge(subtract(&merge(incl), &excl)))
}

fn intersect(a: &[Ipv4Range], b: &[Ipv4Range]) -> Vec<Ipv4Range> {
    let mut out = Vec::new();
    for x in a {
        for y in b {
            let (s, e) = (x.start.max(y.start), x.end.min(y.end));
            if s <= e {
                out.push(Ipv4Range { start: s, end: e });
            }
        }
    }
    merge(out)
}

fn describe(o: &Observation) -> String {
    let mut s = o.service.clone().unwrap_or_else(|| "unknown".into());
    if let Some(p) = &o.product {
        s.push(' ');
        s.push_str(p);
    }
    if let Some(v) = &o.version {
        s.push(' ');
        s.push_str(v);
    }
    s
}

fn is_finding(a: &Assessment) -> bool {
    matches!(
        a.outcome,
        Outcome::VerifiedFinding | Outcome::PotentiallyAffected | Outcome::ExposedService
    )
}

fn finding_line(a: &Assessment) -> String {
    let tier = a.intel.as_ref().map(|i| format!("[{}] ", i.tier.label())).unwrap_or_default();
    format!("{tier}[{}] {} - {}", a.severity.label(), a.title, a.target())
}

/// Compare `new` against the older `old`.
pub fn diff_reports(old: &JobReport, new: &JobReport) -> ReportDiff {
    let mut notes = Vec::new();
    let common: Option<Vec<Ipv4Range>> = match (scope_of(old), scope_of(new)) {
        (Some(a), Some(b)) => {
            let c = intersect(&a, &b);
            if a != b {
                notes.push("The two scans covered different addresses: only the addresses in both are compared.".into());
            }
            Some(c)
        }
        _ => {
            notes.push("Scope of one report could not be read: comparing every result.".into());
            None
        }
    };
    let ports: Vec<u16> = new.job.ports.iter().copied().filter(|p| old.job.ports.contains(p)).collect();
    if ports.len() != new.job.ports.len() || ports.len() != old.job.ports.len() {
        notes.push("The two scans used different port lists: only the ports in both are compared.".into());
    }
    let finished = |r: &JobReport| r.summary.as_ref().map(|s| s.coverage.discovery_complete).unwrap_or(false);
    if !finished(old) || !finished(new) {
        notes.push(
            "Discovery was incomplete in at least one of the scans: a missing service may not have been probed or identified.".into(),
        );
    }
    let in_scope = |ip: IpAddr, port: u16| -> bool {
        let IpAddr::V4(v4) = ip else { return false };
        ports.contains(&port) && common.as_ref().map(|c| c.iter().any(|r| r.contains(u32::from(v4)))).unwrap_or(true)
    };

    let index = |r: &JobReport| -> BTreeMap<(IpAddr, u16), String> {
        r.services
            .iter()
            .filter(|o| in_scope(o.ip, o.port))
            .map(|o| ((o.ip, o.port), describe(o)))
            .collect()
    };
    let (so, sn) = (index(old), index(new));
    let mut new_services = Vec::new();
    let mut gone_services = Vec::new();
    let mut changed_services = Vec::new();
    for (k, d) in &sn {
        match so.get(k) {
            None => new_services.push(format!("{}:{} {d}", k.0, k.1)),
            Some(before) if before != d => changed_services.push(ServiceChange {
                target: format!("{}:{}", k.0, k.1),
                before: before.clone(),
                after: d.clone(),
            }),
            _ => {}
        }
    }
    for (k, d) in &so {
        if !sn.contains_key(k) {
            gone_services.push(format!("{}:{} {d}", k.0, k.1));
        }
    }

    let findings = |r: &JobReport| -> BTreeMap<(String, IpAddr, u16), String> {
        r.assessments
            .iter()
            .filter(|a| is_finding(a) && in_scope(a.ip, a.port))
            .map(|a| (a.key(), finding_line(a)))
            .collect()
    };
    let (fo, fnew) = (findings(old), findings(new));
    let new_findings = fnew.iter().filter(|(k, _)| !fo.contains_key(*k)).map(|(_, v)| v.clone()).collect();
    let resolved_findings = fo.iter().filter(|(k, _)| !fnew.contains_key(*k)).map(|(_, v)| v.clone()).collect();

    ReportDiff {
        baseline_job: old.job.job_id.clone(),
        baseline_started: old.job.started_at,
        compared_addresses: common
            .as_ref()
            .map(|c| c.iter().map(|r| r.len()).sum())
            .unwrap_or(new.job.address_count),
        compared_ports: ports.len(),
        notes,
        new_services,
        gone_services,
        changed_services,
        new_findings,
        resolved_findings,
    }
}

pub fn diff_text(d: &ReportDiff) -> String {
    let mut s = String::new();
    s.push_str("UBX ContraScan - what changed\r\n=============================\r\n");
    s.push_str(&format!("{}\r\n", d.headline()));
    s.push_str(&format!(
        "Baseline job {} ({}). Compared {} {} x {} {}.\r\n",
        d.baseline_job,
        d.baseline_started.format("%Y-%m-%d %H:%M UTC"),
        d.compared_addresses,
        if d.compared_addresses == 1 { "address" } else { "addresses" },
        d.compared_ports,
        if d.compared_ports == 1 { "port" } else { "ports" }
    ));
    for n in &d.notes {
        s.push_str(&format!("Note: {n}\r\n"));
    }
    let mut section = |title: &str, rows: &[String]| {
        if !rows.is_empty() {
            s.push_str(&format!("\r\n{title} ({})\r\n", rows.len()));
            for r in rows {
                s.push_str(&format!("  {r}\r\n"));
            }
        }
    };
    section("New findings", &d.new_findings);
    section("New open services", &d.new_services);
    let changed: Vec<String> = d
        .changed_services
        .iter()
        .map(|c| format!("{}  {} -> {}", c.target, c.before, c.after))
        .collect();
    section("Changed services", &changed);
    section("Findings no longer observed (confirm the fix on the host)", &d.resolved_findings);
    section("Services no longer answering (filtered, moved or closed)", &d.gone_services);
    s
}

// ------------------------------------------------------------------ history --

/// Stable file name for "the last scan of these targets": FNV-1a over the
/// normalized scope, so the same addresses typed in a different order match.
pub fn history_key(targets: &TargetSet) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for r in targets.ranges() {
        for b in r.start.to_be_bytes().into_iter().chain(r.end.to_be_bytes()) {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    format!("{h:016x}")
}

fn history_path(dir: &std::path::Path, r: &JobReport) -> Option<std::path::PathBuf> {
    let t = TargetSet::parse(&r.job.targets.join(","), &r.job.exclusions.join(","), u64::MAX).ok()?;
    Some(dir.join(format!("{}.json", history_key(&t))))
}

/// The previous report for the same targets, if one was kept.
pub fn load_baseline(dir: &std::path::Path, r: &JobReport) -> Option<JobReport> {
    let text = std::fs::read_to_string(history_path(dir, r)?).ok()?;
    let old: JobReport = serde_json::from_str(&text).ok()?;
    (old.job.job_id != r.job.job_id).then_some(old)
}

/// Keep `r` as the baseline for the next scan of the same targets.
pub fn save_baseline(dir: &std::path::Path, r: &JobReport) -> Result<(), String> {
    let p = history_path(dir, r).ok_or("report scope could not be read")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(&p, serde_json::to_string(r).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}
