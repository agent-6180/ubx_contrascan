//! Turn a report into a fix plan: one entry per action, not one per host.
//!
//! A scan of a few hundred addresses produces hundreds of rows, but usually
//! only a handful of distinct things to do. The plan groups findings by check,
//! orders them by urgency and lists the hosts each action applies to, so it can
//! be pasted into a ticket or an email as is.

use crate::contracts::{Assessment, JobReport, Outcome, Severity, Tier};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FixBucket {
    /// Being attacked now, or high impact: today.
    Now,
    ThisWeek,
    /// A product with known-exploited CVEs is exposed; the patch level is not visible from outside.
    ConfirmPatch,
    Housekeeping,
}

impl FixBucket {
    pub fn title(self) -> &'static str {
        match self {
            FixBucket::Now => "Fix now",
            FixBucket::ThisWeek => "Fix this week",
            FixBucket::ConfirmPatch => "Confirm patch level",
            FixBucket::Housekeeping => "Housekeeping",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FixGroup {
    pub bucket: FixBucket,
    pub check_id: String,
    pub title: String,
    pub tier: Option<Tier>,
    pub severity: Severity,
    pub cves: Vec<String>,
    pub kev_due: Option<String>,
    pub ransomware: bool,
    pub remediation: String,
    pub limitations: String,
    /// `ip (port, port)` per host, in address order.
    pub hosts: Vec<String>,
    pub endpoints: usize,
}

fn is_kev_family(a: &Assessment) -> bool {
    a.check_id.starts_with("UBX-KEV-")
}

fn bucket_of(a: &Assessment) -> Option<FixBucket> {
    let real = matches!(a.outcome, Outcome::VerifiedFinding | Outcome::PotentiallyAffected);
    let hot = a.intel.as_ref().map(|i| i.tier == Tier::Hot).unwrap_or(false);
    match a.outcome {
        Outcome::ExposedService if is_kev_family(a) => Some(FixBucket::ConfirmPatch),
        Outcome::VerifiedFinding | Outcome::PotentiallyAffected | Outcome::ExposedService => Some(match a.severity {
            _ if hot && real => FixBucket::Now,
            Severity::Critical | Severity::High => FixBucket::Now,
            Severity::Medium => FixBucket::ThisWeek,
            Severity::Low | Severity::Info => FixBucket::Housekeeping,
        }),
        _ => None,
    }
}

/// Group actionable results by check. Rows that are not actionable (no finding,
/// not applicable, inconclusive, not assessed) are left to the coverage section.
pub fn fix_plan(r: &JobReport) -> Vec<FixGroup> {
    let mut groups: BTreeMap<String, (FixGroup, BTreeMap<IpAddr, Vec<u16>>)> = BTreeMap::new();
    for a in &r.assessments {
        // Rows the operator confirmed fixed on the host are listed apart, not as work to do.
        if r.confirmed_fixed(a) {
            continue;
        }
        let Some(bucket) = bucket_of(a) else { continue };
        let tier = a.intel.as_ref().map(|i| i.tier);
        let e = groups.entry(a.check_id.clone()).or_insert_with(|| {
            (
                FixGroup {
                    bucket,
                    check_id: a.check_id.clone(),
                    title: a.title.clone(),
                    tier,
                    severity: a.severity,
                    cves: Vec::new(),
                    kev_due: None,
                    ransomware: false,
                    remediation: a.remediation.clone(),
                    limitations: a.limitations.clone(),
                    hosts: Vec::new(),
                    endpoints: 0,
                },
                BTreeMap::new(),
            )
        });
        let g = &mut e.0;
        // The most urgent row of the group speaks for it.
        if (bucket, a.severity) < (g.bucket, g.severity) {
            g.bucket = bucket;
            g.severity = a.severity;
            g.title = a.title.clone();
            g.remediation = a.remediation.clone();
            g.limitations = a.limitations.clone();
        }
        if tier.is_some() && (g.tier.is_none() || tier < g.tier) {
            g.tier = tier;
        }
        for c in &a.cves {
            if !g.cves.contains(c) {
                g.cves.push(c.clone());
            }
        }
        if let Some(i) = &a.intel {
            g.ransomware |= i.ransomware_use;
            // A product family spans years of CVEs: its oldest due date says nothing useful.
            if let Some(d) = i.kev_due_date.as_ref().filter(|_| !is_kev_family(a)) {
                if g.kev_due.as_ref().map(|cur| d < cur).unwrap_or(true) {
                    g.kev_due = Some(d.clone());
                }
            }
        }
        let ports = e.1.entry(a.ip).or_default();
        if !ports.contains(&a.port) {
            ports.push(a.port);
        }
    }
    let mut out: Vec<FixGroup> = groups
        .into_values()
        .map(|(mut g, hosts)| {
            g.endpoints = hosts.values().map(|p| p.len()).sum();
            g.hosts = hosts
                .into_iter()
                .map(|(ip, mut ports)| {
                    ports.sort_unstable();
                    format!("{ip} ({})", ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "))
                })
                .collect();
            g
        })
        .collect();
    out.sort_by(|a, b| {
        (
            a.bucket,
            a.tier.unwrap_or(Tier::Risky),
            a.severity,
            std::cmp::Reverse(a.hosts.len()),
            &a.check_id,
        )
            .cmp(&(
                b.bucket,
                b.tier.unwrap_or(Tier::Risky),
                b.severity,
                std::cmp::Reverse(b.hosts.len()),
                &b.check_id,
            ))
    });
    out
}

/// Markdown is plain text first: remote-controlled strings are already inert
/// (sanitized at capture), and the characters that would start markup are escaped.
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '<' | '>' | '[' | ']' | '`' | '*' | '_' | '|' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub fn fix_plan_markdown(r: &JobReport) -> String {
    let plan = fix_plan(r);
    let j = &r.job;
    let mut s = String::new();
    s.push_str("# ContraScan fix plan\n\n");
    s.push_str(&format!(
        "Scan of {} on {} ({} {}, {} open {}).",
        md(&j.targets.join(", ")),
        j.started_at.format("%Y-%m-%d %H:%M UTC"),
        j.address_count,
        if j.address_count == 1 { "address" } else { "addresses" },
        r.services.len(),
        if r.services.len() == 1 { "service" } else { "services" }
    ));
    if let Some(p) = &j.intel_pack {
        s.push_str(&format!(" Threat intel pack {p}."));
    }
    if let Some(p) = &j.mitigation_pack {
        s.push_str(&format!(" Mitigation pack {p}."));
    }
    s.push_str(
        "\n\nPatch level cannot be seen from the network. Unless an item says verified, it means the conditions for \
         the attack are exposed: confirm on the host, then fix.\n",
    );
    let confirmed: Vec<&crate::contracts::Confirmation> = r.confirmations.iter().filter(|c| c.applies()).collect();
    let lapsed: Vec<&crate::contracts::Confirmation> = r.confirmations.iter().filter(|c| !c.applies()).collect();
    if plan.is_empty() && confirmed.is_empty() {
        s.push_str("\nNothing actionable was found by the checks that completed. See coverage below before treating that as safe.\n");
    } else if plan.is_empty() {
        s.push_str(
            "\nNothing is left to do beyond what the operator confirmed fixed, listed below. See coverage before treating that as safe.\n",
        );
    }
    if !lapsed.is_empty() {
        s.push_str("\n**Confirm again:** these were marked fixed on the host, and that no longer covers what the scan shows. They are back in the plan.\n\n");
        for c in &lapsed {
            s.push_str(&format!(
                "- {}:{} {}: {}\n",
                c.ip,
                c.port,
                md(&c.title),
                md(c.lapsed.as_deref().unwrap_or_default())
            ));
        }
    }
    let mut n = 0;
    for bucket in [
        FixBucket::Now,
        FixBucket::ThisWeek,
        FixBucket::ConfirmPatch,
        FixBucket::Housekeeping,
    ] {
        let rows: Vec<&FixGroup> = plan.iter().filter(|g| g.bucket == bucket).collect();
        if rows.is_empty() {
            continue;
        }
        n += 1;
        s.push_str(&format!("\n## {n}. {}\n", bucket.title()));
        for g in rows {
            let mut tags: Vec<String> = Vec::new();
            if let Some(t) = g.tier {
                tags.push(t.label().to_string());
            }
            tags.push(g.severity.label().to_string());
            if g.ransomware {
                tags.push("used by ransomware".into());
            }
            if let Some(d) = &g.kev_due {
                tags.push(format!("CISA KEV due {d}"));
            }
            s.push_str(&format!("\n### {}\n\n", md(&g.title)));
            s.push_str(&format!("- **Priority:** {}\n", tags.join(", ")));
            if !g.cves.is_empty() {
                let shown: Vec<&str> = g.cves.iter().take(8).map(String::as_str).collect();
                let more = if g.cves.len() > 8 {
                    format!(" and {} more", g.cves.len() - 8)
                } else {
                    String::new()
                };
                s.push_str(&format!("- **CVE:** {}{more}\n", shown.join(", ")));
            }
            s.push_str(&format!("- **What to do:** {}\n", md(&g.remediation)));
            s.push_str(&format!(
                "- **Where ({} {}):** {}\n",
                g.hosts.len(),
                if g.hosts.len() == 1 { "host" } else { "hosts" },
                g.hosts.join(", ")
            ));
            if !g.limitations.is_empty() {
                s.push_str(&format!("- **What this does not prove:** {}\n", md(&g.limitations)));
            }
        }
    }
    if !confirmed.is_empty() {
        s.push_str("\n## Confirmed fixed on the host\n\n");
        s.push_str(
            "Operator statements, not scan results. The scan still matches these, because patch level cannot be seen \
             from the network. Each lapses when a new CVE is listed for the check or the service reports a different version.\n\n",
        );
        for c in &confirmed {
            s.push_str(&format!(
                "- {}:{} {} ({} on {}: {})\n",
                c.ip,
                c.port,
                md(&c.title),
                md(&c.confirmed_by),
                c.confirmed_at.format("%Y-%m-%d"),
                md(&c.note)
            ));
        }
    }
    s.push_str("\n## Coverage\n\n");
    match &r.summary {
        Some(sum) => {
            s.push_str(&format!(
                "Discovery {}.\n\n",
                if sum.coverage.discovery_complete {
                    "complete"
                } else {
                    "incomplete"
                }
            ));
            for g in &sum.coverage.gaps {
                s.push_str(&format!("- {}\n", md(g)));
            }
        }
        None => s.push_str("The scan was still running when this plan was written.\n"),
    }
    if let Some(c) = &r.cta {
        s.push_str(&format!(
            "\n---\n\n**{}** {} {} ({})\n",
            md(&c.headline),
            md(&c.body),
            c.url,
            c.email
        ));
    }
    s
}
