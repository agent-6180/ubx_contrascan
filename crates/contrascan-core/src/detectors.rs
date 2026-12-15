//! Detector pack v1: exposure classification, a few directly verifiable
//! conditions, and one version-inference rule. Every rule is non-destructive and
//! works only from data already gathered by `identify`.
//!
//! Outcome discipline (docs/DETECTION_AND_INTELLIGENCE.md):
//! - `verified_finding` only when the condition itself was observed
//!   (Redis answered PING without AUTH; certificate already expired).
//! - Version matches are `potentially_affected`; distro backports are common.
//! - Reachability is `exposed_service`, never a CVE.
//! - Identified edge products without an advisory-specific detector produce a
//!   `not_assessed` gap so an empty finding list cannot read as "clean".

use crate::contracts::{Assessment, Confidence, Observation, Outcome, Severity};

pub const DETECTOR_PACK: &str = "ubx-core@2026.12.1";

struct Rule<'a> {
    obs: &'a Observation,
    out: &'a mut Vec<Assessment>,
}

impl Rule<'_> {
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        check_id: &str,
        outcome: Outcome,
        severity: Severity,
        confidence: Confidence,
        title: &str,
        evidence: String,
        limitations: &str,
        cves: &[&str],
        references: &[&str],
        remediation: &str,
    ) {
        self.out.push(Assessment {
            check_id: check_id.to_string(),
            detector_version: DETECTOR_PACK.to_string(),
            ip: self.obs.ip,
            port: self.obs.port,
            outcome,
            severity,
            confidence,
            title: title.to_string(),
            evidence,
            limitations: limitations.to_string(),
            cves: cves.iter().map(|s| s.to_string()).collect(),
            references: references.iter().map(|s| s.to_string()).collect(),
            remediation: remediation.to_string(),
            observed_at: self.obs.observed_at,
            intel: None,
        });
    }
}

fn id_evidence(o: &Observation) -> String {
    let mut s = format!(
        "TCP {} open (rtt {:.1} ms); service {} via {} ({:?} confidence)",
        o.target(),
        o.rtt_ms,
        o.service.as_deref().unwrap_or("unknown"),
        o.id_method,
        o.id_confidence
    );
    if let Some(p) = &o.product {
        s.push_str(&format!("; product {p}"));
        if let Some(v) = &o.version {
            s.push_str(&format!(" {v}"));
        }
    }
    if let Some(b) = &o.banner {
        s.push_str(&format!("; banner \"{b}\""));
    }
    s
}

/// OpenSSH version string like "9.6p1" -> (9, 6, 1).
pub fn parse_openssh_version(v: &str) -> Option<(u32, u32, u32)> {
    let (main, patch) = match v.split_once('p') {
        Some((m, p)) => (m, p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>()),
        None => (v, "0".to_string()),
    };
    let mut it = main.split('.');
    let major: u32 = it.next()?.parse().ok()?;
    let minor: u32 = it
        .next()
        .unwrap_or("0")
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()?;
    let p: u32 = patch.parse().unwrap_or(0);
    Some((major, minor, p))
}

/// CVE-2024-6387 (regreSSHion): OpenSSH < 4.4p1, and 8.5p1 <= v < 9.8p1.
pub fn regresshion_version_match(v: (u32, u32, u32)) -> bool {
    let (ma, mi, p) = v;
    let lt = |a: (u32, u32, u32), b: (u32, u32, u32)| a < b;
    lt((ma, mi, p), (4, 4, 1)) || (!lt((ma, mi, p), (8, 5, 1)) && lt((ma, mi, p), (9, 8, 1)))
}

const EDGE_FAMILIES: &[&str] = &[
    "Fortinet",
    "Citrix NetScaler",
    "Palo Alto",
    "Ivanti",
    "SonicWall",
    "Cisco ASA",
    "Microsoft Exchange",
    "Veeam",
    "VMware",
    "Proxmox",
];

pub fn assess(o: &Observation) -> Vec<Assessment> {
    let mut out = Vec::new();
    let mut r = Rule { obs: o, out: &mut out };
    let svc = o.service.as_deref().unwrap_or("");
    let ev = id_evidence(o);
    let by_port_only = o.id_method == "port_convention";
    let port_note = if by_port_only {
        " Service inferred from the port number only; the protocol was not confirmed."
    } else {
        ""
    };

    // --- Remote access / cleartext management --------------------------------
    if svc == "telnet" {
        r.push(
            "UBX-EXP-TELNET",
            Outcome::ExposedService,
            Severity::High,
            if by_port_only { Confidence::Low } else { Confidence::High },
            "Telnet reachable (cleartext remote management)",
            ev.clone(),
            &format!("Reachability only; authentication strength was not tested.{port_note}"),
            &[],
            &[],
            "Disable Telnet; use SSH restricted to a management network or VPN.",
        );
    }
    if svc == "rdp" {
        r.push(
            "UBX-EXP-RDP",
            Outcome::ExposedService,
            Severity::High,
            if by_port_only { Confidence::Low } else { Confidence::Medium },
            "RDP reachable from this vantage point",
            ev.clone(),
            &format!("RDP exposure is a leading ransomware entry vector; NLA, patch level and MFA were not assessed.{port_note}"),
            &[],
            &["https://www.cisa.gov/stopransomware"],
            "Remove direct RDP exposure; publish through RD Gateway / VPN with MFA, or restrict by source IP.",
        );
    }
    if svc == "smb" {
        r.push(
            "UBX-EXP-SMB",
            Outcome::ExposedService,
            Severity::High,
            Confidence::Low,
            "SMB port reachable from this vantage point",
            ev.clone(),
            &format!("SMB dialect, signing and patch state were not assessed.{port_note}"),
            &[],
            &[],
            "Block TCP 445/139 at the edge; SMB should never be internet-facing.",
        );
    }
    if svc == "vnc" {
        r.push(
            "UBX-EXP-VNC",
            Outcome::ExposedService,
            Severity::High,
            if by_port_only { Confidence::Low } else { Confidence::High },
            "VNC reachable",
            ev.clone(),
            &format!("Authentication type was not negotiated.{port_note}"),
            &[],
            &[],
            "Restrict VNC to VPN/management networks.",
        );
    }
    if matches!(svc, "winrm" | "winrm-https") {
        r.push(
            "UBX-EXP-WINRM",
            Outcome::ExposedService,
            Severity::Medium,
            Confidence::Low,
            "WinRM reachable",
            ev.clone(),
            &format!("Authentication configuration not assessed.{port_note}"),
            &[],
            &[],
            "Restrict WinRM to management networks.",
        );
    }
    if svc == "ftp" {
        r.push(
            "UBX-EXP-FTP",
            Outcome::ExposedService,
            Severity::Medium,
            if by_port_only { Confidence::Low } else { Confidence::Medium },
            "FTP reachable (credentials travel in cleartext unless FTPS is enforced)",
            ev.clone(),
            &format!("Anonymous access and FTPS support were not tested.{port_note}"),
            &[],
            &[],
            "Replace with SFTP/FTPS or restrict by source address.",
        );
    }
    if matches!(svc, "docker-api" | "docker-api-tls" | "kubernetes-api") {
        r.push(
            "UBX-EXP-CONTAINER-API",
            Outcome::ExposedService,
            Severity::High,
            Confidence::Low,
            "Container orchestration API port reachable",
            ev.clone(),
            &format!("Authentication was not tested.{port_note}"),
            &[],
            &[],
            "Restrict container APIs to management networks; require mutual TLS.",
        );
    }

    // --- Data stores ---------------------------------------------------------
    if matches!(
        svc,
        "mysql" | "postgresql" | "mssql" | "mongodb" | "elasticsearch" | "redis" | "memcached" | "oracle"
    ) {
        r.push(
            "UBX-EXP-DATASTORE",
            Outcome::ExposedService,
            Severity::High,
            if by_port_only { Confidence::Low } else { Confidence::High },
            &format!("Database / cache service reachable ({svc})"),
            ev.clone(),
            &format!("Reachability only; authentication was not tested (except Redis PING below).{port_note}"),
            &[],
            &[],
            "Bind data stores to private interfaces; allow access only from application tiers or VPN.",
        );
    }
    if svc == "redis" {
        match o.facts.get("redis_auth").map(String::as_str) {
            Some("not_required") => r.push(
                "UBX-VER-REDIS-NOAUTH",
                Outcome::VerifiedFinding,
                Severity::Critical,
                Confidence::High,
                "Redis executes commands without authentication",
                format!(
                    "PING answered with \"{}\" without AUTH. {ev}",
                    o.facts.get("redis_ping_response").cloned().unwrap_or_default()
                ),
                "Only PING was sent; no data was read or written.",
                &[],
                &["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"],
                "Set requirepass / ACL users, enable protected-mode, and bind to private interfaces.",
            ),
            Some("required") | Some("protected_mode") => r.push(
                "UBX-VER-REDIS-NOAUTH",
                Outcome::NoFindingForCompletedChecks,
                Severity::Info,
                Confidence::High,
                "Redis requires authentication",
                format!(
                    "PING was refused: \"{}\"",
                    o.facts.get("redis_ping_response").cloned().unwrap_or_default()
                ),
                "Password strength not tested.",
                &[],
                &[],
                "None for this check.",
            ),
            _ => r.push(
                "UBX-VER-REDIS-NOAUTH",
                Outcome::Inconclusive,
                Severity::Info,
                Confidence::Unknown,
                "Redis authentication check inconclusive",
                ev.clone(),
                "PING follow-up did not return a recognizable reply.",
                &[],
                &[],
                "Re-run, or verify manually from an authorized host.",
            ),
        }
    }

    // --- SSH version inference ----------------------------------------------
    if svc == "ssh" && o.product.as_deref() == Some("OpenSSH") {
        if let Some(v) = o.version.as_deref().and_then(parse_openssh_version) {
            if regresshion_version_match(v) {
                let distro = o.facts.get("ssh_banner_comment").cloned();
                let (conf, lim) = match &distro {
                    Some(c) => (Confidence::Low, format!(
                        "Version taken from the banner. The comment '{c}' indicates a distribution build, which commonly carries backported fixes; confirm the package version against the vendor advisory.")),
                    None => (Confidence::Medium, "Version taken from the banner only; builds may carry backported fixes, and exploitation also depends on glibc/platform.".to_string()),
                };
                r.push(
                    "UBX-PA-OPENSSH-REGRESSHION",
                    Outcome::PotentiallyAffected,
                    Severity::High,
                    conf,
                    "OpenSSH version in the regreSSHion range (CVE-2024-6387)",
                    ev.clone(),
                    &lim,
                    &["CVE-2024-6387"],
                    &[
                        "https://www.openssh.com/txt/release-9.8",
                        "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
                    ],
                    "Upgrade to OpenSSH 9.8p1+ or the distribution's fixed package; as interim mitigation set LoginGraceTime 0.",
                );
            }
        }
    }

    // --- TLS certificate state ----------------------------------------------
    if let Some(t) = &o.tls {
        if t.expired {
            r.push(
                "UBX-VER-TLS-EXPIRED",
                Outcome::VerifiedFinding,
                Severity::Medium,
                Confidence::High,
                "TLS certificate has expired",
                format!(
                    "Presented certificate subject '{}' not_after {:?}",
                    t.subject.clone().unwrap_or_default(),
                    t.not_after
                ),
                "Checked the leaf certificate presented without SNI; other virtual hosts may differ.",
                &[],
                &[],
                "Renew and deploy the certificate.",
            );
        } else if let Some(d) = t.days_to_expiry {
            if d <= 30 {
                r.push(
                    "UBX-VER-TLS-EXPIRING",
                    Outcome::VerifiedFinding,
                    Severity::Low,
                    Confidence::High,
                    "TLS certificate expires within 30 days",
                    format!("Subject '{}' expires in {d} days", t.subject.clone().unwrap_or_default()),
                    "Leaf certificate presented without SNI only.",
                    &[],
                    &[],
                    "Renew before expiry.",
                );
            }
        }
        if t.self_signed {
            r.push(
                "UBX-EXP-TLS-SELFSIGNED",
                Outcome::ExposedService,
                Severity::Low,
                Confidence::High,
                "Self-signed certificate (often a default appliance or management interface)",
                format!("Subject == issuer: '{}'", t.subject.clone().unwrap_or_default()),
                "Self-signed certificates are normal on some internal-only services.",
                &[],
                &[],
                "If this is a management plane, remove it from public exposure; otherwise deploy a trusted certificate.",
            );
        }
    }

    // --- Edge products: identified, but no advisory-specific detector yet ----
    if let Some(p) = &o.product {
        if let Some(fam) = EDGE_FAMILIES.iter().find(|f| p.contains(*f)) {
            r.push(
                "UBX-EXP-EDGE-INTERFACE",
                Outcome::ExposedService,
                Severity::Medium,
                Confidence::Medium,
                &format!("{p} interface reachable"),
                format!("{ev}; matched by {}", o.facts.get("product_evidence").cloned().unwrap_or_default()),
                "Product family identified from passive HTTP/TLS observations; model and firmware were not determined.",
                &[],
                &["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                "Confirm the management/VPN interface must be internet-facing; restrict admin interfaces to management networks.",
            );
            r.push(
                "UBX-GAP-EDGE-ADVISORIES",
                Outcome::NotAssessed,
                Severity::Info,
                Confidence::Unknown,
                &format!("{fam}: advisory-specific checks not in detector pack {DETECTOR_PACK}"),
                format!("{p} identified on {}", o.target()),
                "No vulnerability assessment was performed for this product. Absence of findings is not evidence of a patched device.",
                &[],
                &["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                "Verify firmware against the vendor PSIRT and CISA KEV until a reviewed detector exists.",
            );
        }
    }

    out
}
