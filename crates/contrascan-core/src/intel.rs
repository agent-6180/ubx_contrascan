//! Threat-intel corpus ("intel pack"): what attackers are hitting, mapped to
//! what ContraScan can observe from the network.
//!
//! Tiers (docs/INTEL.md):
//! - **hot**: curated, being attacked now; fix first
//! - **exploited**: on CISA KEV within the pack's hot window
//! - **previously exploited**: on CISA KEV, older; still risky if unpatched
//! - **risky**: not known exploited yet, but probed or easy to weaponize
//!
//! Detection is data: each curated rule is a set of conditions over the
//! observation (banner, headers, cookies, ALPN, certificate...). A new zero-day
//! ships as a signed pack update, without a new binary. Nothing here sends
//! traffic: rules only read what identification already collected, so
//! patch level is never inferred beyond what the evidence supports.
//!
//! Fingerprint probes are data too: a probe names the observations it applies
//! to, one read-only GET/HEAD path, and what to extract (status, a header, or a
//! regex over at most 64 KiB of body). Identification runs them, so a new
//! version-detection technique (an Exchange build header, a NetScaler asset
//! hash) ships as a signed pack update. Probes never authenticate, never send
//! bodies and are capped per service.
//!
//! Trust: the bundled pack is part of the signed binary. Remote packs must be
//! Ed25519-signed by a trusted key and must have a higher `sequence` than the
//! active pack (no rollback).

use crate::contracts::{Assessment, Confidence, IntelTag, Observation, Outcome, Severity, Tier};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

pub const PACK_SCHEMA: u32 = 1;
const BUNDLED_PACK: &str = include_str!("../../../data/intel/pack.json");
const BUNDLED_KEYS: &str = include_str!("../../../data/intel/trusted-keys.txt");
pub const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

// ------------------------------------------------------------------- schema --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Cta {
    pub headline: String,
    pub body: String,
    pub button: String,
    pub url: String,
    pub email: String,
}

impl Default for Cta {
    fn default() -> Self {
        Self {
            headline: "Need help with these findings?".into(),
            body: "UBX Cloud's response team can patch, rotate keys and re-scan to confirm the fix, often the same day.".into(),
            button: "Engage UBX".into(),
            url: "https://ubxcloud.com".into(),
            email: "support@ubxcares.com".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Case-insensitive substring; `a|b` = any of.
    Contains,
    NotContains,
    /// Case-insensitive equality; `a|b` = any of.
    Equals,
    Present,
    Absent,
    /// Dotted numeric version compare against `value` (e.g. "9.8").
    VersionLt,
    VersionGe,
}

/// One condition over an observation field. Fields: service, product, version,
/// port, server, location, cookies, alpn, alt_svc, cert, banner, http_status,
/// tls (non-empty when a TLS handshake succeeded), header:<name>, fact:<name>
/// (set by fingerprint probes and version labels), any (all text).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Cond {
    pub field: String,
    pub op: Op,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Verdict {
    pub outcome: Outcome,
    pub confidence: Confidence,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Branch {
    pub when: Vec<Cond>,
    #[serde(flatten)]
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IntelRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub aka: Vec<String>,
    pub cves: Vec<String>,
    pub tier: Tier,
    #[serde(default)]
    pub exploited_in_wild: bool,
    #[serde(default)]
    pub kev_date_added: Option<String>,
    #[serde(default)]
    pub kev_due_date: Option<String>,
    #[serde(default)]
    pub ransomware_use: bool,
    pub severity: Severity,
    pub summary: String,
    pub limitations: String,
    pub remediation: String,
    #[serde(default)]
    pub references: Vec<String>,
    /// All must match for the rule to apply to an observation.
    pub applies: Vec<Cond>,
    /// First branch whose conditions all match decides the verdict.
    #[serde(default)]
    pub branches: Vec<Branch>,
    pub default: Verdict,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KevMatch {
    pub vendor: String,
    /// Any of these substrings in the KEV product (empty = any product).
    #[serde(default)]
    pub product: Vec<String>,
    /// Any of these substrings in the KEV name/description (empty = no filter).
    #[serde(default)]
    pub text: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Family {
    pub id: String,
    pub name: String,
    pub applies: Vec<Cond>,
    pub kev: Vec<KevMatch>,
    #[serde(default)]
    pub note: String,
}

/// What to read from a probe response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProbeExtract {
    /// "status" (numeric code), "header:<name>", "header_date:<name>" (an HTTP
    /// date header as YYYY-MM-DD), "body", or "body_gzip_mtime" (the build date
    /// a gzip asset's header carries, as YYYY-MM-DD UTC).
    pub from: String,
    /// Optional regex; the first capture group (or the whole match) is kept.
    #[serde(default)]
    pub regex: Option<String>,
    /// Fact name to store the value under (observation.facts).
    pub fact: String,
    /// Also copy the value into the observation: "version" or "product".
    #[serde(default)]
    pub set: Option<String>,
}

/// A safe, read-only HTTP request run during identification on matching services.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Probe {
    pub id: String,
    pub name: String,
    /// All must match (evaluated against what identification has so far,
    /// including facts from earlier probes, so probes can chain).
    pub applies: Vec<Cond>,
    /// "GET" or "HEAD" only.
    #[serde(default = "default_method")]
    pub method: String,
    /// Absolute path, e.g. "/EWS/Exchange.asmx". No scheme, host or CR/LF.
    pub path: String,
    pub extract: Vec<ProbeExtract>,
    /// When any extract yields a value, set the observation's product to this.
    #[serde(default)]
    pub product: Option<String>,
    /// Set the product only when a given fact was extracted (first match wins).
    #[serde(default)]
    pub products: Vec<ProductWhen>,
    /// Why this is safe to send (documentation, shown in `intel show`).
    #[serde(default)]
    pub safety: String,
    #[serde(default)]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProductWhen {
    pub fact: String,
    pub product: String,
}

fn default_method() -> String {
    "GET".into()
}

/// Human name for a version: first label whose conditions match is stored as
/// fact `version_label` (e.g. build 15.1.2507.39 -> "Exchange 2016 CU23").
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VersionLabel {
    pub when: Vec<Cond>,
    pub label: String,
    /// Optional support status stored as fact `support_status`.
    #[serde(default)]
    pub support: Option<String>,
}

/// Probes run per service at most (safety cap, independent of the pack).
pub const MAX_PROBES_PER_SERVICE: usize = 6;

impl Probe {
    pub fn validate(&self) -> Result<(), String> {
        let m = self.method.to_ascii_uppercase();
        if m != "GET" && m != "HEAD" {
            return Err(format!("probe {}: method {} not allowed (GET/HEAD only)", self.id, self.method));
        }
        if !self.path.starts_with('/') || self.path.contains("://") || self.path.chars().any(|c| c.is_control() || c == ' ') {
            return Err(format!(
                "probe {}: path must be an absolute path without spaces or control characters",
                self.id
            ));
        }
        if self.path.len() > 512 {
            return Err(format!("probe {}: path too long", self.id));
        }
        for e in &self.extract {
            if !(e.from == "status"
                || e.from == "body"
                || e.from == "body_gzip_mtime"
                || e.from.starts_with("header:")
                || e.from.starts_with("header_date:"))
            {
                return Err(format!("probe {}: extract.from {} unknown", self.id, e.from));
            }
            if let Some(r) = &e.regex {
                compile(r).map_err(|err| format!("probe {}: bad regex: {err}", self.id))?;
            }
            if let Some(t) = &e.set {
                if t != "version" && t != "product" {
                    return Err(format!("probe {}: extract.set must be version or product", self.id));
                }
            }
        }
        Ok(())
    }
}

/// Regexes from the pack are size-limited (signed content, but still bounded).
pub fn compile(r: &str) -> Result<regex::Regex, regex::Error> {
    regex::RegexBuilder::new(r).size_limit(1 << 20).dfa_size_limit(1 << 20).build()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KevEntry {
    pub cve: String,
    pub vendor: String,
    pub product: String,
    pub name: String,
    pub date_added: String,
    #[serde(default)]
    pub due_date: String,
    #[serde(default)]
    pub ransomware: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct IntelPack {
    pub schema: u32,
    pub pack_version: String,
    /// Strictly increasing; updates with a lower or equal sequence are refused.
    pub sequence: u64,
    pub generated_at: String,
    pub publisher: String,
    pub kev_catalog_version: Option<String>,
    pub kev_date_released: Option<String>,
    /// KEV entries added within this many days are tier "exploited".
    pub hot_window_days: i64,
    pub cta: Cta,
    pub rules: Vec<IntelRule>,
    pub families: Vec<Family>,
    /// Read-only fingerprint probes run during identification.
    pub probes: Vec<Probe>,
    pub version_labels: Vec<VersionLabel>,
    pub kev: Vec<KevEntry>,
    /// The mitigation pack in force with these definitions. Attached at load
    /// time, never part of the definitions file itself.
    #[serde(skip)]
    pub mitigations: Option<Arc<crate::mitigations::MitigationPack>>,
}

impl Default for IntelPack {
    fn default() -> Self {
        Self {
            schema: PACK_SCHEMA,
            pack_version: "0".into(),
            sequence: 0,
            generated_at: String::new(),
            publisher: "UBX Cloud".into(),
            kev_catalog_version: None,
            kev_date_released: None,
            hot_window_days: 180,
            cta: Cta::default(),
            rules: vec![],
            families: vec![],
            probes: vec![],
            version_labels: vec![],
            kev: vec![],
            mitigations: None,
        }
    }
}

impl IntelPack {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let p: IntelPack = serde_json::from_slice(bytes).map_err(|e| format!("intel pack is not valid JSON: {e}"))?;
        if p.schema != PACK_SCHEMA {
            return Err(format!("intel pack schema {} not supported (expected {PACK_SCHEMA})", p.schema));
        }
        for pr in &p.probes {
            pr.validate()?;
        }
        Ok(p)
    }

    /// Rules grouped by tier, for corpus views.
    pub fn rules_in(&self, tier: Tier) -> Vec<&IntelRule> {
        self.rules.iter().filter(|r| r.tier == tier).collect()
    }

    fn window_start(&self, today: chrono::NaiveDate) -> String {
        (today - chrono::Duration::days(self.hot_window_days.max(1)))
            .format("%Y-%m-%d")
            .to_string()
    }

    /// KEV counts per tier, for status lines.
    pub fn kev_counts(&self, today: chrono::NaiveDate) -> (usize, usize) {
        let start = self.window_start(today);
        let current = self.kev.iter().filter(|k| k.date_added >= start).count();
        (current, self.kev.len() - current)
    }
}

/// The pack compiled into this binary.
pub fn bundled() -> Arc<IntelPack> {
    static B: OnceLock<Arc<IntelPack>> = OnceLock::new();
    B.get_or_init(|| {
        let mut p = IntelPack::parse(BUNDLED_PACK.as_bytes()).expect("bundled intel pack must parse");
        p.mitigations = Some(crate::mitigations::bundled());
        Arc::new(p)
    })
    .clone()
}

// --------------------------------------------------------------- evaluation --

fn header<'a>(o: &'a Observation, name: &str) -> Option<&'a str> {
    o.http
        .as_ref()?
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn field_value(o: &Observation, field: &str) -> String {
    let http = o.http.as_ref();
    let tls = o.tls.as_ref();
    let s = |v: Option<&String>| v.cloned().unwrap_or_default();
    match field {
        "service" => s(o.service.as_ref()),
        "product" => s(o.product.as_ref()),
        "version" => s(o.version.as_ref()),
        "port" => o.port.to_string(),
        "server" => http.and_then(|h| h.server.clone()).unwrap_or_default(),
        "location" => http.and_then(|h| h.location.clone()).unwrap_or_default(),
        "http_status" => http.and_then(|h| h.status_line.clone()).unwrap_or_default(),
        "cookies" => header(o, "set-cookie-names").unwrap_or_default().to_string(),
        "alt_svc" => header(o, "alt-svc").unwrap_or_default().to_string(),
        "alpn" => tls.and_then(|t| t.alpn.clone()).unwrap_or_default(),
        "tls" => {
            if tls.is_some() {
                "yes".into()
            } else {
                String::new()
            }
        }
        "cert" => tls
            .map(|t| format!("{} {}", t.subject.clone().unwrap_or_default(), t.issuer.clone().unwrap_or_default()))
            .unwrap_or_default(),
        "banner" => s(o.banner.as_ref()),
        "any" => {
            let mut all = vec![
                s(o.service.as_ref()),
                s(o.product.as_ref()),
                s(o.version.as_ref()),
                s(o.banner.as_ref()),
            ];
            if let Some(h) = http {
                all.push(h.status_line.clone().unwrap_or_default());
                all.push(h.server.clone().unwrap_or_default());
                all.push(h.location.clone().unwrap_or_default());
                for (k, v) in &h.headers {
                    all.push(format!("{k}: {v}"));
                }
            }
            if let Some(t) = tls {
                all.push(t.subject.clone().unwrap_or_default());
                all.push(t.issuer.clone().unwrap_or_default());
            }
            all.join(" \u{1f} ")
        }
        f if f.starts_with("header:") => header(o, &f[7..]).unwrap_or_default().to_string(),
        f if f.starts_with("fact:") => o.facts.get(&f[5..]).cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let nums = |v: &str| -> Vec<u64> {
        v.split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    let (x, y) = (nums(a), nums(b));
    for i in 0..x.len().max(y.len()) {
        let o = x.get(i).unwrap_or(&0).cmp(y.get(i).unwrap_or(&0));
        if o != std::cmp::Ordering::Equal {
            return o;
        }
    }
    std::cmp::Ordering::Equal
}

pub fn cond_matches(o: &Observation, c: &Cond) -> bool {
    let v = field_value(o, &c.field);
    let low = v.to_ascii_lowercase();
    let alts = || c.value.split('|').map(|a| a.trim().to_ascii_lowercase()).filter(|a| !a.is_empty());
    match c.op {
        Op::Present => !v.trim().is_empty(),
        Op::Absent => v.trim().is_empty(),
        Op::Contains => alts().any(|a| low.contains(&a)),
        Op::NotContains => !alts().any(|a| low.contains(&a)),
        Op::Equals => alts().any(|a| low.trim() == a),
        Op::VersionLt => !v.is_empty() && version_cmp(&v, &c.value) == std::cmp::Ordering::Less,
        Op::VersionGe => !v.is_empty() && version_cmp(&v, &c.value) != std::cmp::Ordering::Less,
    }
}

pub fn all(o: &Observation, conds: &[Cond]) -> bool {
    conds.iter().all(|c| cond_matches(o, c))
}

fn kev_matches(k: &KevEntry, m: &KevMatch) -> bool {
    if !k.vendor.eq_ignore_ascii_case(&m.vendor) {
        return false;
    }
    let p = k.product.to_ascii_lowercase();
    if !m.product.is_empty() && !m.product.iter().any(|x| p.contains(&x.to_ascii_lowercase())) {
        return false;
    }
    if !m.text.is_empty() {
        let t = format!("{} {}", k.name, k.description).to_ascii_lowercase();
        if !m.text.iter().any(|x| t.contains(&x.to_ascii_lowercase())) {
            return false;
        }
    }
    true
}

fn observed(o: &Observation) -> String {
    let mut s = format!("{} {}", o.target(), o.service.as_deref().unwrap_or("unknown"));
    if let Some(p) = &o.product {
        s.push_str(&format!(" / {p}"));
        if let Some(v) = &o.version {
            s.push_str(&format!(" {v}"));
        }
    }
    if let Some(h) = &o.http {
        if let Some(sv) = &h.server {
            s.push_str(&format!("; Server: {sv}"));
        }
        for (k, v) in h.headers.iter().filter(|(k, _)| k != "server" && k != "location").take(5) {
            s.push_str(&format!("; {k}: {v}"));
        }
        if let Some(l) = &h.location {
            s.push_str(&format!("; Location: {l}"));
        }
    }
    if let Some(t) = &o.tls {
        s.push_str(&format!("; ALPN: {}", t.alpn.as_deref().unwrap_or("none")));
    }
    for (k, v) in o.facts.iter().filter(|(k, _)| k.starts_with("fp_") || *k == "version_label") {
        s.push_str(&format!("; {k}: {v}"));
    }
    s
}

/// `{version}`, `{product}` and `{fact:name}` in rule notes are filled from the observation.
pub fn render(template: &str, o: &Observation) -> String {
    if !template.contains('{') {
        return template.to_string();
    }
    let mut out = template
        .replace("{version}", o.version.as_deref().unwrap_or("unknown"))
        .replace("{product}", o.product.as_deref().unwrap_or("unknown"));
    while let Some(i) = out.find("{fact:") {
        let Some(j) = out[i..].find('}') else { break };
        let key = out[i + 6..i + j].to_string();
        let val = o.facts.get(&key).cloned().unwrap_or_else(|| "unknown".into());
        out.replace_range(i..i + j + 1, &val);
    }
    out
}

/// Store `version_label` / `support_status` facts from the pack's label table.
pub fn label_version(o: &mut Observation, pack: &IntelPack) {
    if let Some(l) = pack.version_labels.iter().find(|l| all(o, &l.when)) {
        o.facts.insert("version_label".into(), l.label.clone());
        if let Some(sup) = &l.support {
            o.facts.insert("support_status".into(), sup.clone());
        }
    }
}

/// Assess one observation against the pack. `today` sets the tier window.
pub fn assess(o: &Observation, pack: &IntelPack, today: chrono::NaiveDate) -> Vec<Assessment> {
    let mut out = Vec::new();
    let mut covered: Vec<&str> = Vec::new();
    let detector = format!("intel-pack@{}", pack.pack_version);

    for r in pack.rules.iter().filter(|r| all(o, &r.applies)) {
        let v = r
            .branches
            .iter()
            .find(|b| all(o, &b.when))
            .map(|b| &b.verdict)
            .unwrap_or(&r.default);
        covered.extend(r.cves.iter().map(String::as_str));
        let severity = match v.outcome {
            Outcome::NotApplicable | Outcome::NoFindingForCompletedChecks => Severity::Info,
            // Precondition not observed: worth a look, not an alarm.
            Outcome::Inconclusive | Outcome::NotAssessed => Severity::Low,
            _ => r.severity,
        };
        let aka = if r.aka.is_empty() {
            String::new()
        } else {
            format!(" ({})", r.aka.join(", "))
        };
        out.push(Assessment {
            check_id: format!("UBX-INTEL-{}", r.id.to_ascii_uppercase()),
            detector_version: detector.clone(),
            ip: o.ip,
            port: o.port,
            outcome: v.outcome,
            severity,
            confidence: v.confidence,
            title: format!("{}{aka}", r.name),
            evidence: format!("{} Observed: {}. {}", render(&v.note, o), observed(o), r.summary),
            limitations: r.limitations.clone(),
            cves: r.cves.clone(),
            references: r.references.clone(),
            remediation: r.remediation.clone(),
            observed_at: o.observed_at,
            intel: Some(IntelTag {
                tier: r.tier,
                exploited_in_wild: r.exploited_in_wild,
                kev_date_added: r.kev_date_added.clone(),
                kev_due_date: r.kev_due_date.clone(),
                ransomware_use: r.ransomware_use,
                pack_version: pack.pack_version.clone(),
            }),
        });
    }

    let start = pack.window_start(today);
    for f in pack.families.iter().filter(|f| all(o, &f.applies)) {
        let mut hits: Vec<&KevEntry> = pack
            .kev
            .iter()
            .filter(|k| f.kev.iter().any(|m| kev_matches(k, m)))
            .filter(|k| !covered.contains(&k.cve.as_str()))
            .collect();
        if hits.is_empty() {
            continue;
        }
        hits.sort_by(|a, b| b.date_added.cmp(&a.date_added));
        hits.dedup_by(|a, b| a.cve == b.cve);
        let (current, older): (Vec<&KevEntry>, Vec<&KevEntry>) = hits.iter().partition(|k| k.date_added >= start);
        let tier = if current.is_empty() {
            Tier::PreviouslyExploited
        } else {
            Tier::Exploited
        };
        let list: Vec<String> = hits
            .iter()
            .take(8)
            .map(|k| {
                format!(
                    "{} (KEV {}{}): {}",
                    k.cve,
                    k.date_added,
                    if k.ransomware { ", ransomware" } else { "" },
                    k.name
                )
            })
            .collect();
        let more = if hits.len() > 8 {
            format!("; +{} more", hits.len() - 8)
        } else {
            String::new()
        };
        let latest = hits[0];
        out.push(Assessment {
            check_id: format!("UBX-KEV-{}", f.id.to_ascii_uppercase()),
            detector_version: detector.clone(),
            ip: o.ip,
            port: o.port,
            outcome: Outcome::ExposedService,
            severity: if current.is_empty() { Severity::Medium } else { Severity::High },
            confidence: Confidence::Low,
            title: format!(
                "{}: {} currently exploited, {} previously exploited CVEs (CISA KEV)",
                f.name,
                current.len(),
                older.len()
            ),
            evidence: format!("Product family identified. Observed: {}. Known exploited: {}{more}. {}", observed(o), list.join("; "), f.note),
            limitations: "Matched on product family only; version and patch level were not determined, and some KEV entries need local access or a specific feature. Treat as a prioritised checklist, not as findings.".into(),
            cves: hits.iter().take(20).map(|k| k.cve.clone()).collect(),
            references: vec!["https://www.cisa.gov/known-exploited-vulnerabilities-catalog".into()],
            remediation: format!("Confirm the {} build is patched for each listed CVE (vendor advisories), newest first; restrict management/admin interfaces to trusted networks.", f.name),
            observed_at: o.observed_at,
            intel: Some(IntelTag {
                tier,
                exploited_in_wild: true,
                kev_date_added: Some(latest.date_added.clone()),
                kev_due_date: Some(latest.due_date.clone()).filter(|d| !d.is_empty()),
                ransomware_use: hits.iter().any(|k| k.ransomware),
                pack_version: pack.pack_version.clone(),
            }),
        });
    }
    out
}

// ----------------------------------------------------------------- building --

/// Turn a CISA KEV catalog plus the curated pack (rules, families, CTA) into a
/// publishable pack. Rule KEV fields are refreshed from the catalog, so a
/// "risky" rule whose CVE lands on KEV is upgraded to "hot" automatically.
pub fn build_pack(
    curated: &IntelPack,
    kev_catalog: &serde_json::Value,
    sequence: u64,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<IntelPack, String> {
    let list = kev_catalog
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .ok_or("KEV catalog has no 'vulnerabilities' array")?;
    let str_of = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut kev: Vec<KevEntry> = list
        .iter()
        .map(|v| KevEntry {
            cve: str_of(v, "cveID"),
            vendor: str_of(v, "vendorProject"),
            product: str_of(v, "product"),
            name: str_of(v, "vulnerabilityName"),
            date_added: str_of(v, "dateAdded"),
            due_date: str_of(v, "dueDate"),
            ransomware: str_of(v, "knownRansomwareCampaignUse").eq_ignore_ascii_case("known"),
            description: str_of(v, "shortDescription").chars().take(400).collect(),
        })
        .filter(|k| !k.cve.is_empty())
        .collect();
    if kev.is_empty() {
        return Err("KEV catalog is empty".into());
    }
    kev.sort_by(|a, b| b.date_added.cmp(&a.date_added).then(a.cve.cmp(&b.cve)));

    let mut pack = curated.clone();
    for r in &mut pack.rules {
        if let Some(k) = kev.iter().find(|k| r.cves.contains(&k.cve)) {
            r.kev_date_added = Some(k.date_added.clone());
            r.kev_due_date = Some(k.due_date.clone()).filter(|d| !d.is_empty());
            r.ransomware_use |= k.ransomware;
            r.exploited_in_wild = true;
            if r.tier == Tier::Risky {
                r.tier = Tier::Hot;
            }
        }
    }
    pack.schema = PACK_SCHEMA;
    pack.sequence = sequence;
    pack.pack_version = now.format("%Y.%m.%d.%H%M").to_string();
    pack.generated_at = now.to_rfc3339();
    pack.kev_catalog_version = kev_catalog.get("catalogVersion").and_then(|v| v.as_str()).map(String::from);
    pack.kev_date_released = kev_catalog.get("dateReleased").and_then(|v| v.as_str()).map(String::from);
    pack.kev = kev;
    Ok(pack)
}

// ------------------------------------------------------------------ signing --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Signature {
    pub alg: String,
    pub key_id: String,
    /// base64 Ed25519 signature over the exact pack.json bytes.
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TrustedKey {
    pub key_id: String,
    pub public: [u8; 32],
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// Parse "key_id base64-public-key" lines; `#` comments.
pub fn parse_trusted_keys(text: &str) -> Result<Vec<TrustedKey>, String> {
    use base64::Engine;
    let mut out = Vec::new();
    for line in text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
    {
        let (id, key) = line
            .split_once(char::is_whitespace)
            .ok_or_else(|| format!("bad trusted key line '{line}'"))?;
        let raw = b64().decode(key.trim()).map_err(|e| format!("key {id}: {e}"))?;
        let public: [u8; 32] = raw.try_into().map_err(|_| format!("key {id}: must be 32 bytes"))?;
        out.push(TrustedKey {
            key_id: id.to_string(),
            public,
        });
    }
    Ok(out)
}

pub fn bundled_keys() -> Vec<TrustedKey> {
    parse_trusted_keys(BUNDLED_KEYS).unwrap_or_default()
}

/// New signing key: returns (secret_b64, public_b64). Keep the secret offline.
pub fn keygen() -> (String, String) {
    use base64::Engine;
    let sk = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    (b64().encode(sk.to_bytes()), b64().encode(sk.verifying_key().to_bytes()))
}

pub fn sign(pack_bytes: &[u8], secret_b64: &str, key_id: &str) -> Result<Signature, String> {
    use base64::Engine;
    use ed25519_dalek::Signer;
    let raw = b64().decode(secret_b64.trim()).map_err(|e| format!("secret key: {e}"))?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| "secret key must be 32 bytes")?;
    let sk = ed25519_dalek::SigningKey::from_bytes(&bytes);
    Ok(Signature {
        alg: "ed25519".into(),
        key_id: key_id.into(),
        sig: b64().encode(sk.sign(pack_bytes).to_bytes()),
    })
}

/// Verify `pack_bytes` against `sig` using any trusted key with the same id.
pub fn verify(pack_bytes: &[u8], sig: &Signature, keys: &[TrustedKey]) -> Result<String, String> {
    use base64::Engine;
    use ed25519_dalek::Verifier;
    if sig.alg != "ed25519" {
        return Err(format!("unsupported signature algorithm {}", sig.alg));
    }
    let key = keys
        .iter()
        .find(|k| k.key_id == sig.key_id)
        .ok_or_else(|| format!("signing key '{}' is not trusted", sig.key_id))?;
    let raw = b64().decode(sig.sig.trim()).map_err(|e| format!("signature: {e}"))?;
    let s = ed25519_dalek::Signature::from_slice(&raw).map_err(|e| format!("signature: {e}"))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&key.public).map_err(|e| format!("trusted key {}: {e}", key.key_id))?;
    vk.verify(pack_bytes, &s)
        .map_err(|_| "signature does not match the pack (tampered or wrong key)".to_string())?;
    Ok(key.key_id.clone())
}

// ------------------------------------------------------------ store / update --

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IntelStatus {
    pub pack_version: String,
    pub sequence: u64,
    pub source: String,
    pub kev_catalog_version: Option<String>,
    pub generated_at: String,
    pub rules: usize,
    pub kev_entries: usize,
    /// The mitigation pack in force.
    #[serde(default)]
    pub mitigations: crate::mitigations::MitigationStatus,
}

impl IntelStatus {
    fn of(p: &IntelPack, source: String) -> Self {
        Self {
            mitigations: Default::default(),
            pack_version: p.pack_version.clone(),
            sequence: p.sequence,
            source,
            kev_catalog_version: p.kev_catalog_version.clone(),
            generated_at: p.generated_at.clone(),
            rules: p.rules.len(),
            kev_entries: p.kev.len(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePolicy {
    /// Only when the operator clicks Update / runs `intel update`.
    Manual,
    OnLaunch,
    /// At most once a day, checked at launch. The default.
    #[default]
    Daily,
}

/// Where UBX Cloud publishes the signed definition and mitigation packs.
pub const DEFAULT_FEED_URL: &str = "https://ubxcloud.com/contrascan/feed/v1";
pub const FEED_MANIFEST: &str = "manifest.json";
pub const FEED_DEFINITIONS: &str = "definitions.json";
pub const FEED_MITIGATIONS: &str = "mitigations.json";

/// Operator-controlled update settings (stored in the front end's settings).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct UpdateConfig {
    /// Feed directory URL. Empty means the UBX Cloud feed ([`DEFAULT_FEED_URL`]).
    /// To stop automatic checks set the policy to manual.
    pub feed_url: String,
    pub policy: UpdatePolicy,
    /// Additional "key_id base64" lines, e.g. for a self-hosted fork's feed.
    pub extra_trusted_keys: String,
    pub last_check: Option<String>,
}

impl UpdateConfig {
    pub fn trusted_keys(&self) -> Vec<TrustedKey> {
        let mut k = bundled_keys();
        k.extend(parse_trusted_keys(&self.extra_trusted_keys).unwrap_or_default());
        k
    }
    /// The feed in use, without a trailing slash.
    pub fn feed(&self) -> &str {
        let f = self.feed_url.trim().trim_end_matches('/');
        if f.is_empty() {
            DEFAULT_FEED_URL
        } else {
            f
        }
    }

    pub fn due(&self, now: chrono::DateTime<chrono::Utc>, at_launch: bool) -> bool {
        // Without a trusted key nothing downloaded could be accepted: do not ask.
        if self.trusted_keys().is_empty() {
            return false;
        }
        match self.policy {
            UpdatePolicy::Manual => false,
            UpdatePolicy::OnLaunch => at_launch,
            UpdatePolicy::Daily => self
                .last_check
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|t| now.signed_duration_since(t) > chrono::Duration::hours(24))
                .unwrap_or(true),
        }
    }
}

fn cache_paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("pack.json"), dir.join("pack.json.sig"))
}

/// The newest valid definitions: the cached signed update if it verifies and
/// is newer than the bundled pack, otherwise the bundled pack. The newest valid
/// mitigation pack is chosen the same way and attached.
pub fn load_active(cache_dir: &Path, keys: &[TrustedKey]) -> (Arc<IntelPack>, IntelStatus) {
    let b = bundled();
    let (pp, sp) = cache_paths(cache_dir);
    let mut chosen: Option<(IntelPack, String)> = None;
    if let (Ok(bytes), Ok(sig)) = (std::fs::read(&pp), std::fs::read(&sp)) {
        if let Ok(sig) = serde_json::from_slice::<Signature>(&sig) {
            if let Ok(key) = verify(&bytes, &sig, keys) {
                if let Ok(p) = IntelPack::parse(&bytes) {
                    if p.sequence > b.sequence {
                        chosen = Some((p, format!("update signed by {key}")));
                    }
                }
            }
        }
    }
    let (mut pack, source) = chosen.unwrap_or_else(|| ((*b).clone(), "bundled with this build".into()));
    let (m, ms) = crate::mitigations::load_active(cache_dir, keys);
    pack.mitigations = Some(m);
    let mut st = IntelStatus::of(&pack, source);
    st.mitigations = ms;
    (Arc::new(pack), st)
}

/// Install a downloaded pack after verification and rollback checks.
pub fn install(
    cache_dir: &Path,
    pack_bytes: &[u8],
    sig: &Signature,
    keys: &[TrustedKey],
    current_sequence: u64,
) -> Result<IntelStatus, String> {
    let key = verify(pack_bytes, sig, keys)?;
    let p = IntelPack::parse(pack_bytes)?;
    if p.sequence <= current_sequence {
        return Err(format!(
            "refusing pack sequence {} (active is {current_sequence}): not newer",
            p.sequence
        ));
    }
    std::fs::create_dir_all(cache_dir).map_err(|e| e.to_string())?;
    let (pp, sp) = cache_paths(cache_dir);
    std::fs::write(&pp, pack_bytes).map_err(|e| e.to_string())?;
    std::fs::write(&sp, serde_json::to_vec_pretty(sig).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(IntelStatus::of(&p, format!("update signed by {key}")))
}

// --------------------------------------------------------------------- feed --

/// One pack as listed in the feed manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ManifestFile {
    pub file: String,
    pub pack_version: String,
    pub sequence: u64,
    pub sha256: String,
    pub bytes: u64,
}

/// `manifest.json`: lets a client see that nothing changed without downloading
/// the packs, and lets a mirror check what it copied. It is a hint, not a
/// trust anchor: every pack is still verified against its own signature.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FeedManifest {
    pub schema: u32,
    pub generated_at: String,
    pub definitions: ManifestFile,
    pub mitigations: ManifestFile,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Describe a pair of packs for publication. Both must parse.
pub fn feed_manifest(definitions: &[u8], mitigations: &[u8], now: chrono::DateTime<chrono::Utc>) -> Result<FeedManifest, String> {
    let d = IntelPack::parse(definitions)?;
    let m = crate::mitigations::MitigationPack::parse(mitigations)?;
    Ok(FeedManifest {
        schema: 1,
        generated_at: now.to_rfc3339(),
        definitions: ManifestFile {
            file: FEED_DEFINITIONS.into(),
            pack_version: d.pack_version,
            sequence: d.sequence,
            sha256: sha256_hex(definitions),
            bytes: definitions.len() as u64,
        },
        mitigations: ManifestFile {
            file: FEED_MITIGATIONS.into(),
            pack_version: m.pack_version,
            sequence: m.sequence,
            sha256: sha256_hex(mitigations),
            bytes: mitigations.len() as u64,
        },
    })
}

/// What an update check did for one pack.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PackChange {
    Updated {
        version: String,
        signed_by: String,
    },
    UpToDate,
    /// The feed does not carry this pack, or its signature, yet.
    NotPublished,
    /// Downloaded and refused: bad signature, untrusted key, not a valid pack.
    Rejected(String),
    /// Could not be fetched.
    Failed(String),
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct UpdateReport {
    pub definitions: PackChange,
    pub mitigations: PackChange,
}

impl UpdateReport {
    pub fn changed(&self) -> bool {
        [&self.definitions, &self.mitigations]
            .iter()
            .any(|c| matches!(c, PackChange::Updated { .. }))
    }

    /// Something was refused or could not be fetched.
    pub fn problem(&self) -> bool {
        [&self.definitions, &self.mitigations]
            .iter()
            .any(|c| matches!(c, PackChange::Rejected(_) | PackChange::Failed(_)))
    }

    pub fn summary(&self) -> String {
        let one = |name: &str, c: &PackChange| match c {
            PackChange::Updated { version, .. } => format!("{name} updated to {version}."),
            PackChange::UpToDate => format!("{name} are up to date."),
            PackChange::NotPublished => format!("{name}: nothing published on the feed yet."),
            PackChange::Rejected(e) => format!("{name} refused: {e}."),
            PackChange::Failed(e) => format!("{name} not fetched: {e}."),
        };
        format!(
            "{} {}",
            one("Definitions", &self.definitions),
            one("Mitigations", &self.mitigations)
        )
    }
}

/// Result of one download attempt, as the update logic sees it.
#[derive(Debug, Clone, PartialEq)]
pub enum Fetched {
    Body(Vec<u8>),
    NotFound,
    Error(String),
}

/// Verifies and installs one downloaded pack: `Ok((version, signed_by))`.
type Installer<'a> = &'a dyn Fn(&[u8], &Signature) -> Result<(String, String), String>;

/// The update logic, with the transport supplied by the caller: `fetch(name,
/// max_bytes)` returns a file of the feed directory. The manifest is consulted
/// first so an unchanged feed costs one small request.
pub fn update_with(
    fetch: &dyn Fn(&str, usize) -> Fetched,
    keys: &[TrustedKey],
    cache_dir: &Path,
    current_definitions: u64,
    current_mitigations: u64,
) -> UpdateReport {
    let manifest: Option<FeedManifest> = match fetch(FEED_MANIFEST, 64 * 1024) {
        Fetched::Body(b) => serde_json::from_slice(&b).ok(),
        _ => None,
    };
    let one = |name: &str, max: usize, current: u64, listed: Option<&ManifestFile>, install: Installer<'_>| -> PackChange {
        if let Some(l) = listed.filter(|l| l.sequence != 0) {
            if l.sequence <= current {
                return PackChange::UpToDate;
            }
        }
        let body = match fetch(name, max) {
            Fetched::Body(b) => b,
            Fetched::NotFound => return PackChange::NotPublished,
            Fetched::Error(e) => return PackChange::Failed(e),
        };
        if let Some(l) = listed.filter(|l| !l.sha256.is_empty()) {
            if !l.sha256.eq_ignore_ascii_case(&sha256_hex(&body)) {
                return PackChange::Failed("the download does not match the feed manifest (mirror out of step, try again later)".into());
            }
        }
        let sig = match fetch(&format!("{name}.sig"), 4096) {
            Fetched::Body(b) => match serde_json::from_slice::<Signature>(&b) {
                Ok(s) => s,
                Err(e) => return PackChange::Rejected(format!("signature file: {e}")),
            },
            Fetched::NotFound => return PackChange::NotPublished,
            Fetched::Error(e) => return PackChange::Failed(e),
        };
        match install(&body, &sig) {
            Ok((version, signed_by)) => PackChange::Updated { version, signed_by },
            Err(e) if e.contains("not newer") => PackChange::UpToDate,
            Err(e) => PackChange::Rejected(e),
        }
    };
    let definitions = one(
        FEED_DEFINITIONS,
        32 * 1024 * 1024,
        current_definitions,
        manifest.as_ref().map(|m| &m.definitions),
        &|body, sig| {
            install(cache_dir, body, sig, keys, current_definitions).map(|st| {
                let by = st.source.trim_start_matches("update signed by ").to_string();
                (st.pack_version, by)
            })
        },
    );
    let mitigations = one(
        FEED_MITIGATIONS,
        4 * 1024 * 1024,
        current_mitigations,
        manifest.as_ref().map(|m| &m.mitigations),
        &|body, sig| {
            crate::mitigations::install(cache_dir, body, sig, keys, current_mitigations).map(|st| {
                let by = st.source.trim_start_matches("update signed by ").to_string();
                (st.pack_version, by)
            })
        },
    );
    UpdateReport { definitions, mitigations }
}

/// Check the feed and install whatever is signed and newer. Blocking.
#[cfg(feature = "online")]
pub fn update(cfg: &UpdateConfig, cache_dir: &Path, current_definitions: u64, current_mitigations: u64) -> Result<UpdateReport, String> {
    let base = cfg.feed().to_string();
    if !base.starts_with("https://") {
        return Err("intel feed must be https://".into());
    }
    let keys = cfg.trusted_keys();
    if keys.is_empty() {
        return Err("this build trusts no signing key yet, so downloaded packs cannot be accepted".into());
    }
    let agent = crate::net::http_agent(std::time::Duration::from_secs(30))?;
    let fetch = |name: &str, max: usize| -> Fetched {
        use std::io::Read;
        let url = format!("{base}/{name}");
        match agent.get(&url).call() {
            Ok(resp) => {
                let mut buf = Vec::new();
                match resp.into_reader().take(max as u64 + 1).read_to_end(&mut buf) {
                    Ok(_) if buf.len() > max => Fetched::Error(format!("{name} is larger than expected")),
                    Ok(_) => Fetched::Body(buf),
                    Err(e) => Fetched::Error(format!("{name}: {e}")),
                }
            }
            Err(ureq::Error::Status(404, _)) | Err(ureq::Error::Status(410, _)) => Fetched::NotFound,
            Err(e) => Fetched::Error(format!("{name}: {e}")),
        }
    };
    Ok(update_with(&fetch, &keys, cache_dir, current_definitions, current_mitigations))
}
