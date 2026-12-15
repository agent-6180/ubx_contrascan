//! Mitigation pack: what to do about what the definitions find.
//!
//! Definitions say what is exposed and how urgent it is. Mitigations say how
//! to fix it. They ship as a second signed pack so guidance can change the day
//! a vendor ships a patch, without touching detection.
//!
//! A mitigation is text keyed by check id. It replaces the remediation line of
//! every matching result. It is data from the feed: validated, length capped,
//! and never interpreted. Signing, trusted keys and rollback protection are the
//! same as for the definitions pack ([`crate::intel`]).

use crate::contracts::Assessment;
use crate::intel::{verify, Signature, TrustedKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

pub const MITIGATION_SCHEMA: u32 = 1;
const BUNDLED: &str = include_str!("../../../data/intel/mitigations.json");
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 2000;
const MAX_STEPS: usize = 12;
const MAX_TEXT: usize = 600;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Mitigation {
    /// The check this applies to, exactly as it appears in results.
    pub check_id: String,
    pub cves: Vec<String>,
    /// The permanent fix, in order.
    pub fix: Vec<String>,
    /// What to do until the fix can be applied.
    pub interim: Vec<String>,
    /// After fixing: clean up and look for signs of compromise.
    pub after: Vec<String>,
    /// How to confirm the fix.
    pub verify: String,
    pub references: Vec<String>,
    /// Date this entry last changed (YYYY-MM-DD).
    pub updated: String,
}

fn steps(items: &[String]) -> String {
    match items {
        [one] => one.clone(),
        many => many
            .iter()
            .enumerate()
            .map(|(i, s)| format!("{}) {s}", i + 1))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

impl Mitigation {
    /// One line, in the order an operator acts: fix, stopgap, aftercare, check.
    pub fn render(&self) -> String {
        let mut parts = Vec::new();
        if !self.fix.is_empty() {
            parts.push(steps(&self.fix));
        }
        if !self.interim.is_empty() {
            parts.push(format!("Until then: {}", steps(&self.interim)));
        }
        if !self.after.is_empty() {
            parts.push(format!("Afterwards: {}", steps(&self.after)));
        }
        if !self.verify.is_empty() {
            parts.push(format!("To confirm: {}", self.verify));
        }
        parts.join(" ")
    }

    fn validate(&self) -> Result<(), String> {
        let id = &self.check_id;
        let ok_id = (3..=64).contains(&id.len())
            && id.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
            && !id.starts_with('-');
        if !ok_id {
            return Err(format!("mitigation check_id '{id}' is not a check id"));
        }
        if self.fix.is_empty() && self.interim.is_empty() {
            return Err(format!("mitigation {id}: needs at least one fix or interim step"));
        }
        let texts = self
            .fix
            .iter()
            .chain(&self.interim)
            .chain(&self.after)
            .chain(std::iter::once(&self.verify));
        for t in texts {
            if t.len() > MAX_TEXT {
                return Err(format!("mitigation {id}: a step is longer than {MAX_TEXT} characters"));
            }
            if t.chars().any(|c| c.is_control()) {
                return Err(format!("mitigation {id}: control characters are not allowed"));
            }
        }
        if self.fix.iter().chain(&self.interim).chain(&self.after).any(|t| t.trim().is_empty()) {
            return Err(format!("mitigation {id}: empty step"));
        }
        for list in [&self.fix, &self.interim, &self.after] {
            if list.len() > MAX_STEPS {
                return Err(format!("mitigation {id}: more than {MAX_STEPS} steps in one list"));
            }
        }
        if let Some(r) = self.references.iter().find(|r| !r.starts_with("https://")) {
            return Err(format!("mitigation {id}: reference '{r}' is not https"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MitigationPack {
    pub schema: u32,
    pub pack_version: String,
    /// Strictly increasing; updates with a lower or equal sequence are refused.
    pub sequence: u64,
    pub generated_at: String,
    pub publisher: String,
    pub mitigations: Vec<Mitigation>,
}

impl MitigationPack {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BYTES {
            return Err("mitigation pack is too large".into());
        }
        let p: MitigationPack = serde_json::from_slice(bytes).map_err(|e| format!("mitigation pack is not valid JSON: {e}"))?;
        if p.schema != MITIGATION_SCHEMA {
            return Err(format!(
                "mitigation pack schema {} not supported (expected {MITIGATION_SCHEMA})",
                p.schema
            ));
        }
        if p.mitigations.len() > MAX_ENTRIES {
            return Err(format!("mitigation pack has more than {MAX_ENTRIES} entries"));
        }
        let mut seen = HashSet::new();
        for m in &p.mitigations {
            m.validate()?;
            if !seen.insert(m.check_id.as_str()) {
                return Err(format!("mitigation {} appears twice", m.check_id));
            }
        }
        Ok(p)
    }

    pub fn get(&self, check_id: &str) -> Option<&Mitigation> {
        self.mitigations.iter().find(|m| m.check_id == check_id)
    }

    /// Replace the remediation text of every result this pack has guidance for.
    pub fn apply(&self, assessments: &mut [Assessment]) {
        for a in assessments {
            if let Some(m) = self.get(&a.check_id) {
                a.remediation = m.render();
            }
        }
    }
}

/// The mitigation pack compiled into this binary.
pub fn bundled() -> Arc<MitigationPack> {
    static B: OnceLock<Arc<MitigationPack>> = OnceLock::new();
    B.get_or_init(|| Arc::new(MitigationPack::parse(BUNDLED.as_bytes()).expect("bundled mitigation pack must parse")))
        .clone()
}

/// Stamp a curated pack with a version and sequence, ready to sign.
pub fn build_pack(curated: &MitigationPack, sequence: u64, now: chrono::DateTime<chrono::Utc>) -> MitigationPack {
    MitigationPack {
        schema: MITIGATION_SCHEMA,
        pack_version: now.format("%Y.%m.%d.%H%M").to_string(),
        sequence,
        generated_at: now.to_rfc3339(),
        ..curated.clone()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MitigationStatus {
    pub pack_version: String,
    pub sequence: u64,
    pub source: String,
    pub entries: usize,
}

impl MitigationStatus {
    fn of(p: &MitigationPack, source: String) -> Self {
        Self {
            pack_version: p.pack_version.clone(),
            sequence: p.sequence,
            source,
            entries: p.mitigations.len(),
        }
    }
}

fn cache_paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("mitigations.json"), dir.join("mitigations.json.sig"))
}

/// The newest valid pack: the cached signed update if it verifies and is newer
/// than the bundled one, otherwise the bundled pack.
pub fn load_active(cache_dir: &Path, keys: &[TrustedKey]) -> (Arc<MitigationPack>, MitigationStatus) {
    let b = bundled();
    let (pp, sp) = cache_paths(cache_dir);
    if let (Ok(bytes), Ok(sig)) = (std::fs::read(&pp), std::fs::read(&sp)) {
        if let Ok(sig) = serde_json::from_slice::<Signature>(&sig) {
            if let Ok(key) = verify(&bytes, &sig, keys) {
                if let Ok(p) = MitigationPack::parse(&bytes) {
                    if p.sequence > b.sequence {
                        let st = MitigationStatus::of(&p, format!("update signed by {key}"));
                        return (Arc::new(p), st);
                    }
                }
            }
        }
    }
    let st = MitigationStatus::of(&b, "bundled with this build".into());
    (b, st)
}

/// Install a downloaded pack after verification and rollback checks.
pub fn install(
    cache_dir: &Path,
    pack_bytes: &[u8],
    sig: &Signature,
    keys: &[TrustedKey],
    current_sequence: u64,
) -> Result<MitigationStatus, String> {
    let key = verify(pack_bytes, sig, keys)?;
    let p = MitigationPack::parse(pack_bytes)?;
    if p.sequence <= current_sequence {
        return Err(format!(
            "refusing mitigation pack sequence {} (active is {current_sequence}): not newer",
            p.sequence
        ));
    }
    std::fs::create_dir_all(cache_dir).map_err(|e| e.to_string())?;
    let (pp, sp) = cache_paths(cache_dir);
    std::fs::write(&pp, pack_bytes).map_err(|e| e.to_string())?;
    std::fs::write(&sp, serde_json::to_vec_pretty(sig).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(MitigationStatus::of(&p, format!("update signed by {key}")))
}
