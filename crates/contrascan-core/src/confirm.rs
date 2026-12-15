//! Operator confirmations: "I checked this on the host and it is fixed."
//!
//! Patch level cannot be seen from the network, so a patched server keeps
//! matching a check whose precondition is still exposed. A confirmation lets
//! the operator record what they verified on the host. It is their statement,
//! never a scan result: the row keeps its tier, outcome and evidence, and the
//! statement travels next to it in every report.
//!
//! A confirmation covers exactly what was on screen when it was made. It
//! lapses by itself when the check lists a CVE it did not list then, when the
//! endpoint reports a different product or version, or when the scan starts
//! showing the flaw directly.

use crate::contracts::{Assessment, Confirmation, Observation, Outcome};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const CONFIRM_FILE: &str = "confirmed-fixed.json";
pub const CONFIRM_SCHEMA: u32 = 1;
/// Longest note kept, in characters.
pub const NOTE_MAX: usize = 400;

/// Rows a confirmation makes sense for: a named flaw whose patch state the scan
/// could not see. A verified finding was seen directly, and a plain exposure is
/// visible from the network: fix those and scan again.
pub fn confirmable(a: &Assessment) -> bool {
    matches!(a.outcome, Outcome::PotentiallyAffected | Outcome::ExposedService) && !a.cves.is_empty()
}

/// Product and version an endpoint reported, as compared between scans.
pub fn observed_of(services: &[Observation], ip: IpAddr, port: u16) -> String {
    services
        .iter()
        .find(|o| o.ip == ip && o.port == port)
        .map(|o| {
            [o.product.as_deref(), o.version.as_deref()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default()
}

/// One line, no control characters, bounded.
fn clean_note(note: &str) -> String {
    let flat: String = note.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    flat.chars().take(NOTE_MAX).collect()
}

/// Record that `a` was checked on the host and is fixed. The note says how it was
/// checked and is required: a confirmation nobody can retrace is worth nothing.
pub fn confirm(a: &Assessment, services: &[Observation], by: &str, note: &str, at: DateTime<Utc>) -> Result<Confirmation, String> {
    if !confirmable(a) {
        return Err(match a.outcome {
            Outcome::VerifiedFinding => "The scan shows this directly. Fix it and scan again.".into(),
            Outcome::PotentiallyAffected | Outcome::ExposedService => {
                "This is an exposure, not a patch question. Close it or restrict it, then scan again.".into()
            }
            _ => "Only findings can be confirmed fixed.".to_string(),
        });
    }
    let note = clean_note(note);
    if note.is_empty() {
        return Err("Say how it was checked on the host, for example the update or build number.".into());
    }
    let mut cves = a.cves.clone();
    cves.sort();
    cves.dedup();
    Ok(Confirmation {
        check_id: a.check_id.clone(),
        ip: a.ip,
        port: a.port,
        title: a.title.clone(),
        cves,
        observed: observed_of(services, a.ip, a.port),
        confirmed_by: clean_note(by),
        confirmed_at: at,
        note,
        lapsed: None,
    })
}

/// Why `c` no longer covers `a`. None = it applies.
pub fn lapse_reason(c: &Confirmation, a: &Assessment, services: &[Observation]) -> Option<String> {
    if a.outcome == Outcome::VerifiedFinding {
        return Some("the scan now shows this directly".into());
    }
    if !confirmable(a) {
        return Some("the finding no longer names a CVE".into());
    }
    let new: Vec<&str> = a.cves.iter().filter(|x| !c.cves.contains(x)).map(String::as_str).collect();
    if !new.is_empty() {
        let shown = new.iter().take(4).copied().collect::<Vec<_>>().join(", ");
        let more = if new.len() > 4 {
            format!(" and {} more", new.len() - 4)
        } else {
            String::new()
        };
        return Some(format!("{shown}{more} listed since it was confirmed"));
    }
    let now = observed_of(services, a.ip, a.port);
    if now != c.observed {
        return Some(match (c.observed.is_empty(), now.is_empty()) {
            (false, true) => format!(
                "the service was not identified this time (it reported {} when confirmed)",
                c.observed
            ),
            (true, _) => format!("the service now reports {now} (it was not identified when confirmed)"),
            (false, false) => format!("the service now reports {now} (it reported {} when confirmed)", c.observed),
        });
    }
    None
}

/// The stored confirmations that are about findings in this result set, each
/// marked with why it lapsed when it has. A confirmation about a row that is no
/// longer a finding is left out: there is nothing for it to say.
pub fn evaluate(stored: &[Confirmation], assessments: &[Assessment], services: &[Observation]) -> Vec<Confirmation> {
    let mut out: Vec<Confirmation> = Vec::new();
    for c in stored {
        let Some(a) = assessments.iter().find(|a| c.is_about(a)) else {
            continue;
        };
        if !matches!(
            a.outcome,
            Outcome::VerifiedFinding | Outcome::PotentiallyAffected | Outcome::ExposedService
        ) {
            continue;
        }
        if out.iter().any(|x| x.is_about(a)) {
            continue;
        }
        let mut c = c.clone();
        c.lapsed = lapse_reason(&c, a, services);
        out.push(c);
    }
    out.sort_by(|a, b| (a.ip, a.port, &a.check_id).cmp(&(b.ip, b.port, &b.check_id)));
    out
}

/// The operator's confirmations on this PC.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ConfirmStore {
    pub schema: u32,
    pub items: Vec<Confirmation>,
}

impl ConfirmStore {
    pub fn get(&self, check_id: &str, ip: IpAddr, port: u16) -> Option<&Confirmation> {
        self.items.iter().find(|c| c.ip == ip && c.port == port && c.check_id == check_id)
    }

    /// Add, or replace the one about the same check on the same endpoint.
    pub fn put(&mut self, mut c: Confirmation) {
        c.lapsed = None;
        self.items
            .retain(|x| !(x.ip == c.ip && x.port == c.port && x.check_id == c.check_id));
        self.items.push(c);
        self.items
            .sort_by(|a, b| (a.ip, a.port, &a.check_id).cmp(&(b.ip, b.port, &b.check_id)));
    }

    /// Returns how many were removed.
    pub fn remove(&mut self, check_id: &str, ip: IpAddr, port: u16) -> usize {
        let before = self.items.len();
        self.items.retain(|x| !(x.ip == ip && x.port == port && x.check_id == check_id));
        before - self.items.len()
    }
}

/// The signed-in user, recorded as who confirmed.
pub fn operator() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "operator".into())
}

pub fn store_path() -> PathBuf {
    crate::paths::config_dir().join(CONFIRM_FILE)
}

/// Read the store. A missing file is an empty store. A file that cannot be read
/// as a store is set aside next to itself, never overwritten, and reported: with
/// it out of the way every row goes back to what the scan says.
pub fn load_from(path: &Path) -> (ConfirmStore, Option<String>) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (ConfirmStore::default(), None),
        Err(e) => {
            return (
                ConfirmStore::default(),
                Some(format!("Confirmations not loaded ({}: {e})", path.display())),
            )
        }
    };
    let parsed: Result<ConfirmStore, String> = serde_json::from_str::<ConfirmStore>(&text)
        .map_err(|e| e.to_string())
        .and_then(|s| {
            if s.schema == CONFIRM_SCHEMA {
                Ok(s)
            } else {
                Err(format!("schema {} is not supported", s.schema))
            }
        });
    match parsed {
        Ok(mut s) => {
            for c in &mut s.items {
                c.lapsed = None;
            }
            (s, None)
        }
        Err(e) => {
            let aside = path.with_extension("unreadable.json");
            let moved = std::fs::rename(path, &aside).is_ok();
            (
                ConfirmStore::default(),
                Some(format!(
                    "Confirmations not loaded ({e}){}",
                    if moved {
                        format!("; the file was set aside as {}", aside.display())
                    } else {
                        String::new()
                    }
                )),
            )
        }
    }
}

pub fn save_to(path: &Path, store: &ConfirmStore) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    let mut s = store.clone();
    s.schema = CONFIRM_SCHEMA;
    for c in &mut s.items {
        c.lapsed = None;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn load() -> (ConfirmStore, Option<String>) {
    load_from(&store_path())
}

pub fn save(store: &ConfirmStore) -> Result<(), String> {
    save_to(&store_path(), store)
}
