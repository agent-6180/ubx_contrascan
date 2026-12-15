//! Optional organization profile.
//!
//! The public build knows no networks and shows no helpdesk integration. An
//! organization that runs ContraScan as an internal tool drops an
//! `org-profile.json` next to the executable (or in the config directory) to
//! add its own one-click network presets and ticketing defaults. The profile is
//! data the operator controls; it is never downloaded and never part of the
//! public source tree.
//!
//! A preset is a convenience, not authorization: preset ranges still pass
//! through the same engine-enforced authorization as typed targets.

use crate::asn::AsnSnapshot;
use crate::scope::parse_token;
use crate::ticketing::TicketingConfig;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const ORG_PROFILE_FILE: &str = "org-profile.json";
pub const ORG_PROFILE_ENV: &str = "CONTRASCAN_ORG_PROFILE";
pub const ORG_SCHEMA: u32 = 1;

/// One-click network preset: a named list of prefixes, usually one ASN.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OrgPreset {
    pub label: String,
    /// 0 when the preset is a plain list of ranges rather than an ASN.
    pub asn: u32,
    pub holder: String,
    pub prefixes: Vec<String>,
    pub source: String,
    pub source_url: String,
    pub retrieved_at: Option<DateTime<Utc>>,
}

impl OrgPreset {
    pub fn snapshot(&self) -> AsnSnapshot {
        AsnSnapshot {
            asn: self.asn,
            holder: self.holder.clone(),
            prefixes: self.prefixes.clone(),
            source: if self.source.is_empty() {
                "org profile snapshot".into()
            } else {
                self.source.clone()
            },
            source_url: self.source_url.clone(),
            retrieved_at: self.retrieved_at.unwrap_or(DateTime::<Utc>::UNIX_EPOCH),
            bundled: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OrgProfile {
    pub schema: u32,
    /// Shown in the UI, e.g. "Example MSP".
    pub name: String,
    pub presets: Vec<OrgPreset>,
    /// Present = the helpdesk ticket integration is offered, with these defaults.
    pub ticketing: Option<TicketingConfig>,
    /// Per-scan address cap for this organization (the public default is lower).
    pub max_addresses: Option<u64>,
}

impl OrgProfile {
    pub fn parse(text: &str) -> Result<Self, String> {
        let p: OrgProfile = serde_json::from_str(text).map_err(|e| format!("org profile: {e}"))?;
        if p.schema != ORG_SCHEMA {
            return Err(format!("org profile: schema {} is not supported (expected {ORG_SCHEMA})", p.schema));
        }
        if p.name.trim().is_empty() {
            return Err("org profile: name is required".into());
        }
        for preset in &p.presets {
            if preset.label.trim().is_empty() {
                return Err("org profile: every preset needs a label".into());
            }
            if preset.prefixes.is_empty() {
                return Err(format!("org profile: preset '{}' has no prefixes", preset.label));
            }
            for x in &preset.prefixes {
                parse_token(x).map_err(|e| format!("org profile: preset '{}': {e}", preset.label))?;
            }
        }
        Ok(p)
    }

    pub fn preset_for_asn(&self, asn: u32) -> Option<&OrgPreset> {
        self.presets.iter().find(|p| p.asn == asn && asn != 0)
    }
}

/// Where a profile is looked for, in order.
pub fn candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(p) = std::env::var(ORG_PROFILE_ENV) {
        if !p.trim().is_empty() {
            v.push(PathBuf::from(p));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            v.push(dir.join(ORG_PROFILE_FILE));
        }
    }
    v.push(crate::paths::config_dir().join(ORG_PROFILE_FILE));
    v
}

pub fn load_from(path: &Path) -> Result<OrgProfile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    OrgProfile::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The first profile found. `Ok(None)` is the public edition; an unreadable or
/// invalid profile is an error the front end must show rather than ignore.
pub fn load() -> Result<Option<(OrgProfile, PathBuf)>, String> {
    for c in candidates() {
        if c.is_file() {
            return load_from(&c).map(|p| Some((p, c)));
        }
    }
    Ok(None)
}
