//! Local persistence: settings.json, tickets.json and secrets.
//!
//! Secrets live in Windows Credential Manager (service "UBX ContraScan").
//! Environment variables override them (useful for automation):
//!   CONTRASCAN_FRESHSERVICE_API_KEY, CONTRASCAN_BREVO_API_KEY,
//!   CONTRASCAN_SMTP_<RELAY_NAME>_PASSWORD
//! Secrets are never written to settings.json.

use contrascan_core::contracts::SpeedProfile;
use contrascan_core::ticketing::{DeliveryRecord, TicketingConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub fn config_dir() -> PathBuf {
    contrascan_core::paths::config_dir()
}

pub fn export_dir() -> PathBuf {
    contrascan_core::paths::export_dir()
}

/// Last report per target set, for "what changed". Local only.
pub fn history_dir() -> PathBuf {
    config_dir().join("history")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SavedNetwork {
    pub name: String,
    /// IP, CIDR or range list, as typed.
    pub targets: String,
    pub saved_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// One range per line, `#` comments. This is the operator's authorization record.
    pub authorized_scope: String,
    pub allow_non_public: bool,
    pub ticketing: TicketingConfig,
    pub last_targets: String,
    pub last_exclusions: String,
    /// Which edition saved `last_targets` and `last_exclusions`: "public", or "org:<name>".
    /// Empty in files written before 0.6.1. Addresses saved by one edition are never
    /// offered by another.
    pub last_scope_edition: String,
    pub last_profile: String,
    pub last_ports: String,
    pub speed: SpeedProfile,
    pub departments: Vec<(u64, String)>,
    /// Helpdesk ticketing. Only offered when an org profile provides it; off by default.
    pub ticketing_enabled: bool,
    /// Look up the public address of this connection once the terms are accepted.
    pub detect_wan_at_start: bool,
    /// Keep the last report per target set (locally) to show what changed next time.
    pub keep_history: bool,
    /// Networks the operator saved by name, for one-click scans from elsewhere.
    pub my_networks: Vec<SavedNetwork>,
    /// Threat-intel feed, policy and extra trusted keys (operator controlled).
    pub intel_update: contrascan_core::intel::UpdateConfig,
    /// When the operator last accepted the authorized-use terms on the splash screen.
    pub terms_accepted_at: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            authorized_scope:
                "# Ranges you are authorized to assess, one per line.\n# Scans of public addresses outside this list are refused.\n".into(),
            allow_non_public: true,
            ticketing: TicketingConfig::default(),
            last_targets: String::new(),
            last_exclusions: String::new(),
            last_scope_edition: String::new(),
            last_profile: "rapid-edge".into(),
            last_ports: String::new(),
            speed: SpeedProfile::Fast,
            departments: Vec::new(),
            ticketing_enabled: false,
            detect_wan_at_start: true,
            keep_history: true,
            my_networks: Vec::new(),
            intel_update: Default::default(),
            terms_accepted_at: None,
        }
    }
}

fn read_json<T: for<'de> Deserialize<'de> + Default>(name: &str) -> T {
    std::fs::read_to_string(config_dir().join(name))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_json<T: Serialize>(name: &str, v: &T) -> Result<(), String> {
    let dir = config_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let tmp = dir.join(format!("{name}.tmp"));
    std::fs::write(&tmp, serde_json::to_string_pretty(v).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join(name)).map_err(|e| e.to_string())
}

/// "public", or "org:<name>" when an organization profile is installed.
pub fn edition_tag(org_name: Option<&str>) -> String {
    match org_name {
        Some(n) => format!("org:{n}"),
        None => "public".into(),
    }
}

/// The last scan's addresses and exclusions, when this edition may offer them again.
/// The public edition only reuses what the public edition saved: a settings file left by an
/// organization edition (or by a version that did not record the edition) holds that
/// organization's ranges. An organization edition also accepts an unmarked file, which is
/// what every internal version before 0.6.1 wrote.
pub fn reusable_scope(s: &Settings, org_name: Option<&str>) -> (String, String) {
    let same = s.last_scope_edition == edition_tag(org_name);
    if same || (org_name.is_some() && s.last_scope_edition.is_empty()) {
        (s.last_targets.clone(), s.last_exclusions.clone())
    } else {
        (String::new(), String::new())
    }
}

pub fn load_settings() -> Settings {
    read_json("settings.json")
}
pub fn save_settings(s: &Settings) -> Result<(), String> {
    write_json("settings.json", s)
}
pub fn load_deliveries() -> BTreeMap<String, DeliveryRecord> {
    read_json("tickets.json")
}
pub fn save_deliveries(d: &BTreeMap<String, DeliveryRecord>) -> Result<(), String> {
    write_json("tickets.json", d)
}

// ------------------------------------------------------------------ secrets --

pub const FRESHSERVICE_KEY: &str = "freshservice_api_key";
pub const BREVO_KEY: &str = "brevo_api_key";
pub fn smtp_secret_name(relay: &str) -> String {
    format!("smtp:{relay}")
}

fn env_name(name: &str) -> String {
    let n: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect();
    if let Some(rest) = n.strip_prefix("SMTP_") {
        format!("CONTRASCAN_SMTP_{rest}_PASSWORD")
    } else {
        format!("CONTRASCAN_{n}")
    }
}

pub fn secret_env_hint(name: &str) -> String {
    env_name(name)
}

pub fn get_secret(name: &str) -> Option<String> {
    if let Ok(v) = std::env::var(env_name(name)) {
        if !v.trim().is_empty() {
            return Some(v);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(e) = keyring::Entry::new("UBX ContraScan", name) {
            if let Ok(v) = e.get_password() {
                return Some(v);
            }
        }
    }
    None
}

pub fn set_secret(name: &str, value: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let e = keyring::Entry::new("UBX ContraScan", name).map_err(|e| e.to_string())?;
        if value.is_empty() {
            let _ = e.delete_credential();
            return Ok(());
        }
        e.set_password(value).map_err(|e| format!("Credential Manager: {e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = value;
        Err(format!(
            "credential storage is Windows-only; set the {} environment variable",
            env_name(name)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved(edition: &str) -> Settings {
        Settings {
            last_targets: "203.0.113.0/24".into(),
            last_exclusions: "203.0.113.7".into(),
            last_scope_edition: edition.into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_public_edition_never_offers_addresses_saved_by_an_organization_edition() {
        let none = (String::new(), String::new());
        let kept = ("203.0.113.0/24".to_string(), "203.0.113.7".to_string());
        assert_eq!(reusable_scope(&saved("org:Example MSP"), None), none);
        assert_eq!(reusable_scope(&saved(""), None), none, "an unmarked file may be an internal one");
        assert_eq!(reusable_scope(&saved("public"), None), kept);
    }

    #[test]
    fn an_organization_edition_keeps_its_own_and_unmarked_addresses_only() {
        let none = (String::new(), String::new());
        let kept = ("203.0.113.0/24".to_string(), "203.0.113.7".to_string());
        assert_eq!(reusable_scope(&saved("org:Example MSP"), Some("Example MSP")), kept);
        assert_eq!(reusable_scope(&saved(""), Some("Example MSP")), kept);
        assert_eq!(reusable_scope(&saved("public"), Some("Example MSP")), none);
        assert_eq!(reusable_scope(&saved("org:Other"), Some("Example MSP")), none);
    }

    #[test]
    fn a_settings_file_from_before_the_edition_marker_still_loads() {
        let s: Settings = serde_json::from_str(r#"{"last_targets":"198.51.100.0/24","keep_history":false}"#).unwrap();
        assert_eq!(s.last_targets, "198.51.100.0/24");
        assert!(s.last_scope_edition.is_empty());
        assert!(!s.keep_history);
    }
}
