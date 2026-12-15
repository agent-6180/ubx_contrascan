//! ASN -> announced prefix proposals.
//!
//! A lookup proposes candidate ranges with provenance and a timestamp. It never
//! grants authorization: the operator must explicitly authorize ranges before a
//! scan (docs/ARCHITECTURE.md section 2). IPv4 prefixes only for now.
//!
//! No network is compiled in. Organizations that want one-click presets ship a
//! dated snapshot in their org profile (see [`crate::org`]).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AsnSnapshot {
    pub asn: u32,
    pub holder: String,
    pub prefixes: Vec<String>,
    pub source: String,
    pub source_url: String,
    pub retrieved_at: DateTime<Utc>,
    /// True when this is a saved snapshot (org profile) rather than a live lookup.
    pub bundled: bool,
}

pub fn parse_asn(input: &str) -> Option<u32> {
    let t = input.trim();
    let t = t
        .strip_prefix("AS")
        .or_else(|| t.strip_prefix("as"))
        .or_else(|| t.strip_prefix("As"))
        .unwrap_or(t);
    t.trim().parse().ok().filter(|&n| n > 0)
}

/// Extract IPv4 prefixes from a RIPEstat `announced-prefixes` response.
pub fn parse_ripestat_prefixes(body: &serde_json::Value) -> Result<Vec<String>, String> {
    let list = body
        .pointer("/data/prefixes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "unexpected RIPEstat response: no data.prefixes".to_string())?;
    let mut v: Vec<String> = list
        .iter()
        .filter_map(|p| p.get("prefix").and_then(|x| x.as_str()))
        .filter(|p| !p.contains(':'))
        .map(String::from)
        .collect();
    v.sort();
    v.dedup();
    Ok(v)
}

#[cfg(feature = "online")]
pub fn lookup_online(asn: u32) -> Result<AsnSnapshot, String> {
    let agent = crate::net::http_agent(std::time::Duration::from_secs(15))?;
    let get = |url: &str| -> Result<serde_json::Value, String> {
        agent
            .get(url)
            .call()
            .map_err(|e| format!("RIPEstat request failed: {e}"))?
            .into_json::<serde_json::Value>()
            .map_err(|e| format!("RIPEstat response not JSON: {e}"))
    };
    let url = format!("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}");
    let body = get(&url)?;
    let prefixes = parse_ripestat_prefixes(&body)?;
    let holder = get(&format!("https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}"))
        .ok()
        .and_then(|v| v.pointer("/data/holder").and_then(|h| h.as_str()).map(String::from))
        .unwrap_or_else(|| "unknown holder".to_string());
    Ok(AsnSnapshot {
        asn,
        holder,
        prefixes,
        source: "RIPEstat announced-prefixes (live)".into(),
        source_url: url,
        retrieved_at: Utc::now(),
        bundled: false,
    })
}

/// Live lookup, falling back to `saved` (a dated snapshot, clearly marked) when offline.
pub fn lookup(asn: u32, saved: Option<&AsnSnapshot>) -> Result<AsnSnapshot, String> {
    #[cfg(feature = "online")]
    {
        match lookup_online(asn) {
            Ok(s) => return Ok(s),
            Err(e) => {
                if let Some(s) = saved.filter(|s| s.asn == asn) {
                    return Ok(AsnSnapshot {
                        source: format!("{} - live lookup failed: {e}", s.source),
                        ..s.clone()
                    });
                }
                return Err(e);
            }
        }
    }
    #[allow(unreachable_code)]
    saved
        .filter(|s| s.asn == asn)
        .cloned()
        .ok_or_else(|| format!("AS{asn}: no saved snapshot and online lookup is disabled"))
}
