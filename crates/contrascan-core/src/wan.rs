//! "What is my public address, and which network is it part of?"
//!
//! Used by the simple target choices in the front ends. Three independent
//! pieces, each best effort and each labelled with where it came from:
//!
//! 1. The public IPv4 address this machine appears from, asked of public
//!    IP-echo services until two of them agree.
//! 2. The registry record (RDAP) for that address: the block it was assigned
//!    in and to whom. This is what "my network block" means.
//! 3. The BGP origin (RIPEstat): announcing ASN and its holder, for display.
//!
//! Nothing here authorizes a scan. A detected block is only offered when it is
//! small enough to plausibly belong to one organization; an ISP-sized block is
//! reported but never offered. The operator still has to state that the
//! addresses are theirs.
//!
//! Detection also tells the front end whether a scan of that address is an
//! inside view (see [`Vantage`]), which matters: a router answers its own
//! public address differently from inside than it does to the internet.

use crate::scope::{is_non_public, Ipv4Range, TargetSet};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

/// IPv4-only echo services, asked in order. Each returns the caller's address
/// as plain text. Two matching answers are required.
///
/// UBX Cloud's own echo comes first (ubxcloud.com has no IPv6 address, and the
/// server does not log these requests). One independent service has to agree
/// with it: a single source cannot tell when a connection leaves through more
/// than one address, and a wrong answer here would point a scan at someone else.
pub const ECHO_SERVICES: &[(&str, &str)] = &[
    ("ubxcloud.com", "https://ubxcloud.com/contrascan/ip"),
    ("ipify.org", "https://api.ipify.org"),
    ("icanhazip.com", "https://ipv4.icanhazip.com"),
];

/// A detected block larger than this (a /22) is treated as an ISP or carrier
/// allocation, not "my network". Smaller blocks can still be a provider pool:
/// the registrant's name is always shown next to the offer.
pub const MAX_OFFERED_RANGE: u64 = 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegisteredNet {
    pub range: Ipv4Range,
    /// Registry network name, e.g. "EXAMPLE-NET-1".
    pub name: String,
    /// Registrant organization when the registry publishes one.
    pub org: Option<String>,
    /// Registry allocation type, e.g. "DIRECT ALLOCATION", "REASSIGNMENT".
    pub kind: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WanInfo {
    pub ip: Ipv4Addr,
    /// Echo services that returned `ip`.
    pub sources: Vec<String>,
    /// Local address used to reach the internet, when it could be read.
    pub local_ip: Option<IpAddr>,
    pub registered: Option<RegisteredNet>,
    pub bgp_prefix: Option<String>,
    pub asn: Option<u32>,
    pub as_holder: Option<String>,
    pub detected_at: DateTime<Utc>,
    /// Lookups that failed; shown to the operator, never hidden.
    pub notes: Vec<String>,
}

impl WanInfo {
    /// True when this machine holds the public address itself (no NAT in between).
    pub fn direct(&self) -> bool {
        self.local_ip == Some(IpAddr::V4(self.ip))
    }

    /// "Example Org (AS64500)" style one-liner; empty when nothing is known.
    pub fn network_label(&self) -> String {
        let who = self
            .registered
            .as_ref()
            .and_then(|r| r.org.clone().or_else(|| Some(r.name.clone())))
            .or_else(|| self.as_holder.clone())
            .unwrap_or_default();
        match (who.is_empty(), self.asn) {
            (false, Some(n)) => format!("{who} (AS{n})"),
            (false, None) => who,
            (true, Some(n)) => format!("AS{n}"),
            (true, None) => String::new(),
        }
    }
}

// ------------------------------------------------------------------ parsing --

/// Accept a bare IPv4 address (with surrounding whitespace) or `{"ip": "..."}`.
/// Anything else, including non-public addresses, is rejected.
pub fn parse_ip_reply(body: &str) -> Option<Ipv4Addr> {
    let t = body.trim();
    if t.len() > 256 {
        return None;
    }
    let ip: Ipv4Addr = t.parse().ok().or_else(|| {
        serde_json::from_str::<serde_json::Value>(t)
            .ok()
            .and_then(|v| v.get("ip").and_then(|x| x.as_str()).and_then(|s| s.trim().parse().ok()))
    })?;
    if is_non_public(ip) || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return None;
    }
    Some(ip)
}

/// Pick the address at least two services agree on; with a single answer, use
/// it and say so. Disagreement without a majority is an error (for example a
/// multi-WAN router balancing each request over a different link).
pub fn decide(replies: &[(String, Ipv4Addr)]) -> Result<(Ipv4Addr, Vec<String>), String> {
    if replies.is_empty() {
        return Err("no IP-echo service answered".into());
    }
    let mut best: Option<(Ipv4Addr, Vec<String>)> = None;
    for (_, ip) in replies {
        let who: Vec<String> = replies.iter().filter(|(_, x)| x == ip).map(|(s, _)| s.clone()).collect();
        if best.as_ref().map(|(_, w)| who.len() > w.len()).unwrap_or(true) {
            best = Some((*ip, who));
        }
    }
    let (ip, who) = best.expect("non-empty");
    if who.len() >= 2 || replies.len() == 1 {
        return Ok((ip, who));
    }
    let seen: Vec<String> = replies.iter().map(|(s, ip)| format!("{s} says {ip}")).collect();
    Err(format!(
        "IP-echo services disagree ({}). This connection may use more than one public address: enter the one to scan.",
        seen.join(", ")
    ))
}

fn vcard_fn(entity: &serde_json::Value) -> Option<String> {
    entity
        .pointer("/vcardArray/1")?
        .as_array()?
        .iter()
        .find(|p| p.get(0).and_then(|x| x.as_str()) == Some("fn"))
        .and_then(|p| p.get(3))
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Read an RDAP `ip network` object (RFC 9083). IPv4 only.
pub fn parse_rdap_network(body: &serde_json::Value, source: &str) -> Result<RegisteredNet, String> {
    let addr = |key: &str| -> Result<Ipv4Addr, String> {
        body.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.split('/').next().unwrap_or(s).trim())
            .ok_or_else(|| format!("RDAP response has no {key}"))?
            .parse()
            .map_err(|_| format!("RDAP {key} is not an IPv4 address"))
    };
    let range = Ipv4Range::new(addr("startAddress")?, addr("endAddress")?);
    let text = |key: &str| {
        body.get(key)
            .and_then(|v| v.as_str())
            .map(|s| crate::sanitize_remote_text(s.as_bytes(), 80))
    };
    let entities = body.get("entities").and_then(|e| e.as_array()).cloned().unwrap_or_default();
    let has_role = |e: &serde_json::Value, role: &str| {
        e.get("roles")
            .and_then(|r| r.as_array())
            .map(|r| r.iter().any(|x| x.as_str() == Some(role)))
            .unwrap_or(false)
    };
    let org = entities
        .iter()
        .find(|e| has_role(e, "registrant"))
        .and_then(vcard_fn)
        .map(|s| crate::sanitize_remote_text(s.as_bytes(), 80));
    Ok(RegisteredNet {
        range,
        name: text("name").unwrap_or_else(|| text("handle").unwrap_or_default()),
        org,
        kind: text("type"),
        source: source.to_string(),
    })
}

/// Read RIPEstat `network-info`: (announced prefix, origin ASN).
pub fn parse_ripestat_network_info(body: &serde_json::Value) -> (Option<String>, Option<u32>) {
    let prefix = body
        .pointer("/data/prefix")
        .and_then(|v| v.as_str())
        .filter(|p| crate::scope::parse_token(p).is_ok())
        .map(String::from);
    let asn = body
        .pointer("/data/asns/0")
        .and_then(|v| v.as_str().map(String::from).or_else(|| v.as_u64().map(|n| n.to_string())))
        .and_then(|s| crate::asn::parse_asn(&s));
    (prefix, asn)
}

// -------------------------------------------------------------- range offer --

#[derive(Debug, Clone, PartialEq)]
pub enum RangeOffer {
    /// Small enough to be one organization's block: offered as a one-click choice.
    Offer { range: Ipv4Range, addresses: u64, name: String },
    /// An ISP, carrier or cloud block. Shown for context, never offered.
    TooLarge { addresses: u64, name: String },
    /// No registry answer.
    Unknown,
}

pub fn offer_range(w: &WanInfo) -> RangeOffer {
    let Some(r) = &w.registered else {
        return RangeOffer::Unknown;
    };
    let addresses = r.range.len();
    let name = r.org.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| r.name.clone());
    if !r.range.contains(u32::from(w.ip)) {
        return RangeOffer::Unknown;
    }
    if addresses <= 1 {
        return RangeOffer::Unknown;
    }
    if addresses > MAX_OFFERED_RANGE {
        return RangeOffer::TooLarge { addresses, name };
    }
    RangeOffer::Offer {
        range: r.range,
        addresses,
        name,
    }
}

// ------------------------------------------------------------------ vantage --

/// Where the scan is looking from, relative to its targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Vantage {
    /// The scanner sits behind (or on) one of the addresses it is scanning.
    Inside,
    /// The scanner's own public address is not a target: a real outside view.
    Outside,
    /// The public address of this connection is not known.
    Unknown,
    /// Every target is a private address: a look around the local network, not a view from the internet.
    Local,
}

impl Vantage {
    pub fn label(self) -> &'static str {
        match self {
            Vantage::Inside => "inside view",
            Vantage::Outside => "outside view",
            Vantage::Unknown => "vantage unknown",
            Vantage::Local => "local network view",
        }
    }
}

pub fn vantage(wan: Option<&WanInfo>, targets: &TargetSet) -> Vantage {
    if targets.all_non_public() {
        return Vantage::Local;
    }
    match wan {
        None => Vantage::Unknown,
        Some(w) if targets.contains(w.ip) => Vantage::Inside,
        Some(_) => Vantage::Outside,
    }
}

/// Coverage caveat recorded in the report for an inside-view scan.
pub fn inside_caveat(ip: Ipv4Addr) -> String {
    format!(
        "Inside view: this scan ran from the network behind {ip}, which is one of its targets. Routers and firewalls \
         often answer their own public address differently from inside: their admin, DNS or VPN ports can look open \
         when the internet cannot reach them, and port forwards can look closed when the internet can. Repeat from \
         another network (a phone hotspot or a cloud server) before relying on this result."
    )
}

/// Coverage note for a scan whose vantage was never checked.
pub fn unknown_vantage_note() -> String {
    "Vantage not checked: the public address of this connection was not looked up. If the scan ran from inside one \
     of the target networks, the result can differ from what the internet sees."
        .to_string()
}

/// Local address this machine would use to reach `towards`. No packet is sent.
pub fn local_ip_towards(towards: Ipv4Addr) -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect((towards, 9)).ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

// ------------------------------------------------------------------- online --

/// Detect the public address, then enrich it. Blocking; a few seconds.
#[cfg(feature = "online")]
pub fn detect() -> Result<WanInfo, String> {
    use std::io::Read;
    let agent = crate::net::http_agent(std::time::Duration::from_secs(6))?;
    let mut replies: Vec<(String, Ipv4Addr)> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    for (name, url) in ECHO_SERVICES {
        match agent.get(url).call() {
            Ok(resp) => {
                let mut body = String::new();
                let _ = resp.into_reader().take(512).read_to_string(&mut body);
                match parse_ip_reply(&body) {
                    Some(ip) => replies.push((name.to_string(), ip)),
                    None => notes.push(format!("{name}: reply was not a public IPv4 address")),
                }
            }
            Err(e) => notes.push(format!("{name}: {e}")),
        }
        if decide(&replies).map(|(_, who)| who.len() >= 2).unwrap_or(false) {
            break;
        }
    }
    let (ip, sources) = decide(&replies).map_err(|e| {
        if notes.is_empty() {
            e
        } else {
            format!("{e} ({})", notes.join("; "))
        }
    })?;
    if sources.len() < 2 {
        notes.push("only one IP-echo service answered: treat the address as unconfirmed".into());
    }

    Ok(describe(&agent, ip, sources, notes))
}

/// Registry and BGP context for an address that is already known. Blocking.
#[cfg(feature = "online")]
pub fn lookup(ip: Ipv4Addr) -> Result<WanInfo, String> {
    if is_non_public(ip) {
        return Err(format!("{ip} is not a public address"));
    }
    let agent = crate::net::http_agent(std::time::Duration::from_secs(6))?;
    Ok(describe(&agent, ip, Vec::new(), Vec::new()))
}

#[cfg(feature = "online")]
fn describe(agent: &ureq::Agent, ip: Ipv4Addr, sources: Vec<String>, mut notes: Vec<String>) -> WanInfo {
    let json = |url: &str| -> Result<serde_json::Value, String> {
        agent
            .get(url)
            .call()
            .map_err(|e| e.to_string())?
            .into_json::<serde_json::Value>()
            .map_err(|e| e.to_string())
    };
    let registered = match json(&format!("https://rdap.org/ip/{ip}")).and_then(|v| parse_rdap_network(&v, "RDAP (rdap.org)")) {
        Ok(r) => Some(r),
        Err(e) => {
            notes.push(format!("registry lookup failed: {e}"));
            None
        }
    };
    let (bgp_prefix, asn) = match json(&format!("https://stat.ripe.net/data/network-info/data.json?resource={ip}")) {
        Ok(v) => parse_ripestat_network_info(&v),
        Err(e) => {
            notes.push(format!("BGP origin lookup failed: {e}"));
            (None, None)
        }
    };
    let as_holder = asn.and_then(|n| {
        json(&format!("https://stat.ripe.net/data/as-overview/data.json?resource=AS{n}"))
            .ok()
            .and_then(|v| {
                v.pointer("/data/holder")
                    .and_then(|h| h.as_str())
                    .map(|s| crate::sanitize_remote_text(s.as_bytes(), 80))
            })
    });
    WanInfo {
        ip,
        sources,
        local_ip: local_ip_towards(ip),
        registered,
        bgp_prefix,
        asn,
        as_holder,
        detected_at: Utc::now(),
        notes,
    }
}
