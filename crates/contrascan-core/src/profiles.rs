//! Versioned port profiles. The list of ports is always shown to the operator;
//! a profile name alone is never the contract (docs/UX_SPEC.md section 2).

use crate::scope::ScopeError;

pub struct PortProfile {
    pub id: &'static str,
    pub version: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub ports: &'static [u16],
}

/// Edge appliances, remote access, management planes and commonly abused services.
/// 2026.12.2 adds what edge routers answer on: BGP (179), NETCONF over SSH (830), the
/// MikroTik bandwidth test (2000), Cisco Smart Install (4786), TR-069 (7547), Winbox (8291)
/// and the RouterOS API (8728, 8729).
const RAPID_EDGE: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 143, 179, 389, 443, 445, 465, 587, 636, 830, 993, 995, 1194, 1433, 1521, 1723, 2000, 2049, 2082, 2083,
    2087, 2375, 2376, 3128, 3306, 3389, 4433, 4443, 4786, 5432, 5900, 5985, 5986, 6180, 6379, 6443, 7443, 7547, 8000, 8006, 8008, 8080,
    8081, 8291, 8443, 8728, 8729, 8888, 9000, 9090, 9200, 9392, 9401, 9443, 10000, 10443, 11211, 27017,
];

/// Wider TCP set for comprehensive sweeps.
const COMPREHENSIVE: &[u16] = &[
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 82, 88, 106, 110, 111, 113, 119, 135, 139, 143, 179, 199, 389, 427, 443, 444, 445,
    465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 636, 646, 873, 902, 990, 993, 995, 1025, 1080, 1194, 1433, 1521, 1723, 1755, 1900,
    2000, 2049, 2082, 2083, 2087, 2121, 2222, 2375, 2376, 2717, 3000, 3128, 3260, 3268, 3306, 3389, 3986, 4433, 4443, 4899, 5000, 5001,
    5060, 5061, 5432, 5631, 5666, 5800, 5900, 5985, 5986, 6000, 6001, 6180, 6379, 6443, 6646, 7070, 7443, 8000, 8006, 8008, 8009, 8080,
    8081, 8088, 8443, 8888, 9000, 9090, 9100, 9200, 9392, 9401, 9443, 9999, 10000, 10443, 11211, 15000, 27017, 32768, 49152, 49153, 49154,
];

/// Inside a network: file sharing, remote desktop, directory services, printers,
/// hypervisors, storage, databases and device admin pages.
const LOCAL_NETWORK: &[u16] = &[
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515, 548, 554, 587, 593, 631, 636, 873, 902, 993, 995,
    1433, 1521, 1883, 2049, 2375, 2376, 2379, 3000, 3260, 3268, 3306, 3389, 4786, 5000, 5001, 5060, 5432, 5480, 5601, 5900, 5985, 5986,
    6379, 6443, 7547, 8000, 8006, 8080, 8081, 8291, 8443, 8888, 9000, 9090, 9100, 9200, 9392, 9401, 9443, 10000, 10250, 11211, 27017,
];

pub const PROFILES: &[PortProfile] = &[
    PortProfile {
        id: "rapid-edge",
        version: "2026.12.2",
        name: "Rapid Edge",
        description: "Edge/VPN appliances, edge routers, remote access, management planes, exposed databases and Veeam (6180, 9392, 9401).",
        ports: RAPID_EDGE,
    },
    PortProfile {
        id: "local-network",
        version: "2026.12.1",
        name: "Local Network",
        description: "Inside a network: file sharing, remote desktop, directory services, printers, hypervisors, storage, databases and device admin pages.",
        ports: LOCAL_NETWORK,
    },
    PortProfile {
        id: "comprehensive",
        version: "2026.12.1",
        name: "Comprehensive",
        description: "Broader TCP set. Still not a full 65,535-port sweep; use a custom 1-65535 spec for that.",
        ports: COMPREHENSIVE,
    },
    PortProfile {
        id: "web",
        version: "2026.12.1",
        name: "Web only",
        description: "HTTP/HTTPS and common alternates.",
        ports: &[80, 443, 4443, 8000, 8080, 8443, 9443, 10443],
    },
];

pub fn profile(id: &str) -> Option<&'static PortProfile> {
    PROFILES.iter().find(|p| p.id.eq_ignore_ascii_case(id))
}

/// Parse `22,80,443,8000-8010`. Strict: invalid tokens are errors.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, ScopeError> {
    let mut out = Vec::new();
    for part in spec.split(|c: char| c == ',' || c.is_whitespace()) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let bad = |why: &str| ScopeError::Invalid(part.to_string(), why.to_string());
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().map_err(|_| bad("bad port range start"))?;
            let b: u16 = b.trim().parse().map_err(|_| bad("bad port range end"))?;
            if a == 0 || b < a {
                return Err(bad("port range must be 1..=65535 and ascending"));
            }
            out.extend(a..=b);
        } else {
            let p: u16 = part.parse().map_err(|_| bad("bad port"))?;
            if p == 0 {
                return Err(bad("port 0 is not valid"));
            }
            out.push(p);
        }
    }
    out.sort_unstable();
    out.dedup();
    if out.is_empty() {
        return Err(ScopeError::Invalid(spec.to_string(), "no ports given".to_string()));
    }
    Ok(out)
}

/// Resolve `--profile` or `--ports` into a concrete list and label.
pub fn resolve_ports(profile_id: Option<&str>, ports: Option<&str>) -> Result<(String, Vec<u16>), ScopeError> {
    match (ports, profile_id) {
        (Some(spec), _) if !spec.trim().is_empty() => Ok(("custom".to_string(), parse_ports(spec)?)),
        (_, Some(id)) => {
            let p = profile(id).ok_or_else(|| ScopeError::Invalid(id.to_string(), "unknown profile".to_string()))?;
            Ok((format!("{}@{}", p.id, p.version), p.ports.to_vec()))
        }
        _ => {
            let p = &PROFILES[0];
            Ok((format!("{}@{}", p.id, p.version), p.ports.to_vec()))
        }
    }
}

/// Ports where a TLS handshake is the most likely first exchange.
pub fn tls_likely(port: u16) -> bool {
    matches!(
        port,
        443 | 465 | 636 | 993 | 995 | 2083 | 2087 | 2376 | 4433 | 4443 | 5061 | 5986 | 6443 | 7443 | 8443 | 9443 | 10443
    )
}
