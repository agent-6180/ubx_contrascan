//! Target parsing, exclusions and authorization.
//!
//! Targets are kept as merged IPv4 ranges and enumerated lazily, so an ASN-sized
//! scope never materializes millions of objects. Parsing is strict: a typo is an
//! error, never a silent fallback to some default address.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    #[error("invalid target '{0}': {1}")]
    Invalid(String, String),
    #[error("scope is empty after exclusions")]
    Empty,
    #[error("scope has {count} addresses, above the limit of {limit}; raise --max-addresses if intended")]
    TooLarge { count: u64, limit: u64 },
    #[error("not authorized: {0}")]
    NotAuthorized(String),
}

/// Inclusive IPv4 range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Ipv4Range {
    pub start: u32,
    pub end: u32,
}

impl Ipv4Range {
    pub fn new(a: Ipv4Addr, b: Ipv4Addr) -> Self {
        let (x, y) = (u32::from(a), u32::from(b));
        Self {
            start: x.min(y),
            end: x.max(y),
        }
    }
    pub fn single(a: Ipv4Addr) -> Self {
        Self::new(a, a)
    }
    pub fn len(&self) -> u64 {
        self.end as u64 - self.start as u64 + 1
    }
    pub fn is_empty(&self) -> bool {
        false
    }
    pub fn contains(&self, ip: u32) -> bool {
        ip >= self.start && ip <= self.end
    }
    pub fn covers(&self, other: &Ipv4Range) -> bool {
        other.start >= self.start && other.end <= self.end
    }
}

impl fmt::Display for Ipv4Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (a, b) = (Ipv4Addr::from(self.start), Ipv4Addr::from(self.end));
        if self.start == self.end {
            return write!(f, "{a}");
        }
        // Print as CIDR when the range is exactly one aligned block.
        let n = self.len();
        if n.is_power_of_two() {
            let bits = n.trailing_zeros();
            if bits < 32 && self.start & ((1u32 << bits) - 1) == 0 {
                return write!(f, "{a}/{}", 32 - bits);
            }
            if bits == 32 {
                return write!(f, "0.0.0.0/0");
            }
        }
        write!(f, "{a}-{b}")
    }
}

/// Parse one token: `a.b.c.d`, `a.b.c.d/nn`, `a.b.c.d-e.f.g.h` or `a.b.c.d-nn` (last-octet shorthand).
pub fn parse_token(token: &str) -> Result<Ipv4Range, ScopeError> {
    let t = token.trim();
    let bad = |why: &str| ScopeError::Invalid(t.to_string(), why.to_string());
    if t.is_empty() {
        return Err(bad("empty"));
    }
    if let Some((ip, prefix)) = t.split_once('/') {
        let ip: Ipv4Addr = ip.trim().parse().map_err(|_| bad("bad IPv4 address"))?;
        let prefix: u8 = prefix.trim().parse().map_err(|_| bad("bad prefix length"))?;
        if prefix > 32 {
            return Err(bad("prefix length must be 0..=32"));
        }
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let net = u32::from(ip) & mask;
        let end = net | !mask;
        return Ok(Ipv4Range { start: net, end });
    }
    if let Some((a, b)) = t.split_once('-') {
        let a: Ipv4Addr = a.trim().parse().map_err(|_| bad("bad range start"))?;
        let b = b.trim();
        let b: Ipv4Addr = if let Ok(full) = b.parse::<Ipv4Addr>() {
            full
        } else if let Ok(last) = b.parse::<u8>() {
            let o = a.octets();
            Ipv4Addr::new(o[0], o[1], o[2], last)
        } else {
            return Err(bad("bad range end"));
        };
        if u32::from(b) < u32::from(a) {
            return Err(bad("range end is before start"));
        }
        return Ok(Ipv4Range::new(a, b));
    }
    if t.contains(':') {
        return Err(bad("IPv6 targets are not supported yet (pending M2.1)"));
    }
    if t.chars().any(|c| c.is_ascii_alphabetic()) {
        return Err(bad("hostnames are not supported yet; resolve and authorize the address"));
    }
    let ip: Ipv4Addr = t.parse().map_err(|_| bad("bad IPv4 address"))?;
    Ok(Ipv4Range::single(ip))
}

/// Split free text on commas, semicolons and whitespace; ignore `#` comments.
pub fn split_spec(spec: &str) -> Vec<String> {
    spec.lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(|l| l.split(|c: char| c == ',' || c == ';' || c.is_whitespace()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_spec(spec: &str) -> Result<Vec<Ipv4Range>, ScopeError> {
    split_spec(spec).iter().map(|t| parse_token(t)).collect()
}

/// Sort and merge overlapping/adjacent ranges.
pub fn merge(mut v: Vec<Ipv4Range>) -> Vec<Ipv4Range> {
    v.sort();
    let mut out: Vec<Ipv4Range> = Vec::with_capacity(v.len());
    for r in v {
        if let Some(last) = out.last_mut() {
            if r.start as u64 <= last.end as u64 + 1 {
                last.end = last.end.max(r.end);
                continue;
            }
        }
        out.push(r);
    }
    out
}

/// Remove `excl` from merged `incl`.
pub fn subtract(incl: &[Ipv4Range], excl: &[Ipv4Range]) -> Vec<Ipv4Range> {
    let excl = merge(excl.to_vec());
    let mut out = Vec::new();
    for r in incl {
        let mut cur_start = r.start as u64;
        let end = r.end as u64;
        for e in &excl {
            let (es, ee) = (e.start as u64, e.end as u64);
            if ee < cur_start || es > end {
                continue;
            }
            if es > cur_start {
                out.push(Ipv4Range {
                    start: cur_start as u32,
                    end: (es - 1) as u32,
                });
            }
            cur_start = ee + 1;
            if cur_start > end {
                break;
            }
        }
        if cur_start <= end {
            out.push(Ipv4Range {
                start: cur_start as u32,
                end: end as u32,
            });
        }
    }
    out
}

/// Address blocks that are never valid scan destinations.
pub fn never_scan() -> Vec<(Ipv4Range, &'static str)> {
    let p = |s: &str| parse_token(s).expect("static range");
    vec![
        (p("0.0.0.0/8"), "'this network'"),
        (p("224.0.0.0/4"), "multicast"),
        (p("240.0.0.0/4"), "reserved / broadcast"),
    ]
}

/// The blocks [`is_non_public`] covers, as text.
pub const NON_PUBLIC_BLOCKS: [&str; 6] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
];

/// Non-public address space: loopback, RFC 1918, CGNAT, link-local.
pub fn is_non_public(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || {
        let o = ip.octets();
        o[0] == 100 && (o[1] & 0xC0) == 64
    }
}

/// Immutable, validated set of addresses to probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSet {
    pub inputs: Vec<String>,
    pub exclusions: Vec<String>,
    ranges: Vec<Ipv4Range>,
    count: u64,
    /// Human-readable notes about adjustments (e.g. removed multicast).
    pub notes: Vec<String>,
}

pub const DEFAULT_MAX_ADDRESSES: u64 = 1 << 18; // 262,144 (a /14)
/// Per-scan cap without an org profile: a /16. Enough for one organization, far short of a provider.
pub const PUBLIC_MAX_ADDRESSES: u64 = 1 << 16;

impl TargetSet {
    pub fn parse(targets: &str, exclusions: &str, max_addresses: u64) -> Result<Self, ScopeError> {
        let inputs = split_spec(targets);
        let excl_inputs = split_spec(exclusions);
        let incl = merge(parse_spec(targets)?);
        let mut excl = parse_spec(exclusions)?;
        let mut notes = Vec::new();
        for (r, why) in never_scan() {
            if incl.iter().any(|i| i.start <= r.end && i.end >= r.start) {
                notes.push(format!("removed {r} ({why}) from scope"));
                excl.push(r);
            }
        }
        let ranges = merge(subtract(&incl, &excl));
        let count: u64 = ranges.iter().map(|r| r.len()).sum();
        if count == 0 {
            return Err(ScopeError::Empty);
        }
        if count > max_addresses {
            return Err(ScopeError::TooLarge {
                count,
                limit: max_addresses,
            });
        }
        Ok(Self {
            inputs,
            exclusions: excl_inputs,
            ranges,
            count,
            notes,
        })
    }

    /// True when no target is a public address (private, loopback, link-local or carrier NAT only).
    pub fn all_non_public(&self) -> bool {
        let private: Vec<Ipv4Range> = NON_PUBLIC_BLOCKS.iter().map(|s| parse_token(s).expect("static")).collect();
        !self.ranges.is_empty() && subtract(&self.ranges, &merge(private)).is_empty()
    }

    pub fn ranges(&self) -> &[Ipv4Range] {
        &self.ranges
    }
    pub fn len(&self) -> u64 {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        self.ranges.iter().any(|r| r.contains(v))
    }
    /// Lazy iteration over every address in scope.
    pub fn iter(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.ranges
            .iter()
            .flat_map(|r| (r.start as u64..=r.end as u64).map(|v| Ipv4Addr::from(v as u32)))
    }
}

/// One authorized range and where that authorization came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedRange {
    pub range: Ipv4Range,
    pub source: String,
}

/// Ranges the operator has declared they are authorized to assess.
///
/// An ASN lookup proposes candidates; it never grants authorization by itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    pub ranges: Vec<AuthorizedRange>,
    /// Allow loopback / RFC 1918 / CGNAT / link-local without listing them.
    pub allow_non_public: bool,
}

impl Authorization {
    pub fn new(allow_non_public: bool) -> Self {
        Self {
            ranges: Vec::new(),
            allow_non_public,
        }
    }

    pub fn add_spec(&mut self, spec: &str, source: &str) -> Result<(), ScopeError> {
        for r in parse_spec(spec)? {
            self.ranges.push(AuthorizedRange {
                range: r,
                source: source.to_string(),
            });
        }
        Ok(())
    }

    /// Parse an authorized-scope file: one range per line, `#` comments, optional
    /// `range  # note` trailing comments.
    pub fn add_file_contents(&mut self, text: &str, source: &str) -> Result<(), ScopeError> {
        self.add_spec(text, source)
    }

    fn merged(&self) -> Vec<Ipv4Range> {
        merge(self.ranges.iter().map(|a| a.range).collect())
    }

    /// Every address in `targets` must be authorized. Returns the uncovered pieces on failure.
    pub fn check(&self, targets: &TargetSet) -> Result<Vec<String>, Vec<Ipv4Range>> {
        let mut allowed = self.merged();
        if self.allow_non_public {
            for s in NON_PUBLIC_BLOCKS {
                allowed.push(parse_token(s).expect("static"));
            }
            allowed = merge(allowed);
        }
        let uncovered = subtract(targets.ranges(), &allowed);
        if !uncovered.is_empty() {
            return Err(uncovered);
        }
        // Report which sources authorized the scope.
        let mut used: Vec<String> = Vec::new();
        for t in targets.ranges() {
            for a in &self.ranges {
                if a.range.start <= t.end && a.range.end >= t.start {
                    let s = format!("{} ({})", a.range, a.source);
                    if !used.contains(&s) {
                        used.push(s);
                    }
                }
            }
        }
        if self.allow_non_public && targets.iter().take(1).any(is_non_public) {
            used.push("non-public address space (implicit)".to_string());
        }
        Ok(used)
    }
}
