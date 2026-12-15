//! "My local network": the private subnet this PC is plugged into, read from its
//! own adapter table. Finding it sends nothing.
//!
//! A local scan answers a different question from an outside scan: what devices on
//! this network show each other, not what the internet can reach. Reports say so
//! (see [`local_view_note`]).

use crate::scope::{is_non_public, Ipv4Range, TargetSet};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// A local subnet larger than this (a /22) is shown but not offered as one click.
pub const MAX_OFFERED_LAN: u64 = 1024;

/// One IPv4 address on an adapter, as the operating system reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterAddr {
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

/// A private subnet this PC has an address in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNet {
    /// This PC's address on that network.
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub range: Ipv4Range,
    /// Adapter name, as Windows shows it ("Wi-Fi", "Ethernet").
    pub interface: String,
    /// The adapter this PC uses to reach the internet.
    pub primary: bool,
    /// A VPN, virtual switch or container adapter, judged by its name.
    pub virtual_adapter: bool,
}

/// The subnet `ip/prefix` sits in. `None` for prefixes that are not a shared network
/// (a /31 or /32 point-to-point link) or are wider than a /8.
pub fn subnet(ip: Ipv4Addr, prefix: u8) -> Option<Ipv4Range> {
    if !(8..=30).contains(&prefix) {
        return None;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    let start = u32::from(ip) & mask;
    Some(Ipv4Range::new(Ipv4Addr::from(start), Ipv4Addr::from(start | !mask)))
}

/// VPN clients, hypervisor switches and container bridges: networks that are usually
/// not "the network this PC is plugged into". Judged by name, so it is only a hint.
pub fn looks_virtual(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "vpn",
        "tap",
        "tun",
        "wireguard",
        "wg",
        "tailscale",
        "zerotier",
        "vethernet",
        "virtual",
        "vmware",
        "vmnet",
        "virtualbox",
        "vbox",
        "hyper-v",
        "wsl",
        "docker",
        "br-",
        "veth",
        "loopback",
        "anyconnect",
        "fortinet",
        "globalprotect",
        "citrix",
        "openvpn",
        "ppp",
    ]
    .iter()
    .any(|k| match *k {
        // Short tokens must be the whole name or a name prefix followed by a digit ("wg0", "tun1", "tap0").
        "wg" | "tun" | "tap" | "ppp" => {
            n == *k || (n.starts_with(k) && n[k.len()..].chars().all(|c| c.is_ascii_digit()) && n.len() > k.len())
        }
        _ => n.contains(k),
    })
}

/// Turn the adapter table into the list of local networks worth offering.
/// Only RFC 1918 space counts: a public address on an adapter is not "my local
/// network", and neither are loopback, link-local or carrier NAT ranges.
/// Order: the internet-facing adapter first, then physical before virtual.
pub fn local_nets(adapters: &[AdapterAddr], primary: Option<Ipv4Addr>) -> Vec<LocalNet> {
    let mut out: Vec<LocalNet> = Vec::new();
    for a in adapters {
        if !a.ip.is_private() {
            continue;
        }
        let Some(range) = subnet(a.ip, a.prefix) else { continue };
        if out.iter().any(|n| n.range == range) {
            continue;
        }
        out.push(LocalNet {
            ip: a.ip,
            prefix: a.prefix,
            range,
            interface: crate::sanitize_remote_text(a.name.as_bytes(), 48),
            primary: primary == Some(a.ip),
            virtual_adapter: looks_virtual(&a.name),
        });
    }
    out.sort_by_key(|n| (!n.primary, n.virtual_adapter, n.range.start));
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanOffer {
    /// Small enough to scan as one click.
    Offer(LocalNet),
    /// A flat network bigger than [`MAX_OFFERED_LAN`]: shown, and the operator types the part they want.
    TooLarge(LocalNet),
    /// No private network on this PC.
    None,
}

/// The one network to put on the first screen: the first in [`local_nets`] order.
pub fn offer(nets: &[LocalNet]) -> LanOffer {
    match nets.first() {
        None => LanOffer::None,
        Some(n) if n.range.len() > MAX_OFFERED_LAN => LanOffer::TooLarge(n.clone()),
        Some(n) => LanOffer::Offer(n.clone()),
    }
}

/// True when the scan touches private network space (loopback alone does not count:
/// that is the built-in lab).
pub fn touches_local_network(targets: &TargetSet) -> bool {
    targets.ranges().iter().any(|r| {
        [r.start, r.end]
            .into_iter()
            .map(Ipv4Addr::from)
            .any(|ip| is_non_public(ip) && !ip.is_loopback())
    })
}

/// Coverage note recorded in the report of a scan on private addresses.
pub fn local_view_note() -> String {
    "Local network view: this scan looked at private addresses from inside the network. It shows what devices on \
     that network expose to each other. It says nothing about what the internet can reach: scan your public address \
     for that. Devices whose own firewall drops every connection (most Windows PCs do) look empty here, and \
     services that only use UDP are not checked."
        .to_string()
}

/// Read this PC's adapter table. Nothing is sent.
pub fn detect() -> Vec<LocalNet> {
    let adapters: Vec<AdapterAddr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.addr {
            if_addrs::IfAddr::V4(v4) if !i.is_loopback() => Some(AdapterAddr {
                name: i.name.clone(),
                ip: v4.ip,
                prefix: v4.prefixlen,
            }),
            _ => None,
        })
        .collect();
    // The address this PC would use to reach the internet. A route lookup: no packet leaves.
    let primary = match crate::wan::local_ip_towards(Ipv4Addr::new(192, 0, 2, 1)) {
        Some(std::net::IpAddr::V4(ip)) => Some(ip),
        _ => None,
    };
    local_nets(&adapters, primary)
}
