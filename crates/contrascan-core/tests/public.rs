//! Public-edition building blocks: public address detection, the registered
//! block offer, vantage, scan comparison, the fix plan and export shape.
//! No network: registry and echo answers are fixtures on documentation ranges.

use contrascan_core::contracts::*;
use contrascan_core::diff::{diff_reports, diff_text, history_key, load_baseline, save_baseline};
use contrascan_core::export::{assessments_csv, derived_files, services_csv};
use contrascan_core::fixplan::{fix_plan, fix_plan_markdown, FixBucket};
use contrascan_core::scope::{Authorization, TargetSet};
use contrascan_core::wan::*;
use std::net::{IpAddr, Ipv4Addr};

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn wan(addr: &str, rdap: Option<&str>) -> WanInfo {
    WanInfo {
        ip: ip(addr),
        sources: vec!["a".into(), "b".into()],
        local_ip: Some("192.168.1.20".parse().unwrap()),
        registered: rdap.map(|j| parse_rdap_network(&serde_json::from_str(j).unwrap(), "fixture").unwrap()),
        bgp_prefix: None,
        asn: Some(64500),
        as_holder: Some("EXAMPLE-AS".into()),
        detected_at: chrono::Utc::now(),
        notes: vec![],
    }
}

// ------------------------------------------------------------ detection --

#[test]
fn address_lookup_asks_ubx_first_and_still_needs_an_independent_answer() {
    let names: Vec<&str> = ECHO_SERVICES.iter().map(|(n, _)| *n).collect();
    assert_eq!(names.first(), Some(&"ubxcloud.com"), "UBX Cloud's own echo is asked first");
    assert_eq!(ECHO_SERVICES[0].1, "https://ubxcloud.com/contrascan/ip");
    assert!(ECHO_SERVICES.iter().all(|(_, url)| url.starts_with("https://")));
    assert!(!ECHO_SERVICES
        .iter()
        .any(|(n, url)| n.contains("amazonaws") || url.contains("amazonaws")));
    // At least one service that UBX Cloud does not run: the two-answer rule needs it.
    assert!(ECHO_SERVICES.iter().filter(|(_, url)| !url.contains("ubxcloud.com")).count() >= 1);
    // And the rule itself: the UBX answer alone is not a confirmed address.
    let addr = ip("198.51.100.7");
    let (got, who) = decide(&[("ubxcloud.com".to_string(), addr)]).expect("one answer is still an answer");
    assert_eq!((got, who.len()), (addr, 1), "a single source is reported as a single source");
}

#[test]
fn echo_replies_must_be_one_public_ipv4_address() {
    assert_eq!(parse_ip_reply("203.0.113.7\n"), Some(ip("203.0.113.7")));
    assert_eq!(parse_ip_reply(r#"{"ip":"203.0.113.7"}"#), Some(ip("203.0.113.7")));
    for bad in [
        "",
        "<html>captive portal</html>",
        "10.0.0.5",
        "192.168.1.1",
        "100.64.0.9",
        "127.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
        "203.0.113.7, 198.51.100.1",
    ] {
        assert_eq!(parse_ip_reply(bad), None, "{bad:?}");
    }
    assert_eq!(parse_ip_reply(&"1".repeat(4000)), None, "oversized replies are ignored");
}

#[test]
fn two_services_must_agree_or_the_operator_is_told() {
    let r = |v: &[(&str, &str)]| -> Vec<(String, Ipv4Addr)> { v.iter().map(|(s, a)| (s.to_string(), ip(a))).collect() };
    assert!(decide(&[]).is_err());
    let (a, who) = decide(&r(&[("x", "203.0.113.7"), ("y", "203.0.113.7")])).unwrap();
    assert_eq!((a, who.len()), (ip("203.0.113.7"), 2));
    // One lone answer is used but flagged by the caller (sources.len() == 1).
    assert_eq!(decide(&r(&[("x", "203.0.113.7")])).unwrap().1.len(), 1);
    // Majority wins over one outlier.
    let (a, who) = decide(&r(&[("x", "198.51.100.9"), ("y", "203.0.113.7"), ("z", "203.0.113.7")])).unwrap();
    assert_eq!((a, who), (ip("203.0.113.7"), vec!["y".to_string(), "z".to_string()]));
    // No majority (multi-WAN): refuse to guess.
    let e = decide(&r(&[("x", "198.51.100.9"), ("y", "203.0.113.7")])).unwrap_err();
    assert!(
        e.contains("disagree") && e.contains("198.51.100.9") && e.contains("203.0.113.7"),
        "{e}"
    );
}

#[test]
fn registry_record_is_parsed_and_remote_text_is_inert() {
    let v: serde_json::Value = serde_json::from_str(include_str!("fixtures/rdap_small_block.json")).unwrap();
    let n = parse_rdap_network(&v, "fixture").unwrap();
    assert_eq!(n.range.to_string(), "203.0.113.0/24");
    assert_eq!(n.name, "EXAMPLE-NET-1");
    assert_eq!(n.kind.as_deref(), Some("DIRECT ALLOCATION"));
    let org = n.org.unwrap();
    assert!(org.starts_with("Example Org"), "registrant, not the abuse contact: {org}");
    assert!(!org.contains('\u{7}'), "control characters are stripped");

    // start address in CIDR form and no registrant entity.
    let v: serde_json::Value = serde_json::from_str(include_str!("fixtures/rdap_isp_block.json")).unwrap();
    let n = parse_rdap_network(&v, "fixture").unwrap();
    assert_eq!(n.range.to_string(), "198.18.0.0/15");
    assert_eq!(n.org, None);

    assert!(parse_rdap_network(
        &serde_json::json!({"startAddress": "2001:db8::", "endAddress": "2001:db8::ffff"}),
        "x"
    )
    .is_err());
    assert!(parse_rdap_network(&serde_json::json!({"name": "no addresses"}), "x").is_err());

    let (prefix, asn) = parse_ripestat_network_info(&serde_json::json!({"data": {"asns": ["64500"], "prefix": "203.0.113.0/24"}}));
    assert_eq!((prefix.as_deref(), asn), (Some("203.0.113.0/24"), Some(64500)));
    assert_eq!(
        parse_ripestat_network_info(&serde_json::json!({"data": {"asns": [], "prefix": "junk"}})),
        (None, None)
    );
}

#[test]
fn only_a_small_registered_block_is_offered() {
    let small = wan("203.0.113.7", Some(include_str!("fixtures/rdap_small_block.json")));
    match offer_range(&small) {
        RangeOffer::Offer { range, addresses, name } => {
            assert_eq!((range.to_string().as_str(), addresses), ("203.0.113.0/24", 256));
            assert!(name.starts_with("Example Org"));
        }
        other => panic!("{other:?}"),
    }
    assert!(small.network_label().contains("AS64500"));

    assert_eq!(MAX_OFFERED_RANGE, 1024, "nothing larger than a /22 is ever a one-click choice");
    // A residential/ISP allocation is reported, never offered.
    let isp = wan("198.18.5.5", Some(include_str!("fixtures/rdap_isp_block.json")));
    assert_eq!(
        offer_range(&isp),
        RangeOffer::TooLarge {
            addresses: 131072,
            name: "BIG-ISP-RESIDENTIAL".into()
        }
    );
    // A record that does not contain the detected address is ignored.
    let mismatch = wan("198.51.100.1", Some(include_str!("fixtures/rdap_small_block.json")));
    assert_eq!(offer_range(&mismatch), RangeOffer::Unknown);
    assert_eq!(offer_range(&wan("203.0.113.7", None)), RangeOffer::Unknown);
}

#[test]
fn vantage_is_inside_when_the_scanner_sits_behind_a_target() {
    let w = wan("203.0.113.7", None);
    let own = TargetSet::parse("203.0.113.7", "", 16).unwrap();
    let block = TargetSet::parse("203.0.113.0/24", "", 256).unwrap();
    let other = TargetSet::parse("198.51.100.0/28", "", 256).unwrap();
    assert_eq!(vantage(Some(&w), &own), Vantage::Inside);
    assert_eq!(vantage(Some(&w), &block), Vantage::Inside);
    assert_eq!(vantage(Some(&w), &other), Vantage::Outside);
    assert_eq!(vantage(None, &own), Vantage::Unknown);
    assert!(inside_caveat(w.ip).contains("203.0.113.7"));
    assert!(unknown_vantage_note().starts_with("Vantage not checked"));
    assert_eq!(contrascan_core::scope::PUBLIC_MAX_ADDRESSES, 65_536);
    assert!(!w.direct(), "a private local address means NAT");
    let mut direct = w.clone();
    direct.local_ip = Some(IpAddr::V4(direct.ip));
    assert!(direct.direct());
}

#[tokio::test]
async fn caveats_from_the_front_end_reach_the_report() {
    let lab = contrascan_core::lab::start().await.unwrap();
    let spec = contrascan_core::JobSpec {
        label: None,
        targets: TargetSet::parse(lab.target(), "", 4).unwrap(),
        port_profile: "fixture-lab".into(),
        ports: vec![lab.closed_port],
        settings: ScanSettings {
            rate_limit_pps: 0,
            ..SpeedProfile::Fast.settings()
        },
        intel: None,
        caveats: vec![inside_caveat(ip("203.0.113.7"))],
    };
    let mut h = contrascan_core::start_job(spec, &Authorization::new(true)).unwrap();
    while h.events.recv().await.is_some() {}
    let summary = h.join.await.unwrap();
    assert!(summary.coverage.gaps[0].starts_with("Inside view"), "{:?}", summary.coverage.gaps);
}

// ----------------------------------------------------------- comparison --

fn base() -> JobReport {
    serde_json::from_str(include_str!("fixtures/report_min.json")).unwrap()
}

#[test]
fn identical_scans_show_no_change() {
    let d = diff_reports(&base(), &base());
    assert!(d.is_empty(), "{d:?}");
    assert!(d.headline().starts_with("No change since"));
    assert_eq!(d.compared_addresses, 1);
}

#[test]
fn new_gone_and_changed_services_and_findings_are_reported() {
    let old = base();
    let mut new = base();
    new.job.job_id = "cs-new".into();
    // One service disappears, one changes version, one appears.
    let gone = new.services.remove(0);
    let changed = new.services[0].clone();
    new.services[0].version = Some("9.9-changed".into());
    let mut added = new.services[1].clone();
    added.port = *old
        .job
        .ports
        .iter()
        .find(|p| !old.services.iter().any(|s| s.port == **p))
        .expect("an unused port");
    new.services.push(added.clone());
    // One finding disappears, one is new.
    let finding = |r: &JobReport| {
        r.assessments
            .iter()
            .position(|a| matches!(a.outcome, Outcome::VerifiedFinding | Outcome::PotentiallyAffected))
            .expect("fixture has findings")
    };
    let resolved = new.assessments.remove(finding(&new));
    let mut fresh = new.assessments[finding(&new)].clone();
    fresh.check_id = "UBX-TEST-NEW".into();
    fresh.title = "Brand new finding".into();
    new.assessments.push(fresh);

    let d = diff_reports(&old, &new);
    assert_eq!(d.new_services.len(), 1, "{d:?}");
    assert!(d.new_services[0].starts_with(&format!("{}:{}", added.ip, added.port)));
    assert_eq!(d.gone_services.len(), 1);
    assert!(d.gone_services[0].starts_with(&format!("{}:{}", gone.ip, gone.port)));
    assert_eq!(d.changed_services.len(), 1);
    assert_eq!(d.changed_services[0].target, format!("{}:{}", changed.ip, changed.port));
    assert!(d.changed_services[0].after.contains("9.9-changed"));
    assert_eq!(d.new_findings.len(), 1);
    assert!(d.new_findings[0].contains("Brand new finding"));
    assert_eq!(d.resolved_findings.len(), 1);
    assert!(d.resolved_findings[0].contains(&resolved.title));
    let text = diff_text(&d);
    assert!(
        text.contains("no longer observed (confirm the fix on the host)"),
        "never claims a fix: {text}"
    );
    assert!(text.contains("no longer answering"));
    assert!(d.headline().contains("1 new open service,"), "{}", d.headline());
}

#[test]
fn only_the_overlap_of_two_scans_is_compared() {
    let old = base();
    let mut new = base();
    // The new scan skipped a port that the old one found open: that is not "gone".
    let dropped = new.services[0].port;
    new.job.ports.retain(|p| *p != dropped);
    new.services.retain(|s| s.port != dropped);
    new.assessments.retain(|a| a.port != dropped);
    let d = diff_reports(&old, &new);
    assert!(d.gone_services.is_empty() && d.resolved_findings.is_empty(), "{d:?}");
    assert!(d.notes.iter().any(|n| n.contains("different port lists")));

    // Disjoint addresses: nothing is comparable, and the headline says so.
    let mut elsewhere = base();
    elsewhere.job.targets = vec!["192.0.2.0/29".into()];
    let d = diff_reports(&old, &elsewhere);
    assert_eq!(d.compared_addresses, 0);
    assert!(d.is_empty());
    assert!(d.headline().starts_with("Not comparable"));
}

#[test]
fn baseline_history_is_keyed_by_scope_not_by_spelling() {
    let a = TargetSet::parse("203.0.113.0/25, 203.0.113.128/25", "", 1024).unwrap();
    let b = TargetSet::parse("203.0.113.0-203.0.113.255", "", 1024).unwrap();
    let c = TargetSet::parse("203.0.113.0/24", "203.0.113.9", 1024).unwrap();
    assert_eq!(history_key(&a), history_key(&b));
    assert_ne!(history_key(&a), history_key(&c));

    let dir = tempfile::tempdir().unwrap();
    let first = base();
    assert!(load_baseline(dir.path(), &first).is_none());
    save_baseline(dir.path(), &first).unwrap();
    assert!(load_baseline(dir.path(), &first).is_none(), "a report is never its own baseline");
    let mut second = base();
    second.job.job_id = "cs-second".into();
    assert_eq!(load_baseline(dir.path(), &second).unwrap().job.job_id, first.job.job_id);
}

// -------------------------------------------------------------- fix plan --

#[test]
fn fix_plan_groups_by_action_and_orders_by_urgency() {
    let r = base();
    let plan = fix_plan(&r);
    assert!(!plan.is_empty());
    // One entry per check, however many endpoints it covers.
    let mut ids: Vec<&str> = plan.iter().map(|g| g.check_id.as_str()).collect();
    let n = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), n);
    // Buckets never go backwards.
    assert!(plan.windows(2).all(|w| w[0].bucket <= w[1].bucket));
    // Anything hot and real is in "Fix now".
    for a in &r.assessments {
        let hot = a.intel.as_ref().map(|i| i.tier == Tier::Hot).unwrap_or(false);
        if hot && matches!(a.outcome, Outcome::VerifiedFinding | Outcome::PotentiallyAffected) {
            let g = plan.iter().find(|g| g.check_id == a.check_id).unwrap();
            assert_eq!(g.bucket, FixBucket::Now, "{}", a.check_id);
            assert!(g
                .hosts
                .iter()
                .any(|h| h.starts_with(&a.ip.to_string()) && h.contains(&a.port.to_string())));
        }
    }
    // Non-actionable outcomes never become plan entries.
    let actionable = |o: Outcome| matches!(o, Outcome::VerifiedFinding | Outcome::PotentiallyAffected | Outcome::ExposedService);
    for g in &plan {
        assert!(r.assessments.iter().any(|a| a.check_id == g.check_id && actionable(a.outcome)));
    }
    // KEV family exposure is "confirm patch level", not a claim of vulnerability.
    assert!(plan
        .iter()
        .filter(|g| g.check_id.starts_with("UBX-KEV-"))
        .all(|g| g.bucket == FixBucket::ConfirmPatch));

    let md = fix_plan_markdown(&r);
    assert!(md.starts_with("# ContraScan fix plan"));
    assert!(md.contains("## 1. Fix now") || md.contains("## 1. Fix this week") || md.contains("## 1. Confirm patch level"));
    assert!(md.contains("Patch level cannot be seen from the network"));
    assert!(md.contains("## Coverage"));
}

#[test]
fn fix_plan_escapes_remote_text_and_handles_an_empty_report() {
    let mut r = base();
    let i = r
        .assessments
        .iter()
        .position(|a| a.outcome == Outcome::VerifiedFinding)
        .expect("a verified finding");
    r.assessments[i].remediation = "see [docs](http://evil.example) <script>x</script> `rm`".into();
    let md = fix_plan_markdown(&r);
    assert!(md.contains(r"\[docs\](http://evil.example) \<script\>x\</script\> \`rm\`"), "{md}");

    r.assessments.clear();
    assert!(fix_plan(&r).is_empty());
    assert!(fix_plan_markdown(&r).contains("Nothing actionable was found"));
}

// ---------------------------------------------------------------- export --

#[test]
fn csv_headers_match_their_rows() {
    let r = base();
    for csv in [assessments_csv(&r), services_csv(&r)] {
        let mut lines = csv.lines();
        let header = lines.next().unwrap();
        let cols = header.split(',').count();
        // Parse with quote awareness: a row has exactly as many fields as the header.
        for line in csv.split('\n').skip(1).filter(|l| !l.is_empty()) {
            let (mut n, mut quoted) = (1, false);
            for c in line.chars() {
                match c {
                    '"' => quoted = !quoted,
                    ',' if !quoted => n += 1,
                    _ => {}
                }
            }
            if !quoted {
                assert_eq!(n, cols, "{header}\n{line}");
            }
        }
    }
    assert!(assessments_csv(&r).starts_with("tier,kev_date_added,outcome,"));
    let names: Vec<&str> = derived_files(&r, None).iter().map(|f| f.0).collect();
    assert_eq!(names, vec!["fix-plan.md"]);
    let names: Vec<&str> = derived_files(&r, Some(&base())).iter().map(|f| f.0).collect();
    assert_eq!(names, vec!["fix-plan.md", "changes.txt"]);
}

// ------------------------------------------------------- update mechanism --

// ------------------------------------------------------------ local network --

mod local_network {
    use super::*;
    use contrascan_core::lan::{self, AdapterAddr, LanOffer};
    use contrascan_core::profiles::profile;

    fn ad(name: &str, addr: &str, prefix: u8) -> AdapterAddr {
        AdapterAddr {
            name: name.into(),
            ip: ip(addr),
            prefix,
        }
    }

    #[test]
    fn subnet_is_the_block_the_address_sits_in() {
        assert_eq!(lan::subnet(ip("192.168.1.20"), 24).unwrap().to_string(), "192.168.1.0/24");
        assert_eq!(lan::subnet(ip("10.20.37.9"), 22).unwrap().to_string(), "10.20.36.0/22");
        assert_eq!(lan::subnet(ip("172.16.5.130"), 25).unwrap().to_string(), "172.16.5.128/25");
        // Point-to-point links and absurd masks are not a shared network.
        for prefix in [0, 7, 31, 32] {
            assert!(lan::subnet(ip("10.0.0.1"), prefix).is_none(), "/{prefix}");
        }
    }

    #[test]
    fn only_private_shared_networks_count_and_the_internet_adapter_comes_first() {
        let adapters = [
            ad("vEthernet (WSL)", "172.28.0.1", 20),
            ad("Tailscale", "100.101.102.103", 32),
            ad("Ethernet 2", "203.0.113.10", 24),
            ad("Loopback Pseudo-Interface 1", "127.0.0.1", 8),
            ad("Wi-Fi", "192.168.1.20", 24),
            ad("Ethernet", "169.254.12.9", 16),
            ad("WireGuard Tunnel", "10.8.0.2", 32),
        ];
        let nets = lan::local_nets(&adapters, Some(ip("192.168.1.20")));
        let ranges: Vec<String> = nets.iter().map(|n| n.range.to_string()).collect();
        assert_eq!(
            ranges,
            ["192.168.1.0/24", "172.28.0.0/20"],
            "public, carrier NAT, link-local, loopback and /32 are left out"
        );
        assert!(nets[0].primary && !nets[0].virtual_adapter);
        assert!(nets[1].virtual_adapter);
        match lan::offer(&nets) {
            LanOffer::Offer(n) => assert_eq!(
                (n.range.to_string(), n.ip, n.interface.as_str()),
                ("192.168.1.0/24".into(), ip("192.168.1.20"), "Wi-Fi")
            ),
            other => panic!("expected an offer, got {other:?}"),
        }
        // Without a known internet adapter, a physical adapter still beats a virtual one.
        let nets = lan::local_nets(&adapters, None);
        assert_eq!(nets[0].interface, "Wi-Fi");
        // A server with only a public address has no local network to offer.
        assert_eq!(
            lan::offer(&lan::local_nets(&[ad("Ethernet", "203.0.113.10", 24)], None)),
            LanOffer::None
        );
    }

    #[test]
    fn a_flat_network_larger_than_a_slash_22_is_shown_but_not_offered() {
        let nets = lan::local_nets(&[ad("Ethernet", "10.1.2.3", 16)], Some(ip("10.1.2.3")));
        assert!(matches!(lan::offer(&nets), LanOffer::TooLarge(n) if n.range.len() == 65_536));
        let nets = lan::local_nets(&[ad("Ethernet", "10.1.2.3", 22)], None);
        assert!(matches!(lan::offer(&nets), LanOffer::Offer(n) if n.range.len() == lan::MAX_OFFERED_LAN));
    }

    #[test]
    fn adapter_names_that_are_vpns_or_virtual_switches_are_recognized() {
        for name in [
            "OpenVPN TAP-Windows6",
            "vEthernet (Default Switch)",
            "VMware Network Adapter VMnet8",
            "wg0",
            "tun0",
            "docker0",
            "Tailscale",
        ] {
            assert!(lan::looks_virtual(name), "{name}");
        }
        for name in ["Wi-Fi", "Ethernet", "Ethernet 2", "eth0", "enp3s0", "wlan0", "Tunnel-free uplink"] {
            assert!(!lan::looks_virtual(name), "{name}");
        }
    }

    #[test]
    fn a_scan_of_private_addresses_is_a_local_view_and_never_an_outside_view() {
        let w = wan("203.0.113.7", None);
        let lan_targets = TargetSet::parse("192.168.1.0/24", "", 1024).unwrap();
        assert_eq!(vantage(Some(&w), &lan_targets), Vantage::Local);
        assert_eq!(vantage(None, &lan_targets), Vantage::Local);
        assert_eq!(Vantage::Local.label(), "local network view");
        assert!(lan::touches_local_network(&lan_targets));
        assert!(lan::local_view_note().contains("says nothing about what the internet can reach"));
        // Mixed and public scans keep their meaning.
        let mixed = TargetSet::parse("192.168.1.10, 198.51.100.4", "", 16).unwrap();
        assert_eq!(vantage(Some(&w), &mixed), Vantage::Outside);
        assert!(lan::touches_local_network(&mixed));
        let public = TargetSet::parse("203.0.113.7", "", 16).unwrap();
        assert_eq!(vantage(Some(&w), &public), Vantage::Inside);
        assert!(!lan::touches_local_network(&public));
        // The built-in lab on loopback is not "the local network".
        let lab = TargetSet::parse("127.0.0.1", "", 4).unwrap();
        assert!(!lan::touches_local_network(&lab));
    }

    #[test]
    fn a_network_this_pc_is_on_still_has_to_be_claimed() {
        // --my-lan and the app both use an authorization that does not wave private space through.
        let targets = TargetSet::parse("192.168.1.0/24", "", 1024).unwrap();
        assert!(Authorization::new(false).check(&targets).is_err());
        let mut attested = Authorization::new(false);
        attested.add_spec("192.168.1.0/24", "attested by operator").unwrap();
        assert!(attested.check(&targets).is_ok());
    }

    #[test]
    fn local_network_profile_is_sorted_unique_and_covers_the_basics() {
        let p = profile("local-network").expect("profile exists");
        let mut sorted = p.ports.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, p.ports, "sorted and without duplicates");
        for must in [22, 80, 135, 139, 443, 445, 3389, 5900, 5985, 9100] {
            assert!(p.ports.contains(&must), "port {must}");
        }
        assert!(p.ports.len() <= 80, "still a quick scan");
    }
}

mod feed {
    use contrascan_core::intel::{self, Fetched, PackChange, UpdateConfig, UpdatePolicy};
    use contrascan_core::mitigations::{self, MitigationPack};
    use std::collections::HashMap;

    struct Feed(HashMap<String, Vec<u8>>);
    impl Feed {
        fn fetch(&self) -> impl Fn(&str, usize) -> Fetched + '_ {
            |name, max| match self.0.get(name) {
                Some(b) if b.len() <= max => Fetched::Body(b.clone()),
                Some(_) => Fetched::Error(format!("{name} is larger than expected")),
                None => Fetched::NotFound,
            }
        }
    }

    /// A signed feed one step newer than what this build bundles.
    fn publish(secret: &str, key_id: &str, bump: u64) -> Feed {
        let mut d = (*intel::bundled()).clone();
        d.sequence += bump;
        d.pack_version = format!("test-defs-{bump}");
        let d = serde_json::to_vec(&d).unwrap();
        let mut m = (*mitigations::bundled()).clone();
        m.sequence += bump;
        m.pack_version = format!("test-mit-{bump}");
        m.mitigations[0].fix = vec!["Feed says: do the new thing.".into()];
        let m = serde_json::to_vec(&m).unwrap();
        let sig = |b: &[u8]| serde_json::to_vec(&intel::sign(b, secret, key_id).unwrap()).unwrap();
        let manifest = serde_json::to_vec(&intel::feed_manifest(&d, &m, chrono::Utc::now()).unwrap()).unwrap();
        Feed(HashMap::from([
            ("manifest.json".to_string(), manifest),
            ("definitions.json.sig".to_string(), sig(&d)),
            ("mitigations.json.sig".to_string(), sig(&m)),
            ("definitions.json".to_string(), d),
            ("mitigations.json".to_string(), m),
        ]))
    }

    fn keys(id: &str, public: &str) -> Vec<intel::TrustedKey> {
        intel::parse_trusted_keys(&format!("{id} {public}")).unwrap()
    }

    #[test]
    fn signed_newer_packs_are_installed_and_then_used() {
        let (secret, public) = intel::keygen();
        let trusted = keys("test-key", &public);
        let dir = tempfile::tempdir().unwrap();
        let feed = publish(&secret, "test-key", 1);
        let (b, bm) = (intel::bundled().sequence, mitigations::bundled().sequence);

        let r = intel::update_with(&feed.fetch(), &trusted, dir.path(), b, bm);
        assert!(r.changed() && !r.problem(), "{r:?}");
        assert!(
            matches!(&r.definitions, PackChange::Updated { version, signed_by } if version == "test-defs-1" && signed_by == "test-key")
        );
        assert!(matches!(&r.mitigations, PackChange::Updated { version, .. } if version == "test-mit-1"));

        // The next start picks both up, and the new guidance reaches results.
        let (pack, st) = intel::load_active(dir.path(), &trusted);
        assert_eq!(
            (st.pack_version.as_str(), st.mitigations.pack_version.as_str()),
            ("test-defs-1", "test-mit-1")
        );
        assert!(st.source.contains("test-key") && st.mitigations.source.contains("test-key"));
        let m = pack.mitigations.as_ref().unwrap();
        assert_eq!(m.mitigations[0].fix, vec!["Feed says: do the new thing.".to_string()]);

        // Asking again costs one small request and changes nothing.
        let r = intel::update_with(&feed.fetch(), &trusted, dir.path(), st.sequence, st.mitigations.sequence);
        assert_eq!((r.definitions, r.mitigations), (PackChange::UpToDate, PackChange::UpToDate));
    }

    #[test]
    fn unsigned_tampered_untrusted_or_older_packs_are_never_used() {
        let (secret, public) = intel::keygen();
        let trusted = keys("test-key", &public);
        let (b, bm) = (intel::bundled().sequence, mitigations::bundled().sequence);

        // Signed by a key this build does not trust.
        let (other_secret, _) = intel::keygen();
        let dir = tempfile::tempdir().unwrap();
        let r = intel::update_with(&publish(&other_secret, "test-key", 1).fetch(), &trusted, dir.path(), b, bm);
        assert!(
            matches!(&r.definitions, PackChange::Rejected(e) if e.contains("does not match")),
            "{r:?}"
        );
        let r = intel::update_with(&publish(&other_secret, "stranger", 1).fetch(), &trusted, dir.path(), b, bm);
        assert!(
            matches!(&r.mitigations, PackChange::Rejected(e) if e.contains("not trusted")),
            "{r:?}"
        );

        // One byte changed after signing. The manifest is rewritten to match, as an attacker would.
        let mut feed = publish(&secret, "test-key", 1);
        let body = feed.0.get_mut("mitigations.json").unwrap();
        let at = body.iter().position(|c| *c == b'F').unwrap();
        body[at] = b'G';
        let (d, m) = (feed.0["definitions.json"].clone(), feed.0["mitigations.json"].clone());
        feed.0.insert(
            "manifest.json".into(),
            serde_json::to_vec(&intel::feed_manifest(&d, &m, chrono::Utc::now()).unwrap()).unwrap(),
        );
        let r = intel::update_with(&feed.fetch(), &trusted, dir.path(), b, bm);
        assert!(
            matches!(&r.mitigations, PackChange::Rejected(e) if e.contains("does not match")),
            "{r:?}"
        );
        assert!(
            matches!(&r.definitions, PackChange::Updated { .. }),
            "the untouched pack is still fine"
        );

        // A stale mirror: files that do not match the manifest are not even offered to the verifier.
        let mut feed = publish(&secret, "test-key", 2);
        feed.0.insert(
            "definitions.json".into(),
            publish(&secret, "test-key", 3).0["definitions.json"].clone(),
        );
        let dir2 = tempfile::tempdir().unwrap();
        let r = intel::update_with(&feed.fetch(), &trusted, dir2.path(), b, bm);
        assert!(matches!(&r.definitions, PackChange::Failed(e) if e.contains("manifest")), "{r:?}");

        // No signature published: nothing is installed, and it is not an error.
        let mut feed = publish(&secret, "test-key", 1);
        feed.0.remove("definitions.json.sig");
        feed.0.remove("manifest.json");
        let dir3 = tempfile::tempdir().unwrap();
        let r = intel::update_with(&feed.fetch(), &trusted, dir3.path(), b, bm);
        assert_eq!(r.definitions, PackChange::NotPublished);
        assert!(!r.problem() || matches!(r.mitigations, PackChange::Updated { .. }));

        // Rollback: a correctly signed but older pack is refused, with or without a manifest.
        let old = publish(&secret, "test-key", 1);
        let r = intel::update_with(&old.fetch(), &trusted, dir3.path(), b + 5, bm + 5);
        assert_eq!(
            (r.definitions.clone(), r.mitigations.clone()),
            (PackChange::UpToDate, PackChange::UpToDate)
        );
        let mut old = publish(&secret, "test-key", 1);
        old.0.remove("manifest.json");
        let r = intel::update_with(&old.fetch(), &trusted, dir3.path(), b + 5, bm + 5);
        assert_eq!((r.definitions, r.mitigations), (PackChange::UpToDate, PackChange::UpToDate));
        let (_, st) = intel::load_active(dir3.path(), &trusted);
        assert!(st.sequence <= b + 1, "nothing older or unsigned became active");

        // An empty feed is quiet.
        let empty = Feed(HashMap::new());
        let r = intel::update_with(&empty.fetch(), &trusted, dir3.path(), b, bm);
        assert_eq!(
            (r.definitions.clone(), r.mitigations.clone()),
            (PackChange::NotPublished, PackChange::NotPublished)
        );
        assert!(!r.changed() && !r.problem());
        assert!(r.summary().contains("nothing published"));
    }

    #[test]
    fn a_cached_pack_is_verified_again_on_every_start() {
        let (secret, public) = intel::keygen();
        let trusted = keys("test-key", &public);
        let dir = tempfile::tempdir().unwrap();
        let (b, bm) = (intel::bundled().sequence, mitigations::bundled().sequence);
        assert!(intel::update_with(&publish(&secret, "test-key", 1).fetch(), &trusted, dir.path(), b, bm).changed());
        // Someone edits the cached file on disk.
        let path = dir.path().join("mitigations.json");
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.iter().position(|c| *c == b'F').unwrap();
        bytes[at] = b'G';
        std::fs::write(&path, bytes).unwrap();
        let (_, st) = intel::load_active(dir.path(), &trusted);
        assert_eq!(st.mitigations.source, "bundled with this build");
        assert_eq!(st.pack_version, "test-defs-1", "the intact definitions pack stays active");
        // And with no trusted key at all, only the bundled packs are ever used.
        let (_, st) = intel::load_active(dir.path(), &[]);
        assert_eq!(st.source, "bundled with this build");
    }

    #[test]
    fn update_defaults_point_at_the_ubx_feed_and_can_be_switched_off() {
        let c = UpdateConfig::default();
        assert_eq!(c.feed(), "https://ubxcloud.com/contrascan/feed/v1");
        assert_eq!(c.policy, UpdatePolicy::Daily);
        let own = UpdateConfig {
            feed_url: "https://intel.example.org/feed/".into(),
            ..Default::default()
        };
        assert_eq!(own.feed(), "https://intel.example.org/feed");
        let (_, public) = intel::keygen();
        let with_key = UpdateConfig {
            extra_trusted_keys: format!("k {public}"),
            ..Default::default()
        };
        let now = chrono::Utc::now();
        assert!(with_key.due(now, true), "daily and never checked");
        let checked = UpdateConfig {
            last_check: Some(now.to_rfc3339()),
            ..with_key.clone()
        };
        assert!(!checked.due(now, true), "at most once a day");
        let manual = UpdateConfig {
            policy: UpdatePolicy::Manual,
            ..with_key
        };
        assert!(!manual.due(now, true), "manual never checks on its own");
    }

    #[test]
    fn mitigation_pack_is_validated_and_rendered_in_action_order() {
        let b = mitigations::bundled();
        assert!(b.mitigations.len() >= 10);
        // Every bundled entry belongs to a rule or a product family the bundled definitions carry.
        let defs = intel::bundled();
        for m in &b.mitigations {
            let known = match m.check_id.strip_prefix("UBX-KEV-") {
                Some(fam) => defs.families.iter().any(|f| f.id.eq_ignore_ascii_case(fam)),
                None => {
                    let rule = m.check_id.trim_start_matches("UBX-INTEL-").to_ascii_lowercase();
                    defs.rules.iter().any(|r| r.id == rule)
                }
            };
            assert!(known, "{} has no rule or family", m.check_id);
        }
        let m = b.get("UBX-INTEL-IIS2BLEED").unwrap();
        let text = m.render();
        assert!(text.starts_with("1) Install"), "{text}");
        assert!(text.contains(" 2) Rotate every ASP.NET machineKey"));
        assert!(text.contains("Until then: Disable HTTP/2 and HTTP/3 on the binding."));
        let j = b.get("UBX-INTEL-JWEB-EXPOSED").unwrap().render();
        assert!(!j.starts_with("1)") && j.contains("To confirm: Scan again"), "{j}");

        let bad = |edit: &dyn Fn(&mut MitigationPack)| {
            let mut p = (*b).clone();
            edit(&mut p);
            MitigationPack::parse(&serde_json::to_vec(&p).unwrap())
        };
        assert!(bad(&|p| p.schema = 9).is_err());
        assert!(bad(&|p| p.mitigations[0].check_id = "lower-case".into()).is_err());
        assert!(bad(&|p| {
            p.mitigations[0].fix.clear();
            p.mitigations[0].interim.clear();
        })
        .is_err());
        assert!(bad(&|p| p.mitigations[0].fix[0] = "x".repeat(601)).is_err());
        assert!(bad(&|p| p.mitigations[0].fix[0] = "bell\u{7}".into()).is_err());
        assert!(bad(&|p| p.mitigations[0].references = vec!["http://plain.example".into()]).is_err());
        assert!(bad(&|p| {
            let dup = p.mitigations[0].clone();
            p.mitigations.push(dup);
        })
        .is_err());
        assert!(bad(&|_| {}).is_ok());
    }

    #[tokio::test]
    async fn scan_results_carry_the_mitigation_pack_text() {
        use contrascan_core::contracts::*;
        use contrascan_core::scope::{Authorization, TargetSet};
        let lab = contrascan_core::lab::start().await.unwrap();
        let spec = contrascan_core::JobSpec {
            label: None,
            targets: TargetSet::parse(lab.target(), "", 4).unwrap(),
            port_profile: "fixture-lab".into(),
            ports: lab.ports(),
            settings: ScanSettings {
                rate_limit_pps: 0,
                ..SpeedProfile::Fast.settings()
            },
            intel: None,
            caveats: Vec::new(),
        };
        let mut h = contrascan_core::start_job(spec, &Authorization::new(true)).unwrap();
        let mut job = None;
        let mut seen = 0;
        while let Some(ev) = h.events.recv().await {
            match ev.event {
                Event::JobStarted { job: j } => job = Some(j),
                Event::Assessment { assessment: a, .. } => {
                    if let Some(m) = mitigations::bundled().get(&a.check_id) {
                        assert_eq!(a.remediation, m.render(), "{}", a.check_id);
                        seen += 1;
                    }
                }
                _ => {}
            }
        }
        assert!(seen > 0, "the lab exercises at least one rule that has a mitigation");
        assert_eq!(
            job.unwrap().mitigation_pack.as_deref(),
            Some(mitigations::bundled().pack_version.as_str())
        );
    }
}
