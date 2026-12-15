//! Scope, parsing, detector and contract tests (no network).

#[cfg(not(feature = "online"))]
use contrascan_core::asn::lookup;
use contrascan_core::asn::{parse_asn, parse_ripestat_prefixes};
use contrascan_core::contracts::*;
use contrascan_core::detectors::{assess, parse_openssh_version, regresshion_version_match};
use contrascan_core::identify::{classify_banner, parse_http};
use contrascan_core::profiles::{parse_ports, resolve_ports};
use contrascan_core::scope::*;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

// ---------------- scope ----------------

#[test]
fn cidr_range_and_shorthand() {
    assert_eq!(parse_token("10.0.0.0/30").unwrap().len(), 4);
    assert_eq!(parse_token("10.0.0.5/30").unwrap().to_string(), "10.0.0.4/30");
    assert_eq!(parse_token("10.0.0.1-10.0.0.5").unwrap().len(), 5);
    assert_eq!(parse_token("10.0.0.1-5").unwrap().len(), 5);
    assert_eq!(parse_token("0.0.0.0/0").unwrap().len(), 1u64 << 32);
}

#[test]
fn invalid_targets_are_errors_not_fallbacks() {
    for bad in [
        "10.0.0.300",
        "10.0.0.0/33",
        "10.0.0.9-10.0.0.1",
        "abc",
        "example.com",
        "::1",
        "10.0.0.1-x",
    ] {
        assert!(parse_token(bad).is_err(), "{bad} should fail");
    }
    // The old build silently scanned 199.193.18.1 on a typo; now the whole spec fails.
    assert!(TargetSet::parse("10.0.0.1, 10.0.0.x", "", DEFAULT_MAX_ADDRESSES).is_err());
}

#[test]
fn full_range_does_not_overflow() {
    // u32 end - start + 1 overflowed in the previous parser.
    let r = parse_token("0.0.0.0-255.255.255.255").unwrap();
    assert_eq!(r.len(), 1u64 << 32);
    let e = TargetSet::parse("0.0.0.0/0", "", DEFAULT_MAX_ADDRESSES).unwrap_err();
    assert!(matches!(e, ScopeError::TooLarge { .. }));
}

#[test]
fn exclusions_and_merge() {
    let t = TargetSet::parse("192.0.2.0/24, 192.0.2.128/25", "192.0.2.10, 192.0.2.200-192.0.2.255", 1 << 20).unwrap();
    assert_eq!(t.len(), 256 - 1 - 56);
    assert!(!t.contains(Ipv4Addr::new(192, 0, 2, 10)));
    assert!(!t.contains(Ipv4Addr::new(192, 0, 2, 250)));
    assert!(t.contains(Ipv4Addr::new(192, 0, 2, 11)));
    assert_eq!(t.iter().count() as u64, t.len());
    assert!(t.iter().all(|ip| ip != Ipv4Addr::new(192, 0, 2, 10)));
}

#[test]
fn excluding_everything_is_an_error() {
    assert_eq!(TargetSet::parse("192.0.2.1", "192.0.2.0/24", 10).unwrap_err(), ScopeError::Empty);
}

#[test]
fn never_scan_blocks_are_removed() {
    let t = TargetSet::parse("223.255.255.254-224.0.0.5", "", 1 << 20).unwrap();
    assert_eq!(t.len(), 2);
    assert!(!t.notes.is_empty());
}

#[test]
fn max_addresses_enforced() {
    assert!(TargetSet::parse("10.0.0.0/16", "", 1000).is_err());
    assert!(TargetSet::parse("10.0.0.0/22", "", 1024).is_ok());
}

#[test]
fn authorization_is_required_for_public_space() {
    let t = TargetSet::parse("198.51.100.0/24", "", 1 << 20).unwrap();
    let mut auth = Authorization::new(true);
    let uncovered = auth.check(&t).unwrap_err();
    assert_eq!(uncovered[0].to_string(), "198.51.100.0/24");

    auth.add_spec("198.51.100.0/25", "test").unwrap();
    let uncovered = auth.check(&t).unwrap_err();
    assert_eq!(uncovered.len(), 1);
    assert_eq!(uncovered[0].to_string(), "198.51.100.128/25");

    auth.add_spec("198.51.100.128/25", "test").unwrap();
    let used = auth.check(&t).unwrap();
    assert_eq!(used.len(), 2);
}

#[test]
fn non_public_allowed_only_when_enabled() {
    let t = TargetSet::parse("127.0.0.1, 10.1.2.3", "", 10).unwrap();
    assert!(Authorization::new(true).check(&t).is_ok());
    assert!(Authorization::new(false).check(&t).is_err());
}

#[test]
fn engine_refuses_unauthorized_job() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let spec = contrascan_core::JobSpec {
            label: None,
            targets: TargetSet::parse("203.0.113.5", "", 10).unwrap(),
            port_profile: "custom".into(),
            ports: vec![443],
            settings: ScanSettings::default(),
            intel: None,
            caveats: Vec::new(),
        };
        let r = contrascan_core::start_job(spec, &Authorization::new(true));
        assert!(matches!(r, Err(ScopeError::NotAuthorized(_))));
    });
}

// ---------------- ports ----------------

#[test]
fn port_parsing_is_strict() {
    assert_eq!(parse_ports("22, 80,443 8000-8002").unwrap(), vec![22, 80, 443, 8000, 8001, 8002]);
    assert!(parse_ports("").is_err());
    assert!(parse_ports("0").is_err());
    assert!(parse_ports("70000").is_err());
    assert!(parse_ports("90-80").is_err());
    assert_eq!(parse_ports("1-65535").unwrap().len(), 65535);
    let (label, ports) = resolve_ports(Some("rapid-edge"), None).unwrap();
    assert!(label.starts_with("rapid-edge@"));
    assert!(ports.contains(&3389) && ports.contains(&6180));
    assert!(resolve_ports(Some("nope"), None).is_err());
}

// ---------------- ASN ----------------

#[test]
fn asn_parsing_and_saved_snapshots() {
    assert_eq!(parse_asn("AS64500"), Some(64500));
    assert_eq!(parse_asn(" as64501 "), Some(64501));
    assert_eq!(parse_asn("AS0"), None);
    assert_eq!(parse_asn("ASX"), None);
}

#[test]
fn ripestat_response_parsing() {
    let body: serde_json::Value = serde_json::from_str(include_str!("fixtures/ripestat_announced_AS64500.json")).unwrap();
    // IPv6 prefixes are dropped, duplicates merged, order stable.
    assert_eq!(parse_ripestat_prefixes(&body).unwrap(), vec!["198.51.100.0/24", "203.0.113.0/24"]);
    assert!(parse_ripestat_prefixes(&serde_json::json!({"data": {}})).is_err());
}

// ---------------- org profile ----------------

#[test]
fn org_profile_supplies_presets_and_is_validated() {
    use contrascan_core::org::OrgProfile;
    let p = OrgProfile::parse(include_str!("fixtures/org-profile.example.json")).unwrap();
    assert_eq!(p.name, "Example MSP");
    assert_eq!(p.presets.len(), 2);
    let snap = p.preset_for_asn(64500).unwrap().snapshot();
    assert!(snap.bundled, "a profile preset is a saved snapshot, never presented as live");
    assert_eq!(snap.prefixes, vec!["198.51.100.0/24", "203.0.113.0/24"]);
    assert!(p.preset_for_asn(0).is_none(), "a plain range list is not an ASN");
    assert_eq!(p.ticketing.as_ref().unwrap().freshservice.group_id, 4242);
    assert_eq!(p.max_addresses, Some(131072));

    // Offline lookup falls back to the saved snapshot for that ASN only.
    #[cfg(not(feature = "online"))]
    {
        assert_eq!(lookup(64500, Some(&snap)).unwrap().prefixes, snap.prefixes);
        assert!(lookup(64999, Some(&snap)).is_err());
    }

    for bad in [
        r#"{"schema": 2, "name": "x"}"#,
        r#"{"schema": 1, "name": " "}"#,
        r#"{"schema": 1, "name": "x", "presets": [{"label": "a", "prefixes": []}]}"#,
        r#"{"schema": 1, "name": "x", "presets": [{"label": "a", "prefixes": ["not-an-ip"]}]}"#,
        r#"{"schema": 1, "name": "x", "presets": [{"label": "", "prefixes": ["198.51.100.0/24"]}]}"#,
    ] {
        assert!(OrgProfile::parse(bad).is_err(), "{bad}");
    }
    // No profile means no presets and no ticket integration: the public edition.
    let none = OrgProfile::default();
    assert!(none.presets.is_empty() && none.ticketing.is_none());
}

// ---------------- identification ----------------

#[test]
fn banner_classification() {
    let c = classify_banner(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n", 22);
    assert_eq!(c.service, Some("ssh"));
    assert_eq!(c.product.as_deref(), Some("OpenSSH"));
    assert_eq!(c.version.as_deref(), Some("8.9p1"));
    assert!(c.facts.iter().any(|(k, v)| k == "ssh_banner_comment" && v.contains("Ubuntu")));

    assert_eq!(classify_banner(&[255, 251, 1], 2323).service, Some("telnet"));
    assert_eq!(classify_banner(b"220 ProFTPD Server ready\r\n", 21).service, Some("ftp"));
    assert_eq!(classify_banner(b"220 mx.example ESMTP Postfix\r\n", 25).service, Some("smtp"));
    assert_eq!(classify_banner(b"RFB 003.008\n", 5900).service, Some("vnc"));
    let mysql = [0x4a, 0, 0, 0, 0x0a, b'8', b'.', b'0', b'.', b'3', b'6', 0, 1, 2];
    let c = classify_banner(&mysql, 3306);
    assert_eq!(c.service, Some("mysql"));
    assert_eq!(c.version.as_deref(), Some("8.0.36"));
    assert_eq!(classify_banner(b"", 22).service, None);
}

#[test]
fn http_parsing_drops_cookie_values() {
    let raw = b"HTTP/1.1 302 Found\r\nServer: Microsoft-IIS/10.0\r\nLocation: /owa/\r\nSet-Cookie: NSC_TMAS=secretvalue; path=/\r\nX-OWA-Version: 15.2.1544.4\r\n\r\n";
    let h = parse_http(raw).unwrap();
    assert_eq!(h.server.as_deref(), Some("Microsoft-IIS/10.0"));
    assert_eq!(h.location.as_deref(), Some("/owa/"));
    let all = format!("{:?}", h.headers);
    assert!(all.contains("NSC_TMAS"));
    assert!(!all.contains("secretvalue"));
    assert!(parse_http(b"SSH-2.0-x").is_none());
}

#[test]
fn remote_text_is_sanitized() {
    let s = sanitize_remote_text(b"<script>\x1b[31m\r\nhi", 100);
    assert!(!s.contains('\x1b') && !s.contains('\n'));
    assert!(sanitize_remote_text(&[b'a'; 500], 10).chars().count() <= 11);
}

// ---------------- detectors ----------------

fn obs(service: &str, product: Option<&str>, version: Option<&str>, method: &str) -> Observation {
    Observation {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        port: 22,
        transport: "tcp".into(),
        rtt_ms: 1.0,
        service: Some(service.into()),
        product: product.map(String::from),
        version: version.map(String::from),
        id_confidence: Confidence::High,
        id_method: method.into(),
        banner: None,
        tls: None,
        http: None,
        facts: BTreeMap::new(),
        observed_at: chrono::Utc::now(),
    }
}

#[test]
fn openssh_version_ranges() {
    assert_eq!(parse_openssh_version("9.6p1"), Some((9, 6, 1)));
    assert_eq!(parse_openssh_version("8.5p1"), Some((8, 5, 1)));
    assert!(regresshion_version_match((8, 5, 1)));
    assert!(regresshion_version_match((9, 7, 1)));
    assert!(!regresshion_version_match((9, 8, 1)));
    assert!(!regresshion_version_match((8, 4, 1)));
    assert!(regresshion_version_match((4, 3, 2)));
    assert!(!regresshion_version_match((4, 4, 1)));
}

#[test]
fn version_match_is_never_a_verified_finding() {
    let mut o = obs("ssh", Some("OpenSSH"), Some("9.6p1"), "banner");
    let a = assess(&o);
    let r = a.iter().find(|a| a.check_id == "UBX-PA-OPENSSH-REGRESSHION").unwrap();
    assert_eq!(r.outcome, Outcome::PotentiallyAffected);
    assert_eq!(r.confidence, Confidence::Medium);

    o.facts.insert("ssh_banner_comment".into(), "Debian-2+deb12u3".into());
    let a = assess(&o);
    let r = a.iter().find(|a| a.check_id == "UBX-PA-OPENSSH-REGRESSHION").unwrap();
    assert_eq!(r.confidence, Confidence::Low, "distro builds lower confidence (backports)");

    let o = obs("ssh", Some("OpenSSH"), Some("9.9p1"), "banner");
    assert!(assess(&o).iter().all(|a| a.check_id != "UBX-PA-OPENSSH-REGRESSHION"));
}

#[test]
fn redis_outcomes_follow_observed_facts() {
    let mut o = obs("redis", None, None, "http_probe");
    o.facts.insert("redis_auth".into(), "not_required".into());
    let a = assess(&o);
    assert!(a
        .iter()
        .any(|a| a.check_id == "UBX-VER-REDIS-NOAUTH" && a.outcome == Outcome::VerifiedFinding));
    o.facts.insert("redis_auth".into(), "required".into());
    let a = assess(&o);
    assert!(a
        .iter()
        .any(|a| a.check_id == "UBX-VER-REDIS-NOAUTH" && a.outcome == Outcome::NoFindingForCompletedChecks));
    o.facts.remove("redis_auth");
    let a = assess(&o);
    assert!(a
        .iter()
        .any(|a| a.check_id == "UBX-VER-REDIS-NOAUTH" && a.outcome == Outcome::Inconclusive));
}

#[test]
fn port_convention_lowers_confidence() {
    let o = obs("rdp", None, None, "port_convention");
    let a = assess(&o);
    let r = a.iter().find(|a| a.check_id == "UBX-EXP-RDP").unwrap();
    assert_eq!(r.confidence, Confidence::Low);
    assert!(r.limitations.contains("port number only"));
}

#[test]
fn edge_product_creates_coverage_gap() {
    let o = obs("https", Some("Fortinet FortiGate / FortiOS"), None, "tls_handshake");
    let a = assess(&o);
    assert!(a
        .iter()
        .any(|a| a.outcome == Outcome::ExposedService && a.check_id == "UBX-EXP-EDGE-INTERFACE"));
    assert!(a
        .iter()
        .any(|a| a.outcome == Outcome::NotAssessed && a.check_id == "UBX-GAP-EDGE-ADVISORIES"));
    assert!(
        a.iter().all(|a| a.outcome != Outcome::VerifiedFinding),
        "identification alone never verifies a CVE"
    );
}

// ---------------- contracts ----------------

#[test]
fn counters_serialize_as_strings_and_roundtrip() {
    let p = Progress {
        completed: 9_007_199_254_740_993,
        total: 10,
        ..Default::default()
    };
    let env = EventEnvelope {
        schema_version: SCHEMA_VERSION.into(),
        seq: 1,
        at: chrono::Utc::now(),
        event: Event::Progress {
            job_id: "j".into(),
            progress: p.clone(),
        },
    };
    let s = serde_json::to_string(&env).unwrap();
    assert!(s.contains("\"completed\":\"9007199254740993\""));
    assert!(s.contains("\"type\":\"progress\""));
    let back: EventEnvelope = serde_json::from_str(&s).unwrap();
    assert_eq!(back, env);
}

#[test]
fn outcome_enum_names_match_contract() {
    let names: Vec<String> = [
        Outcome::VerifiedFinding,
        Outcome::PotentiallyAffected,
        Outcome::ExposedService,
        Outcome::NoFindingForCompletedChecks,
        Outcome::Inconclusive,
        Outcome::NotApplicable,
        Outcome::NotAssessed,
    ]
    .iter()
    .map(|o| serde_json::to_string(o).unwrap())
    .collect();
    assert_eq!(
        names,
        [
            "\"verified_finding\"",
            "\"potentially_affected\"",
            "\"exposed_service\"",
            "\"no_finding_for_completed_checks\"",
            "\"inconclusive\"",
            "\"not_applicable\"",
            "\"not_assessed\""
        ]
    );
}

#[test]
fn report_builder_round_trips_a_finished_report() {
    use contrascan_core::export::ReportBuilder;
    let json = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/report_min.json")).unwrap();
    let r: contrascan_core::contracts::JobReport = serde_json::from_str(&json).unwrap();
    let rb = ReportBuilder::from_report(r.clone());
    assert_eq!(rb.state, r.summary.as_ref().map(|s| s.state));
    assert_eq!(rb.assessments.len(), r.assessments.len());
    let back = rb.report().unwrap();
    assert_eq!(back.services.len(), r.services.len());
    assert_eq!(back.job.job_id, r.job.job_id);
}

#[test]
fn lossy_path_heuristic_flags_only_the_starved_high_concurrency_case() {
    use contrascan_core::contracts::Progress;
    use contrascan_core::engine::lossy_path_suspected;
    let mk = |completed, open, closed| Progress {
        completed,
        open,
        closed,
        filtered: completed - open - closed,
        ..Default::default()
    };
    // Field case: Fast through a VM's user-mode NAT gave 2 open of 114,688, nothing refused.
    assert!(lossy_path_suspected(&mk(114_688, 2, 0), 1000));
    // Same range at Polite: ~45 open of 14,336 (0.3%) is a dropping firewall, not a lossy path.
    assert!(!lossy_path_suspected(&mk(14_336, 45, 0), 64));
    assert!(!lossy_path_suspected(&mk(114_688, 400, 0), 1000));
    assert!(!lossy_path_suspected(&mk(114_688, 2, 50), 1000));
    assert!(!lossy_path_suspected(&mk(10_000, 0, 0), 1000));
}
