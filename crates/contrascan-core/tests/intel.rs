//! Intel corpus: rule evaluation, KEV tiering, pack building, signatures, updates.

use contrascan_core::contracts::*;
use contrascan_core::intel::*;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

fn obs(server: &str, headers: &[(&str, &str)], location: Option<&str>, alpn: Option<&str>) -> Observation {
    Observation {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        port: 443,
        transport: "tcp".into(),
        rtt_ms: 1.0,
        service: Some(if alpn.is_some() { "https" } else { "http" }.into()),
        product: Some("Microsoft-IIS".into()),
        version: Some("10.0".into()),
        id_confidence: Confidence::High,
        id_method: "http_probe".into(),
        banner: None,
        tls: alpn.map(|a| TlsInfo {
            alpn: Some(a.into()),
            ..Default::default()
        }),
        http: Some(HttpInfo {
            status_line: Some("HTTP/1.1 302 Found".into()),
            server: Some(server.into()),
            location: location.map(String::from),
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }),
        facts: BTreeMap::new(),
        observed_at: chrono::Utc::now(),
    }
}

fn today() -> chrono::NaiveDate {
    chrono::NaiveDate::from_ymd_opt(2026, 12, 12).unwrap()
}

fn find<'a>(a: &'a [Assessment], id: &str) -> &'a Assessment {
    a.iter()
        .find(|x| x.check_id == id)
        .unwrap_or_else(|| panic!("{id} missing: {:?}", a.iter().map(|x| &x.check_id).collect::<Vec<_>>()))
}

#[test]
fn bundled_pack_is_complete() {
    let p = bundled();
    assert_eq!(p.schema, PACK_SCHEMA);
    assert!(p.kev.len() > 1000, "bundled pack must carry the KEV catalog");
    assert!(p.kev_catalog_version.is_some());
    assert!(p.sequence > 0);
    for cve in ["CVE-2026-142748", "CVE-2026-105519", "CVE-2026-145705", "CVE-2026-145693"] {
        assert!(p.rules.iter().any(|r| r.cves.iter().any(|c| c == cve)), "{cve} rule missing");
    }
    // KEV-listed rules were refreshed from the catalog at build time.
    let nem = p.rules.iter().find(|r| r.id == "nemesiis").unwrap();
    assert_eq!(nem.kev_date_added.as_deref(), Some("2026-12-09"));
    assert!(nem.ransomware_use && nem.exploited_in_wild);
    assert!(!p.cta.url.is_empty() && !p.cta.button.is_empty());
}

#[test]
fn iis_with_aspnet_forms_and_h2_hits_all_three_iis_rules() {
    let o = obs(
        "Microsoft-IIS/10.0",
        &[
            ("x-powered-by", "ASP.NET"),
            ("x-aspnet-version", "4.0.30319"),
            ("set-cookie-names", "ASP.NET_SessionId"),
        ],
        Some("/Account/Login.aspx?ReturnUrl=%2f"),
        Some("h2"),
    );
    let a = assess(&o, &bundled(), today());
    for id in ["UBX-INTEL-NEMESIIS", "UBX-INTEL-IIS-FORMS-BYPASS", "UBX-INTEL-IIS2BLEED"] {
        let r = find(&a, id);
        assert_eq!(r.outcome, Outcome::PotentiallyAffected, "{id}");
        assert_ne!(r.outcome, Outcome::VerifiedFinding, "preconditions never verify a CVE");
        assert!(
            r.limitations.to_lowercase().contains("patch level"),
            "{id} must state the patch-level limit"
        );
    }
    let nem = find(&a, "UBX-INTEL-NEMESIIS");
    let tag = nem.intel.as_ref().unwrap();
    assert_eq!(tag.tier, Tier::Hot);
    assert_eq!(nem.severity, Severity::Critical);
    // IIS2Bleed is not on KEV in this catalog: stays "risky", not exploited.
    let bleed = find(&a, "UBX-INTEL-IIS2BLEED").intel.clone().unwrap();
    assert_eq!(bleed.tier, Tier::Risky);
    assert!(!bleed.exploited_in_wild);
}

#[test]
fn iis2bleed_precondition_follows_alpn() {
    let p = bundled();
    let h11 = assess(&obs("Microsoft-IIS/10.0", &[], None, Some("http/1.1")), &p, today());
    assert_eq!(find(&h11, "UBX-INTEL-IIS2BLEED").outcome, Outcome::NotApplicable);
    assert_eq!(find(&h11, "UBX-INTEL-IIS2BLEED").severity, Severity::Info);

    let plain = assess(&obs("Microsoft-IIS/10.0", &[], None, None), &p, today());
    assert_eq!(find(&plain, "UBX-INTEL-IIS2BLEED").outcome, Outcome::NotApplicable);

    let h3 = assess(&obs("Microsoft-IIS/10.0", &[("alt-svc", "h3=\":443\"")], None, None), &p, today());
    assert_eq!(find(&h3, "UBX-INTEL-IIS2BLEED").outcome, Outcome::PotentiallyAffected);

    let httpapi = assess(&obs("Microsoft-HTTPAPI/2.0", &[], None, Some("h2")), &p, today());
    assert_eq!(find(&httpapi, "UBX-INTEL-IIS2BLEED").outcome, Outcome::PotentiallyAffected);
}

#[test]
fn iis_without_aspnet_is_inconclusive_and_low() {
    let a = assess(&obs("Microsoft-IIS/10.0", &[], None, Some("http/1.1")), &bundled(), today());
    let r = find(&a, "UBX-INTEL-NEMESIIS");
    assert_eq!(r.outcome, Outcome::Inconclusive);
    assert_eq!(r.severity, Severity::Low, "inconclusive must not shout CRITICAL");
}

#[test]
fn non_iis_servers_get_no_iis_results() {
    let a = assess(&obs("nginx/1.24.0", &[], None, Some("h2")), &bundled(), today());
    assert!(
        a.iter().all(|x| !x.check_id.starts_with("UBX-INTEL-")),
        "{:?}",
        a.iter().map(|x| &x.check_id).collect::<Vec<_>>()
    );
}

#[test]
fn exchange_owa_is_hot_potentially_affected() {
    let a = assess(
        &obs("Microsoft-IIS/10.0", &[("x-owa-version", "15.2.1748.10")], Some("/owa/"), None),
        &bundled(),
        today(),
    );
    let r = find(&a, "UBX-INTEL-EXCHANGE-OWA-XSS");
    assert_eq!(r.outcome, Outcome::PotentiallyAffected);
    assert_eq!(r.intel.as_ref().unwrap().tier, Tier::Hot);
    // The family summary excludes the CVE already reported by the hot rule.
    let fam = find(&a, "UBX-KEV-EXCHANGE");
    assert!(!fam.cves.contains(&"CVE-2026-145693".to_string()));
}

fn curated() -> IntelPack {
    IntelPack::parse(include_bytes!("../../../data/intel/curated.json")).unwrap()
}

fn kev(entries: &[(&str, &str, &str, &str)]) -> serde_json::Value {
    serde_json::json!({
        "catalogVersion": "test.1",
        "dateReleased": "2026-12-12T00:00:00Z",
        "vulnerabilities": entries.iter().map(|(cve, vendor, product, date)| serde_json::json!({
            "cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": format!("{vendor} {product} flaw"),
            "dateAdded": date, "dueDate": "2026-12-31", "knownRansomwareCampaignUse": "Unknown", "shortDescription": ""
        })).collect::<Vec<_>>()
    })
}

#[test]
fn build_upgrades_risky_rule_when_cve_lands_on_kev() {
    let now = chrono::Utc::now();
    let p = build_pack(
        &curated(),
        &kev(&[("CVE-2026-145705", "Microsoft", "Windows", "2026-12-14")]),
        7,
        now,
    )
    .unwrap();
    let r = p.rules.iter().find(|r| r.id == "iis2bleed").unwrap();
    assert_eq!(r.tier, Tier::Hot, "a risky rule whose CVE is added to KEV becomes hot");
    assert!(r.exploited_in_wild);
    assert_eq!(r.kev_date_added.as_deref(), Some("2026-12-14"));
    assert_eq!(p.sequence, 7);
    assert!(build_pack(&curated(), &serde_json::json!({"vulnerabilities": []}), 1, now).is_err());
}

#[test]
fn kev_family_tiers_follow_the_window() {
    let now = chrono::Utc::now();
    let p = build_pack(
        &curated(),
        &kev(&[
            ("CVE-2026-0001", "Fortinet", "FortiOS", "2026-12-01"),
            ("CVE-2020-0002", "Fortinet", "FortiOS", "2020-01-01"),
        ]),
        1,
        now,
    )
    .unwrap();
    let mut o = obs("x", &[], None, None);
    o.product = Some("Fortinet FortiGate / FortiOS".into());
    let a = assess(&o, &p, today());
    let f = find(&a, "UBX-KEV-FORTINET");
    assert_eq!(f.intel.as_ref().unwrap().tier, Tier::Exploited);
    assert_eq!(f.severity, Severity::High);
    assert!(f.title.contains("1 currently exploited, 1 previously exploited"));
    assert_eq!(f.confidence, Confidence::Low, "family match is a checklist, not a finding");

    let later = chrono::NaiveDate::from_ymd_opt(2027, 12, 1).unwrap();
    let f = assess(&o, &p, later)
        .into_iter()
        .find(|x| x.check_id == "UBX-KEV-FORTINET")
        .unwrap();
    assert_eq!(f.intel.unwrap().tier, Tier::PreviouslyExploited);
}

#[test]
fn signatures_verify_and_reject_tampering_and_unknown_keys() {
    let (secret, public) = keygen();
    let keys = parse_trusted_keys(&format!("ubx-test {public}\n# comment\n")).unwrap();
    let bytes = serde_json::to_vec(&*bundled()).unwrap();
    let sig = sign(&bytes, &secret, "ubx-test").unwrap();
    assert_eq!(verify(&bytes, &sig, &keys).unwrap(), "ubx-test");

    let mut tampered = bytes.clone();
    let last = tampered.len() - 2;
    tampered[last] ^= 1;
    assert!(verify(&tampered, &sig, &keys).is_err());

    let (other, _) = keygen();
    let forged = sign(&bytes, &other, "ubx-test").unwrap();
    assert!(verify(&bytes, &forged, &keys).is_err(), "right id, wrong key");
    let unknown = Signature {
        key_id: "someone-else".into(),
        ..sig.clone()
    };
    assert!(verify(&bytes, &unknown, &keys).unwrap_err().contains("not trusted"));
    assert!(parse_trusted_keys("bad").is_err());
}

#[test]
fn install_refuses_rollback_and_load_prefers_newer_verified_pack() {
    let dir = tempfile::tempdir().unwrap();
    let (secret, public) = keygen();
    let keys = parse_trusted_keys(&format!("k1 {public}")).unwrap();
    let bundled_seq = bundled().sequence;

    // Newer pack installs and becomes active.
    let mut newer = (*bundled()).clone();
    newer.sequence = bundled_seq + 1;
    newer.pack_version = "9999.01.01.0000".into();
    let nb = serde_json::to_vec(&newer).unwrap();
    let ns = sign(&nb, &secret, "k1").unwrap();
    install(dir.path(), &nb, &ns, &keys, bundled_seq).unwrap();
    let (active, st) = load_active(dir.path(), &keys);
    assert_eq!(active.sequence, bundled_seq + 1);
    assert!(st.source.contains("k1"));

    // Same or older sequence is refused.
    assert!(install(dir.path(), &nb, &ns, &keys, newer.sequence)
        .unwrap_err()
        .contains("not newer"));

    // A cached pack tampered on disk is ignored in favour of the bundled one.
    std::fs::write(dir.path().join("pack.json"), [nb.clone(), b" ".to_vec()].concat()).unwrap();
    let (active, st) = load_active(dir.path(), &keys);
    assert_eq!(active.sequence, bundled_seq);
    assert!(st.source.contains("bundled"));

    // Without trusted keys nothing but the bundled pack is used.
    let (active, _) = load_active(dir.path(), &[]);
    assert_eq!(active.sequence, bundled_seq);
}

#[test]
fn update_policy_due_logic() {
    let now = chrono::Utc::now();
    let (_, public) = keygen();
    let mut c = UpdateConfig {
        extra_trusted_keys: format!("test {public}"),
        policy: UpdatePolicy::Manual,
        ..Default::default()
    };
    assert!(!c.due(now, true), "manual never auto-updates");
    c.policy = UpdatePolicy::OnLaunch;
    assert!(c.due(now, true) && !c.due(now, false));
    c.policy = UpdatePolicy::Daily;
    assert!(c.due(now, false));
    c.last_check = Some((now - chrono::Duration::hours(2)).to_rfc3339());
    assert!(!c.due(now, false));
    c.last_check = Some((now - chrono::Duration::hours(30)).to_rfc3339());
    assert!(c.due(now, false));
}

#[test]
fn intel_tag_is_additive_in_the_contract() {
    // A 1.0 assessment (no "intel" key) still deserializes.
    let a = Assessment {
        check_id: "X".into(),
        detector_version: "d".into(),
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 1,
        outcome: Outcome::ExposedService,
        severity: Severity::Low,
        confidence: Confidence::Low,
        title: "t".into(),
        evidence: "e".into(),
        limitations: "l".into(),
        cves: vec![],
        references: vec![],
        remediation: "r".into(),
        observed_at: chrono::Utc::now(),
        intel: None,
    };
    let v = serde_json::to_value(&a).unwrap();
    assert!(v.get("intel").is_none());
    let back: Assessment = serde_json::from_value(v).unwrap();
    assert_eq!(back, a);
}

// ------------------------------------------------------- fingerprint probes --

fn exchange(build: &str, facts: &[(&str, &str)]) -> Observation {
    let mut o = obs("Microsoft-IIS/10.0", &[], Some("/owa/"), Some("http/1.1"));
    o.product = Some("Microsoft Exchange".into());
    o.version = Some(build.into());
    for (k, v) in facts {
        o.facts.insert(k.to_string(), v.to_string());
    }
    label_version(&mut o, &bundled());
    o
}

#[test]
fn bundled_probes_are_read_only_and_valid() {
    let pack = bundled();
    assert!(pack.probes.len() >= 5);
    for p in &pack.probes {
        p.validate().unwrap();
        assert!(
            p.method.eq_ignore_ascii_case("GET") || p.method.eq_ignore_ascii_case("HEAD"),
            "{}",
            p.id
        );
        assert!(!p.safety.is_empty(), "probe {} must say why it is safe", p.id);
    }
}

#[test]
fn probe_validation_refuses_unsafe_requests() {
    let base = bundled().probes[0].clone();
    let mut p = base.clone();
    p.method = "POST".into();
    assert!(p.validate().is_err(), "only GET/HEAD");
    let mut p = base.clone();
    p.path = "/a\r\nX-Injected: 1".into();
    assert!(p.validate().is_err(), "no header injection");
    let mut p = base.clone();
    p.path = "http://evil.example/".into();
    assert!(p.validate().is_err(), "path only, no absolute URL");
    let mut p = base;
    p.extract[0].regex = Some("(unclosed".into());
    assert!(p.validate().is_err(), "regex must compile");
}

#[test]
fn exchange_builds_get_labels_and_support_status() {
    let o = exchange("15.1.2507.39", &[]);
    assert_eq!(o.facts["version_label"], "Exchange 2016 CU23 (behind the final 15.1.2507.77)");
    assert!(o.facts["support_status"].contains("end of support"));
    assert_eq!(
        exchange("15.1.2507.77", &[]).facts["version_label"],
        "Exchange 2016 CU23 (final October 2026 update)"
    );
    assert_eq!(
        exchange("15.2.1258.34", &[]).facts["version_label"],
        "Exchange 2019 before CU14 (no in place path to SE)"
    );
    let se = exchange("15.2.2562.57", &[]);
    assert_eq!(se.facts["version_label"], "Exchange Server SE");
    assert!(!assess(&se, &bundled(), today())
        .iter()
        .any(|a| a.check_id == "UBX-INTEL-EXCHANGE-EOS"));
    let a = assess(&o, &bundled(), today());
    let eos = find(&a, "UBX-INTEL-EXCHANGE-EOS");
    assert_eq!(eos.outcome, Outcome::VerifiedFinding);
    assert!(
        eos.evidence.contains("15.1.2507.39") && eos.evidence.contains("Exchange 2016 CU23"),
        "{}",
        eos.evidence
    );
}

#[test]
fn owa_blocked_from_the_internet_is_not_hot() {
    let a = assess(&exchange("15.1.2507.39", &[("fp_owa_logon_status", "403")]), &bundled(), today());
    let x = find(&a, "UBX-INTEL-EXCHANGE-OWA-XSS");
    assert_eq!(x.outcome, Outcome::NotApplicable);
    assert_eq!(x.severity, Severity::Info);
    assert!(x.evidence.contains("HTTP 403"), "{}", x.evidence);
    let a = assess(&exchange("15.1.2507.39", &[("fp_owa_logon_status", "200")]), &bundled(), today());
    let x = find(&a, "UBX-INTEL-EXCHANGE-OWA-XSS");
    assert_eq!((x.outcome, x.confidence), (Outcome::PotentiallyAffected, Confidence::High));
}

#[test]
fn netscaler_build_date_decides_the_2026_rce_verdict() {
    let ns = |date: Option<&str>| {
        let mut o = obs("", &[], Some("/vpn/index.html"), Some("http/1.1"));
        o.product = Some("Citrix NetScaler ADC / Gateway".into());
        o.version = None;
        if let Some(d) = date {
            o.facts.insert("fp_netscaler_build_date".into(), d.into());
        }
        find(&assess(&o, &bundled(), today()), "UBX-INTEL-NETSCALER-2026-RCE").outcome
    };
    assert_eq!(ns(Some("2026-06-01")), Outcome::PotentiallyAffected);
    assert_eq!(ns(Some("2026-09-15")), Outcome::Inconclusive);
    assert_eq!(ns(Some("2026-11-02")), Outcome::NoFindingForCompletedChecks);
    assert_eq!(ns(None), Outcome::Inconclusive);
}

#[test]
fn probe_response_parsing_and_extraction() {
    use contrascan_core::identify::{apply_probe, gzip_mtime, parse_probe_response};
    let r = parse_probe_response(b"HTTP/1.1 401 Unauthorized\r\nX-OWA-Version: 15.1.2507.39\r\nX-FEServer: LAB-EXCH01\r\n\r\n");
    assert_eq!(r.status, Some(401));
    let mut o = obs("Microsoft-IIS/10.0", &[], None, Some("http/1.1"));
    let ews = bundled().probes.iter().find(|p| p.id == "exchange-ews").unwrap().clone();
    assert!(apply_probe(&mut o, &ews, &r));
    assert_eq!(o.product.as_deref(), Some("Microsoft Exchange"));
    assert_eq!(o.version.as_deref(), Some("15.1.2507.39"));
    assert_eq!(o.facts["fp_exchange_server"], "LAB-EXCH01");
    assert_eq!(o.facts["fp_exchange_ews_status"], "401");
    // A header that is not a build number is not taken as one.
    let mut o2 = obs("Microsoft-IIS/10.0", &[], None, None);
    assert!(!apply_probe(
        &mut o2,
        &ews,
        &parse_probe_response(b"HTTP/1.1 404 Not Found\r\nX-OWA-Version: <script>\r\n\r\n")
    ));
    assert_eq!(o2.version.as_deref(), Some("10.0"));
    // gzip MTIME (RFC 1952), little endian.
    let t = 1_780_315_200u32.to_le_bytes();
    assert_eq!(
        gzip_mtime(&[0x1f, 0x8b, 8, 0, t[0], t[1], t[2], t[3], 0, 3]).as_deref(),
        Some("2026-06-01")
    );
    assert_eq!(gzip_mtime(b"not gzip at all"), None);
}

#[test]
fn notes_render_facts_and_version() {
    let o = exchange("15.1.2507.39", &[("fp_exchange_server", "LAB-EXCH01")]);
    assert_eq!(
        render("{fact:fp_exchange_server} runs {version}", &o),
        "LAB-EXCH01 runs 15.1.2507.39"
    );
    assert_eq!(render("{fact:missing}", &o), "unknown");
}

#[test]
fn ecp_redirecting_to_a_blocked_owa_is_not_exposed() {
    let blocked = exchange(
        "15.1.2507.39",
        &[
            ("fp_ecp_status", "302"),
            (
                "fp_ecp_location",
                "https://192.0.2.10/owa/auth/logon.aspx?url=https%3a%2f%2f192.0.2.10%2fecp%2f&reason=0",
            ),
            ("fp_owa_logon_status", "403"),
        ],
    );
    assert_eq!(
        find(&assess(&blocked, &bundled(), today()), "UBX-INTEL-EXCHANGE-ECP-EXPOSED").outcome,
        Outcome::NotApplicable
    );
    let open = exchange("15.1.2507.39", &[("fp_ecp_status", "200")]);
    assert_eq!(
        find(&assess(&open, &bundled(), today()), "UBX-INTEL-EXCHANGE-ECP-EXPOSED").outcome,
        Outcome::VerifiedFinding
    );
}

#[test]
fn netscaler_nfactor_portal_date_is_a_medium_confidence_fallback() {
    use contrascan_core::identify::{apply_probe, parse_probe_response};
    let probe = bundled().probes.iter().find(|p| p.id == "netscaler-logonpoint").unwrap().clone();
    let mut o = obs("Apache", &[], Some("/logon/LogonPoint/index.html"), Some("http/1.1"));
    o.product = Some("Citrix NetScaler ADC / Gateway".into());
    o.version = None;
    assert!(apply_probe(
        &mut o,
        &probe,
        &parse_probe_response(b"HTTP/1.1 200 OK\r\nLast-Modified: Mon, 09 Nov 2026 11:20:19 GMT\r\n\r\n")
    ));
    assert_eq!(o.facts["fp_netscaler_asset_date"], "2026-11-09");
    let a = find(&assess(&o, &bundled(), today()), "UBX-INTEL-NETSCALER-2026-RCE").clone();
    assert_eq!(a.outcome, Outcome::NoFindingForCompletedChecks);
    o.facts.insert("fp_netscaler_asset_date".into(), "2026-05-02".into());
    let a = find(&assess(&o, &bundled(), today()), "UBX-INTEL-NETSCALER-2026-RCE").clone();
    assert_eq!((a.outcome, a.confidence), (Outcome::PotentiallyAffected, Confidence::Medium));
}
