//! Edge routers: what the engine recognises, what the bundled definitions say
//! about it, and that each new check carries fix steps. Fixtures only: the
//! strings below are what the vendors' software is documented to send, not
//! captures from real devices.

use contrascan_core::contracts::*;
use contrascan_core::identify::{apply_probe, bgp_message, classify_banner, parse_probe_response, service_by_port};
use contrascan_core::intel::{all, assess, bundled, IntelPack};
use contrascan_core::profiles::profile;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

fn today() -> chrono::NaiveDate {
    chrono::NaiveDate::from_ymd_opt(2026, 12, 15).unwrap()
}

fn blank(port: u16, service: &str) -> Observation {
    Observation {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
        port,
        transport: "tcp".into(),
        rtt_ms: 1.0,
        service: Some(service.into()),
        product: None,
        version: None,
        id_confidence: Confidence::Medium,
        id_method: "banner".into(),
        banner: None,
        tls: None,
        http: None,
        facts: BTreeMap::new(),
        observed_at: chrono::Utc::now(),
    }
}

/// An observation as the engine would hold it after a server-first banner.
fn from_banner(port: u16, banner: &[u8]) -> Observation {
    let c = classify_banner(banner, port);
    let mut o = blank(port, c.service.unwrap_or("unknown"));
    o.product = c.product;
    o.version = c.version;
    o.banner = Some(sanitize_remote_text(banner, 200));
    for (k, v) in c.facts {
        o.facts.insert(k, v);
    }
    o
}

/// A web service after the passive pass (`HEAD /`) and the pack's probes.
fn web(server: Option<&str>, pages: &[(&str, &[u8])]) -> Observation {
    let pack = bundled();
    let mut o = blank(443, "https");
    o.http = Some(HttpInfo {
        status_line: Some("HTTP/1.1 200 OK".into()),
        server: server.map(String::from),
        location: None,
        headers: vec![],
    });
    if let Some(s) = server {
        // What the passive pass does with a plain Server header.
        let (p, v) = s.split_once('/').map(|(p, v)| (p, Some(v))).unwrap_or((s, None));
        o.product = Some(p.to_string());
        o.version = v.map(String::from);
        o.facts.insert("product_evidence".into(), format!("server header '{s}'"));
    }
    for probe in &pack.probes {
        if !all(&o, &probe.applies) {
            continue;
        }
        let raw: &[u8] = pages
            .iter()
            .find(|(path, _)| *path == probe.path)
            .map(|(_, body)| *body)
            .unwrap_or(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        apply_probe(&mut o, probe, &parse_probe_response(raw));
    }
    o
}

fn result<'a>(a: &'a [Assessment], id: &str) -> &'a Assessment {
    a.iter()
        .find(|x| x.check_id == id)
        .unwrap_or_else(|| panic!("{id} missing: {:?}", a.iter().map(|x| &x.check_id).collect::<Vec<_>>()))
}

fn ids(a: &[Assessment]) -> Vec<&str> {
    a.iter().map(|x| x.check_id.as_str()).collect()
}

const WEBFIG: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>RouterOS router configuration page</title></head><body><h1>RouterOS v7.23.3</h1></body></html>";
const IOSXE: &[u8] =
    b"HTTP/1.1 200 OK\r\nServer: openresty\r\n\r\n<script>window.onload=function(){ url ='/webui';window.location.href=url;}</script>";

// ------------------------------------------------------------ recognition --

#[test]
fn the_default_outside_port_list_covers_what_routers_answer_on() {
    let p = profile("rapid-edge").unwrap();
    for port in [179, 830, 2000, 4786, 7547, 8291, 8728, 8729] {
        assert!(p.ports.contains(&port), "{port} missing from rapid-edge");
    }
    assert_eq!(p.ports.len(), 64);
    let mut sorted = p.ports.to_vec();
    sorted.dedup();
    assert_eq!(sorted.len(), 64, "no port listed twice");
    assert_eq!(service_by_port(179), Some("bgp"));
    assert_eq!(service_by_port(4786), Some("cisco-smart-install"));
    assert_eq!(service_by_port(8291), Some("winbox"));
    assert_eq!(service_by_port(2000), None, "2000 is also Cisco SCCP: only the greeting names it");
}

#[test]
fn a_bgp_message_is_told_apart_from_telnet() {
    let mut notification = vec![0xFFu8; 16];
    notification.extend_from_slice(&[0, 21, 3, 6, 5]);
    assert_eq!(bgp_message(&notification), Some("NOTIFICATION"));
    let c = classify_banner(&notification, 179);
    assert_eq!(c.service, Some("bgp"));
    assert_eq!(c.confidence, Some(Confidence::High));
    // Telnet also starts with 0xFF, and stays Telnet.
    let telnet = classify_banner(&[255, 251, 1, 255, 251, 3, b'\r', b'\n'], 23);
    assert_eq!(telnet.service, Some("telnet"));
    // Sixteen 0xFF bytes with an impossible length or type are not BGP.
    let mut bad = vec![0xFFu8; 16];
    bad.extend_from_slice(&[0xFF, 0xFF, 3]);
    assert_eq!(bgp_message(&bad), None);
    let mut bad_type = vec![0xFFu8; 16];
    bad_type.extend_from_slice(&[0, 19, 9]);
    assert_eq!(bgp_message(&bad_type), None);
}

#[test]
fn routeros_is_named_by_what_it_prints() {
    let ssh = classify_banner(b"SSH-2.0-ROSSSH\r\n", 22);
    assert_eq!(ssh.product.as_deref(), Some("MikroTik RouterOS"));
    assert_eq!(ssh.version, None, "the plain banner carries no release");
    let ssh_v = classify_banner(b"SSH-2.0-ROSSSH-7.23.3\r\n", 22);
    assert_eq!(ssh_v.version.as_deref(), Some("7.23.3"));

    let ftp = classify_banner(b"220 gw FTP server (MikroTik 6.49.10) ready\r\n", 21);
    assert_eq!(ftp.service, Some("ftp"));
    assert_eq!(ftp.product.as_deref(), Some("MikroTik RouterOS"));
    assert_eq!(ftp.version.as_deref(), Some("6.49.10"));

    let mut telnet = vec![255, 251, 1, 255, 251, 3];
    telnet.extend_from_slice(b"\r\nMikroTik v7.25beta2 (testing)\r\nLogin: ");
    let t = classify_banner(&telnet, 23);
    assert_eq!(t.service, Some("telnet"));
    assert_eq!(t.version.as_deref(), Some("7.25beta2"));

    // The bandwidth test greeting counts on its own port only.
    let hello = [0x01u8, 0, 0, 0];
    assert_eq!(classify_banner(&hello, 2000).service, Some("mikrotik-btest"));
    assert_eq!(classify_banner(&hello, 2001).service, None);
    assert_eq!(classify_banner(&[0x01, 0, 0, 0, 0], 2000).service, None);

    // Other software keeps its own name.
    let other = classify_banner(b"SSH-2.0-OpenSSH_9.6p1\r\n", 22);
    assert_eq!(other.product.as_deref(), Some("OpenSSH"));
    assert_eq!(classify_banner(b"220 ProFTPD Server ready\r\n", 21).product, None);
}

#[test]
fn web_pages_name_the_device_only_on_its_own_markers() {
    let ros = web(None, &[("/", WEBFIG)]);
    assert_eq!(ros.product.as_deref(), Some("MikroTik RouterOS (WebFig)"));
    assert_eq!(ros.version.as_deref(), Some("7.23.3"));

    // The Server header's version belongs to the web server, not to the router.
    let xe = web(Some("nginx/1.13.12"), &[("/", IOSXE)]);
    assert_eq!(xe.product.as_deref(), Some("Cisco IOS XE Web UI"));
    assert_eq!(xe.version, None);
    assert_eq!(xe.facts.get("product_evidence").map(String::as_str), Some("probe http-title"));

    let eapi = web(
        Some("nginx"),
        &[(
            "/command-api",
            b"HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\nWWW-Authenticate: Basic realm=\"COMMAND_API_AUTH\"\r\n\r\nUnable to authenticate user",
        )],
    );
    assert_eq!(eapi.product.as_deref(), Some("Arista EOS (eAPI)"));

    for (title, product) in [
        ("EdgeOS", "Ubiquiti EdgeOS"),
        ("UniFi OS", "Ubiquiti UniFi OS"),
        ("Cisco vManage", "Cisco Catalyst SD-WAN Manager"),
        ("Cisco Catalyst SD-WAN Manager", "Cisco Catalyst SD-WAN Manager"),
    ] {
        let page = format!("HTTP/1.1 200 OK\r\n\r\n<html><head><title>{title}</title></head></html>");
        let o = web(Some("nginx"), &[("/", page.as_bytes())]);
        assert_eq!(o.product.as_deref(), Some(product), "{title}");
    }

    // Pages that only talk about these products stay what they are.
    for body in [
        "<html><head><title>How to patch RouterOS v7.23.3</title></head><body>RouterOS v7.23.3 is out. Open the RouterOS router configuration page.</body></html>",
        "<html><head><title>IOS XE implant</title></head><body><pre>&lt;script&gt;window.onload=function(){ url ='/webui';window.location.href=url;}</pre> and <script>window.onload=function(){ url ='/webui';window.location.href=url;}</script></body></html>",
        "<html><head><title>EdgeOS vs UniFi OS: a comparison</title></head></html>",
        "<html><head><title>Barista training | Cisco SD-WAN explained</title></head></html>",
    ] {
        let page = format!("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n{body}");
        let o = web(Some("nginx/1.24.0"), &[("/", page.as_bytes())]);
        assert_eq!(o.product.as_deref(), Some("nginx"), "{body}");
        assert_eq!(o.version.as_deref(), Some("1.24.0"));
        let found = assess(&o, &bundled(), today());
        assert!(found.is_empty(), "an article is not a router: {:?}", ids(&found));
    }
}

// ------------------------------------------------------------ definitions --

#[test]
fn routeros_ssh_without_a_release_is_the_mikrotrick_precondition() {
    let pack = bundled();
    let o = from_banner(22, b"SSH-2.0-ROSSSH\r\n");
    let a = assess(&o, &pack, today());
    let m = result(&a, "UBX-INTEL-ROUTEROS-MIKROTRICK");
    assert_eq!(m.outcome, Outcome::PotentiallyAffected);
    assert_eq!(m.severity, Severity::Critical);
    assert_eq!(m.intel.as_ref().unwrap().tier, Tier::Hot);
    assert_eq!(m.intel.as_ref().unwrap().kev_date_added.as_deref(), Some("2026-09-25"));
    assert!(m.limitations.contains("does not show the RouterOS release"));
    assert!(contrascan_core::confirm::confirmable(m), "an operator who upgraded can say so");
    // The family row lists what no rule judged for this service.
    let fam = result(&a, "UBX-KEV-MIKROTIK");
    assert!(!fam.cves.contains(&"CVE-2026-67279".to_string()));
    assert!(fam.cves.contains(&"CVE-2018-14847".to_string()));
    assert!(
        !ids(&a).contains(&"UBX-INTEL-ROUTEROS-RELEASE-OUTDATED"),
        "no release, no release verdict"
    );

    // A 0.6.0 engine names the product ROSSSH: the same definitions still apply.
    let mut old = o.clone();
    old.product = Some("ROSSSH".into());
    assert!(ids(&assess(&old, &pack, today())).contains(&"UBX-INTEL-ROUTEROS-MIKROTRICK"));

    // Any other SSH server is left alone.
    let openssh = from_banner(22, b"SSH-2.0-OpenSSH_9.9p1\r\n");
    assert!(!ids(&assess(&openssh, &pack, today()))
        .iter()
        .any(|i| i.contains("ROUTEROS") || i.contains("MIKROTIK")));
}

#[test]
fn a_stated_routeros_release_is_judged_against_the_september_2026_fixes() {
    let pack = bundled();
    let verdict = |v: &str| {
        let mut o = blank(21, "ftp");
        o.product = Some("MikroTik RouterOS".into());
        o.version = Some(v.into());
        let a = assess(&o, &pack, today());
        let r = result(&a, "UBX-INTEL-ROUTEROS-RELEASE-OUTDATED").clone();
        (r.outcome, r.evidence)
    };
    for old in ["6.43.11", "6.49.20", "7.0", "7.19.4", "7.23.3", "7.24", "7.24.1"] {
        let (o, ev) = verdict(old);
        assert_eq!(o, Outcome::PotentiallyAffected, "{old}: {ev}");
    }
    for fixed in ["6.49.21", "6.49.22", "7.23.4", "7.23.6", "7.24.2", "7.24.3", "7.25", "7.26.1"] {
        let (o, ev) = verdict(fixed);
        assert_eq!(o, Outcome::NoFindingForCompletedChecks, "{fixed}: {ev}");
        assert!(ev.contains("includes the September 2026 fixes"));
    }
    // A testing build is not guessed at: 7.25beta2 predates the fix, 7.25beta3 has it.
    let (o, ev) = verdict("7.25beta2");
    assert_eq!(o, Outcome::Inconclusive, "{ev}");

    // 0.6.0 and 0.6.1 keep the web server's own version when a probe names the product, so a
    // WebFig page behind a proxy would be judged as "RouterOS 1.18.0". The definitions refuse
    // to judge a release on a web service unless the WebFig page itself stated it.
    let mut proxied = blank(443, "https");
    proxied.product = Some("MikroTik RouterOS (WebFig)".into());
    proxied.version = Some("1.18.0".into());
    let a = assess(&proxied, &pack, today());
    let r = result(&a, "UBX-INTEL-ROUTEROS-RELEASE-OUTDATED");
    assert_eq!(r.outcome, Outcome::Inconclusive, "{}", r.evidence);
    assert!(r.evidence.contains("web proxy"), "{}", r.evidence);

    // The WebFig page: the release verdict and the exposure of the page itself.
    let page = web(None, &[("/", WEBFIG)]);
    let a = assess(&page, &pack, today());
    assert_eq!(
        result(&a, "UBX-INTEL-ROUTEROS-RELEASE-OUTDATED").outcome,
        Outcome::PotentiallyAffected
    );
    let webfig = result(&a, "UBX-INTEL-ROUTEROS-WEBFIG-EXPOSED");
    assert_eq!(webfig.outcome, Outcome::VerifiedFinding);
    assert_eq!(webfig.intel.as_ref().unwrap().tier, Tier::Risky);
    assert!(webfig.cves.is_empty());
}

#[test]
fn cisco_juniper_arista_and_generic_router_exposures() {
    let pack = bundled();

    let xe = web(Some("openresty"), &[("/", IOSXE)]);
    let a = assess(&xe, &pack, today());
    let r = result(&a, "UBX-INTEL-IOSXE-WEBUI-EXPOSED");
    assert_eq!(r.outcome, Outcome::PotentiallyAffected);
    assert_eq!(r.confidence, Confidence::Low);
    assert_eq!(r.cves, vec!["CVE-2023-20198".to_string(), "CVE-2023-20273".to_string()]);
    assert_eq!(
        r.intel.as_ref().unwrap().tier,
        Tier::PreviouslyExploited,
        "on KEV since 2023: not this week's news"
    );
    let fam = result(&a, "UBX-KEV-CISCO-IOS");
    assert!(!fam.cves.contains(&"CVE-2023-20198".to_string()), "the rule already covers it");
    assert!(fam.evidence.contains("CVE-2025-20352") || fam.cves.contains(&"CVE-2025-20352".to_string()));

    let mut classic = blank(80, "http");
    classic.http = Some(HttpInfo {
        status_line: Some("HTTP/1.1 401 Unauthorized".into()),
        server: Some("cisco-IOS".into()),
        location: None,
        headers: vec![("www-authenticate".into(), "Basic realm=\"level_15_access\"".into())],
    });
    classic.product = Some("cisco-IOS".into());
    let a = assess(&classic, &pack, today());
    assert_eq!(result(&a, "UBX-INTEL-IOS-HTTP-EXPOSED").outcome, Outcome::VerifiedFinding);
    assert!(ids(&a).contains(&"UBX-KEV-CISCO-IOS"));

    let ssh = from_banner(22, b"SSH-2.0-Cisco-1.25\r\n");
    assert!(ids(&assess(&ssh, &pack, today())).contains(&"UBX-KEV-CISCO-IOS"));

    let smi = blank(4786, "cisco-smart-install");
    let a = assess(&smi, &pack, today());
    let r = result(&a, "UBX-INTEL-CISCO-SMART-INSTALL-EXPOSED");
    assert_eq!((r.outcome, r.confidence), (Outcome::PotentiallyAffected, Confidence::Low));
    assert!(r.limitations.starts_with("Port number only"));

    let eapi = web(
        Some("nginx"),
        &[(
            "/command-api",
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"COMMAND_API_AUTH\"\r\n\r\n",
        )],
    );
    let a = assess(&eapi, &pack, today());
    assert_eq!(result(&a, "UBX-INTEL-ARISTA-EAPI-EXPOSED").outcome, Outcome::VerifiedFinding);
    assert_eq!(result(&a, "UBX-KEV-ARISTA-EOS").cves, vec!["CVE-2026-7473".to_string()]);

    // A name that merely contains "arista" is not Arista.
    let mut cafe = blank(443, "https");
    cafe.product = Some("nginx".into());
    cafe.tls = Some(TlsInfo {
        subject: Some("CN=barista.example".into()),
        ..Default::default()
    });
    cafe.http = Some(HttpInfo {
        server: Some("nginx".into()),
        location: Some("https://barista.example/".into()),
        ..Default::default()
    });
    assert!(assess(&cafe, &pack, today()).is_empty());

    // BGP: a message is direct evidence, the open port alone is not.
    let mut notification = vec![0xFFu8; 16];
    notification.extend_from_slice(&[0, 21, 3, 6, 5]);
    let a = assess(&from_banner(179, &notification), &pack, today());
    let r = result(&a, "UBX-INTEL-BGP-OPEN-TO-STRANGERS");
    assert_eq!((r.outcome, r.confidence), (Outcome::VerifiedFinding, Confidence::High));
    assert!(r.evidence.contains("NOTIFICATION"));
    let a = assess(&blank(179, "bgp"), &pack, today());
    let r = result(&a, "UBX-INTEL-BGP-OPEN-TO-STRANGERS");
    assert_eq!((r.outcome, r.confidence), (Outcome::ExposedService, Confidence::Low));

    let netconf = from_banner(830, b"SSH-2.0-OpenSSH_7.5\r\n");
    assert!(ids(&assess(&netconf, &pack, today())).contains(&"UBX-INTEL-NETCONF-EXPOSED"));
    let plain_ssh = from_banner(22, b"SSH-2.0-OpenSSH_7.5\r\n");
    assert!(!ids(&assess(&plain_ssh, &pack, today())).contains(&"UBX-INTEL-NETCONF-EXPOSED"));

    let btest = from_banner(2000, &[1, 0, 0, 0]);
    let a = assess(&btest, &pack, today());
    assert_eq!(
        result(&a, "UBX-INTEL-ROUTEROS-BTEST-EXPOSED").cves,
        vec!["CVE-2026-67277".to_string()]
    );

    let winbox = blank(8291, "winbox");
    let a = assess(&winbox, &pack, today());
    let r = result(&a, "UBX-INTEL-ROUTEROS-WINBOX-EXPOSED");
    assert_eq!(
        (r.outcome, r.confidence, r.severity),
        (Outcome::ExposedService, Confidence::Low, Severity::Medium)
    );
}

// ------------------------------------------------------------ mitigations --

#[test]
fn every_router_check_carries_fix_steps_and_they_replace_the_one_liner() {
    let pack: std::sync::Arc<IntelPack> = bundled();
    let mit = pack.mitigations.as_ref().expect("bundled mitigations");
    let have: Vec<&str> = mit.mitigations.iter().map(|m| m.check_id.as_str()).collect();
    for id in [
        "routeros-mikrotrick",
        "routeros-release-outdated",
        "routeros-btest-exposed",
        "routeros-webfig-exposed",
        "routeros-winbox-exposed",
        "iosxe-webui-exposed",
        "ios-http-exposed",
        "cisco-smart-install-exposed",
        "arista-eapi-exposed",
        "sdwan-manager-exposed",
        "bgp-open-to-strangers",
        "netconf-exposed",
    ] {
        assert!(pack.rules.iter().any(|r| r.id == id), "rule {id} missing");
        let check = format!("UBX-INTEL-{}", id.to_ascii_uppercase());
        assert!(have.contains(&check.as_str()), "no mitigation for {check}");
    }
    for fam in [
        "cisco-ios",
        "mikrotik",
        "arista-eos",
        "juniper",
        "cisco-sdwan",
        "ubiquiti",
        "draytek",
    ] {
        assert!(pack.families.iter().any(|f| f.id == fam), "family {fam} missing");
        let check = format!("UBX-KEV-{}", fam.to_ascii_uppercase());
        assert!(have.contains(&check.as_str()), "no mitigation for {check}");
    }
    // Every reference is a link, and every rule says what it does not prove.
    let not_links: Vec<&str> = pack
        .rules
        .iter()
        .filter(|r| r.references.iter().any(|u| !u.starts_with("https://")))
        .map(|r| r.id.as_str())
        .collect();
    assert!(not_links.is_empty(), "references that are not https links: {not_links:?}");
    assert!(pack.rules.iter().all(|r| !r.limitations.trim().is_empty()));

    // In a result, the pack's steps stand where the rule's one line would.
    let o = from_banner(22, b"SSH-2.0-ROSSSH\r\n");
    let mut a = assess(&o, &pack, today());
    let one_liner = result(&a, "UBX-INTEL-ROUTEROS-MIKROTRICK").remediation.clone();
    mit.apply(&mut a);
    let shown = result(&a, "UBX-INTEL-ROUTEROS-MIKROTRICK").remediation.clone();
    assert_ne!(shown, one_liner);
    assert!(shown.contains("6.49.21, 7.23.6 or 7.24.3"), "{shown}");
    assert!(shown.contains("Until then:") && shown.contains("Afterwards:") && shown.contains("To confirm:"));
    assert!(shown.contains("user -2"), "the published sign of compromise is in the steps");
}
