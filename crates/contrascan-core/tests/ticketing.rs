//! Ticket content and the Freshservice -> SMTP -> Brevo fallback chain.
//! The SMTP relay is a fake server on 127.0.0.1; nothing leaves the machine.

use contrascan_core::contracts::*;
use contrascan_core::ticketing::*;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::{Arc, Mutex};

fn finding(outcome: Outcome, severity: Severity) -> Assessment {
    Assessment {
        check_id: "UBX-VER-REDIS-NOAUTH".into(),
        detector_version: "ubx-core@test".into(),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        port: 6379,
        outcome,
        severity,
        confidence: Confidence::High,
        title: "Redis <script>alert(1)</script>\r\nBcc: evil@example.com".into(),
        evidence: "PING answered \"+PONG\" & <b>bold</b>".into(),
        limitations: "Only PING was sent.".into(),
        cves: vec!["CVE-2099-0001".into()],
        references: vec!["https://redis.io/docs".into(), "javascript:alert(1)".into()],
        remediation: "Set requirepass.".into(),
        observed_at: chrono::Utc::now(),
        intel: None,
    }
}

#[test]
fn payload_targets_soc_group_and_escapes_remote_text() {
    let cfg = FreshserviceConfig {
        domain: "example.freshservice.com".into(),
        requester_email: "soc@example.com".into(),
        group_id: 4242,
        ..Default::default()
    };
    let a = finding(Outcome::VerifiedFinding, Severity::Critical);
    let p = ticket_payload(&cfg, &a, None, None, 42);
    assert_eq!(p["group_id"], 4242);
    assert_eq!(p["department_id"], 42);
    assert_eq!(p["priority"], 4);
    assert_eq!(p["status"], 2);
    assert_eq!(p["email"], "soc@example.com");
    let d = p["description"].as_str().unwrap();
    assert!(!d.contains("<script>"), "remote text must be escaped");
    assert!(d.contains("&lt;script&gt;"));
    assert!(d.contains("&amp; &lt;b&gt;"));
    assert!(d.contains("href=\"https://redis.io/docs\""));
    assert!(!d.contains("javascript:"), "only https references become links");
    assert!(d.contains("ContraScan-Key: UBX-VER-REDIS-NOAUTH|192.0.2.7|6379"));
    let tags: Vec<String> = serde_json::from_value(p["tags"].clone()).unwrap();
    assert!(tags.contains(&"contrascan".into()) && tags.contains(&"cve-2099-0001".into()));
}

#[test]
fn subject_cannot_inject_headers() {
    let s = ticket_subject(&finding(Outcome::VerifiedFinding, Severity::High));
    assert!(!s.contains('\r') && !s.contains('\n'));
    assert!(s.starts_with("[ContraScan][HIGH]"));
}

#[test]
fn priority_mapping() {
    assert_eq!(priority_for(&finding(Outcome::VerifiedFinding, Severity::Critical)).0, 4);
    assert_eq!(
        priority_for(&finding(Outcome::ExposedService, Severity::Critical)).0,
        3,
        "exposure capped at High"
    );
    assert_eq!(priority_for(&finding(Outcome::PotentiallyAffected, Severity::High)).0, 3);
    assert_eq!(priority_for(&finding(Outcome::ExposedService, Severity::Low)).0, 1);
    assert!(is_ticketable(&finding(Outcome::ExposedService, Severity::Low)));
    assert!(!is_ticketable(&finding(Outcome::NotAssessed, Severity::Info)));
    assert!(!is_ticketable(&finding(Outcome::NoFindingForCompletedChecks, Severity::Info)));
}

#[test]
fn config_validation_and_basic_auth() {
    let mut c = FreshserviceConfig::default();
    assert!(c.validate().is_err());
    c.domain = "https://example.freshservice.com/".into();
    assert_eq!(c.base_url().unwrap(), "https://example.freshservice.com");
    c.domain = "evil.com/path?x".into();
    assert!(c.base_url().is_err());
    assert_eq!(basic_auth_value("abc", "X"), "Basic YWJjOlg=");
    assert_eq!(basic_auth_value("ab", "X"), "Basic YWI6WA==");
    let s = Secrets {
        freshservice_api_key: Some("supersecret".into()),
        ..Default::default()
    };
    assert!(!format!("{s:?}").contains("supersecret"), "secrets must not appear in debug output");
}

#[test]
fn freshservice_error_bodies_are_readable() {
    let body = r#"{"description":"Validation failed","errors":[{"field":"department_id","message":"It should be one of these values","code":"invalid_value"}]}"#;
    let m = describe_fs_error(400, body);
    assert!(m.contains("department_id") && m.contains("HTTP 400"));
    assert!(describe_fs_error(401, "{}").contains("API key rejected"));
}

/// Minimal SMTP server: records the DATA section of one message.
fn fake_smtp() -> (u16, Arc<Mutex<String>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let data = Arc::new(Mutex::new(String::new()));
    let d2 = data.clone();
    std::thread::spawn(move || {
        if let Ok((s, _)) = l.accept() {
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            let _ = w.write_all(b"220 fake ESMTP\r\n");
            let mut in_data = false;
            let mut line = String::new();
            loop {
                line.clear();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        let _ = w.write_all(b"250 queued\r\n");
                    } else {
                        d2.lock().unwrap().push_str(&line);
                    }
                    continue;
                }
                let up = line.to_ascii_uppercase();
                let reply: &[u8] = if up.starts_with("EHLO") {
                    b"250-fake\r\n250 OK\r\n"
                } else if up.starts_with("DATA") {
                    in_data = true;
                    b"354 go\r\n"
                } else if up.starts_with("QUIT") {
                    let _ = w.write_all(b"221 bye\r\n");
                    break;
                } else {
                    b"250 OK\r\n"
                };
                let _ = w.write_all(reply);
            }
        }
    });
    (port, data)
}

#[test]
fn falls_back_to_smtp_relay_in_order() {
    let (port, data) = fake_smtp();
    let cfg = TicketingConfig {
        freshservice: FreshserviceConfig {
            enabled: false,
            group_id: 4242,
            group_name: "SOC Team".into(),
            ..Default::default()
        },
        fallback: EmailFallback {
            helpdesk_to: "helpdesk@example.com".into(),
            from_email: "contrascan@example.com".into(),
            relays: vec![
                // First relay is down (nothing listens on port 1): must be skipped, error recorded.
                SmtpRelay {
                    name: "relay-down".into(),
                    host: "127.0.0.1".into(),
                    port: 1,
                    security: SmtpSecurity::None,
                    ..Default::default()
                },
                SmtpRelay {
                    name: "relay-ok".into(),
                    host: "127.0.0.1".into(),
                    port,
                    security: SmtpSecurity::None,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    };
    let a = finding(Outcome::VerifiedFinding, Severity::Critical);
    let rec = deliver(&cfg, &Secrets::default(), &a, None, None, 77).expect("delivered");
    assert!(
        matches!(&rec.delivery, Delivery::Smtp { relay, .. } if relay == "relay-ok"),
        "{rec:?}"
    );
    assert_eq!(rec.failed_attempts.len(), 2, "{:?}", rec.failed_attempts);
    assert!(rec.failed_attempts[1].contains("relay-down"));
    std::thread::sleep(std::time::Duration::from_millis(200));
    let msg = data.lock().unwrap().clone();
    assert!(msg.contains("To: helpdesk@example.com"), "{msg}");
    assert!(msg.contains("[ContraScan][CRITICAL]"));
    let headers = msg.split("\r\n\r\n").next().unwrap();
    assert!(headers.contains("Subject:"), "{headers}");
    assert!(
        !headers.lines().any(|l| l.starts_with("Bcc:")),
        "subject newline must not become a header: {headers}"
    );
    assert!(msg.contains("SOC Team"), "fallback states intended routing");
}

#[test]
fn credentials_never_sent_over_plain_smtp() {
    let cfg = TicketingConfig {
        freshservice: FreshserviceConfig {
            enabled: false,
            ..Default::default()
        },
        fallback: EmailFallback {
            helpdesk_to: "helpdesk@example.com".into(),
            from_email: "contrascan@example.com".into(),
            relays: vec![SmtpRelay {
                name: "plain-auth".into(),
                host: "127.0.0.1".into(),
                port: 1,
                security: SmtpSecurity::None,
                username: "u".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    };
    let mut s = Secrets::default();
    s.smtp_passwords.insert("plain-auth".into(), "pw".into());
    let errs = deliver(&cfg, &s, &finding(Outcome::VerifiedFinding, Severity::High), None, None, 1).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("refusing to send credentials")), "{errs:?}");
}

#[test]
fn all_paths_failing_reports_every_error() {
    let cfg = TicketingConfig {
        freshservice: FreshserviceConfig {
            enabled: false,
            ..Default::default()
        },
        fallback: EmailFallback {
            helpdesk_to: "helpdesk@example.com".into(),
            brevo: BrevoConfig {
                enabled: true,
                sender_email: "x@example.com".into(),
                ..Default::default()
            },
            ..Default::default()
        },
    };
    let errs = deliver(
        &cfg,
        &Secrets::default(),
        &finding(Outcome::VerifiedFinding, Severity::High),
        None,
        None,
        1,
    )
    .unwrap_err();
    assert!(errs.iter().any(|e| e.contains("disabled")));
    assert!(errs.iter().any(|e| e.contains("Brevo: API key not set")));

    // Out of the box nothing is configured: no helpdesk address, no group. Delivery
    // stops with a clear reason instead of mailing a built-in default.
    let errs = deliver(
        &TicketingConfig::default(),
        &Secrets::default(),
        &finding(Outcome::VerifiedFinding, Severity::High),
        None,
        None,
        0,
    )
    .unwrap_err();
    assert!(errs.iter().any(|e| e.contains("helpdesk address not set")), "{errs:?}");
    assert!(TicketingConfig::default().freshservice.validate().is_err());
}
