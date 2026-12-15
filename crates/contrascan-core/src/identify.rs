//! Bounded, non-destructive service identification for an open TCP port.
//!
//! Per open service at most: wait for a server-first banner, one TLS handshake,
//! one `HEAD /` request, and (only for Redis) one `PING`. No credentials, no
//! path probing, no payloads. Every read is size- and time-bounded.

use crate::contracts::{sanitize_remote_text, Confidence, HttpInfo, Observation, TlsInfo};
use crate::profiles::tls_likely;
use chrono::{TimeZone, Utc};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

const MAX_READ: usize = 4096;
const BANNER_CHARS: usize = 240;

#[derive(Debug, Clone)]
pub struct IdentifyConfig {
    pub connect_timeout: Duration,
    pub banner_wait: Duration,
    pub io_timeout: Duration,
    pub total: Duration,
    /// Intel pack whose fingerprint probes and version labels run after
    /// identification. None = no extra requests.
    pub intel: Option<Arc<crate::intel::IntelPack>>,
}

/// Bytes read from one fingerprint probe response (headers + start of body).
const PROBE_MAX_READ: usize = 64 * 1024;

pub fn user_agent() -> String {
    format!(
        "UBX-ContraScan/{} (authorized exposure assessment)",
        crate::contracts::ENGINE_VERSION
    )
}

/// Read until `max` bytes, EOF, or no new data for `idle` after the first chunk, bounded by `wait`.
async fn read_bounded<S: AsyncRead + Unpin>(s: &mut S, wait: Duration, max: usize) -> Vec<u8> {
    let mut buf = vec![0u8; max];
    let mut n = 0usize;
    let deadline = Instant::now() + wait;
    loop {
        let now = Instant::now();
        if now >= deadline || n >= max {
            break;
        }
        // After the first bytes, only linger briefly for the rest of the response.
        let budget = if n == 0 {
            deadline - now
        } else {
            (deadline - now).min(Duration::from_millis(250))
        };
        match timeout(budget, s.read(&mut buf[n..])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(k)) => n += k,
            _ => break,
        }
    }
    buf.truncate(n);
    buf
}

fn http_request(ip: IpAddr, port: u16) -> String {
    let host = match port {
        80 | 443 => ip.to_string(),
        p => format!("{ip}:{p}"),
    };
    format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        user_agent()
    )
}

const INTERESTING_HEADERS: &[&str] = &[
    "server",
    "location",
    "x-powered-by",
    "www-authenticate",
    "x-owa-version",
    "x-aspnet-version",
    "x-elastic-product",
    "x-jenkins",
    "x-frame-options",
    "strict-transport-security",
    "alt-svc",
    "x-aspnetmvc-version",
    "microsoftsharepointteamservices",
];

pub fn parse_http(raw: &[u8]) -> Option<HttpInfo> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status = lines.next()?.trim();
    if !status.starts_with("HTTP/") {
        return None;
    }
    let mut info = HttpInfo {
        status_line: Some(sanitize_remote_text(status.as_bytes(), 120)),
        ..Default::default()
    };
    let mut cookies: Vec<String> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = sanitize_remote_text(v.trim().as_bytes(), 200);
        match k.as_str() {
            "server" => info.server = Some(v.clone()),
            "location" => info.location = Some(v.clone()),
            "set-cookie" => {
                // Keep cookie names only; values may be session secrets.
                if let Some(name) = v.split('=').next() {
                    cookies.push(name.trim().to_string());
                }
                continue;
            }
            _ => {}
        }
        if INTERESTING_HEADERS.contains(&k.as_str()) && info.headers.len() < 12 {
            info.headers.push((k, v));
        }
    }
    if !cookies.is_empty() {
        cookies.truncate(8);
        info.headers.push(("set-cookie-names".to_string(), cookies.join(", ")));
    }
    Some(info)
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct BannerClass {
    pub service: Option<&'static str>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub confidence: Option<Confidence>,
    pub facts: Vec<(String, String)>,
}

/// A BGP message header (RFC 4271): sixteen 0xFF bytes, a length from 19 to 4096, a type
/// from 1 to 5. A speaker that sends one to a stranger answers hosts that are not its peers.
pub fn bgp_message(b: &[u8]) -> Option<&'static str> {
    if b.len() < 19 || !b[..16].iter().all(|&x| x == 0xFF) {
        return None;
    }
    if !(19..=4096).contains(&u16::from_be_bytes([b[16], b[17]])) {
        return None;
    }
    Some(match b[18] {
        1 => "OPEN",
        2 => "UPDATE",
        3 => "NOTIFICATION",
        4 => "KEEPALIVE",
        5 => "ROUTE-REFRESH",
        _ => return None,
    })
}

/// The RouterOS release a banner states after `marker`, e.g. "6.49.10" or "7.25beta2".
/// Only what the device itself prints is kept.
fn routeros_version_after(text: &str, marker: &str) -> Option<String> {
    let rest = &text[text.find(marker)? + marker.len()..];
    let v: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
        .take(16)
        .collect();
    let v = v.trim_end_matches('.').to_string();
    let dotted = v.split('.').count() >= 2 && v.starts_with(|c: char| c.is_ascii_digit());
    dotted.then_some(v)
}

const ROUTEROS: &str = "MikroTik RouterOS";

/// Classify a server-first banner (bytes received before we sent anything).
pub fn classify_banner(b: &[u8], port: u16) -> BannerClass {
    let mut c = BannerClass::default();
    if b.is_empty() {
        return c;
    }
    let text = String::from_utf8_lossy(b);
    let first = text.lines().next().unwrap_or("").trim();
    if let Some(kind) = bgp_message(b) {
        // Checked before Telnet: both start with 0xFF.
        c.service = Some("bgp");
        c.confidence = Some(Confidence::High);
        c.facts.push(("bgp_message".into(), kind.into()));
    } else if port == 2000 && b == [0x01, 0x00, 0x00, 0x00] {
        // The RouterOS bandwidth test server greets every TCP client with these four bytes.
        c.service = Some("mikrotik-btest");
        c.product = Some(ROUTEROS.into());
        c.confidence = Some(Confidence::Medium);
        c.facts.push(("btest_hello".into(), "01 00 00 00 on TCP 2000".into()));
    } else if b[0] == 0xFF {
        c.service = Some("telnet");
        c.confidence = Some(Confidence::High);
        c.facts
            .push(("telnet_negotiation".into(), "IAC option negotiation observed".into()));
        if let Some(v) = routeros_version_after(&text, "MikroTik v") {
            c.product = Some(ROUTEROS.into());
            c.version = Some(v);
        }
    } else if let Some(rest) = first.strip_prefix("SSH-") {
        c.service = Some("ssh");
        c.confidence = Some(Confidence::High);
        // SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4
        let ident = rest.split_once('-').map(|x| x.1).unwrap_or("");
        let (software, comment) = match ident.split_once(' ') {
            Some((s, cmt)) => (s, Some(cmt)),
            None => (ident, None),
        };
        if software.starts_with("ROSSSH") {
            // RouterOS names its SSH server ROSSSH. A release after it is kept when one is given.
            c.product = Some(ROUTEROS.into());
            c.version = routeros_version_after(software, "ROSSSH-");
        } else if let Some((prod, ver)) = software.split_once('_') {
            c.product = Some(prod.to_string());
            c.version = Some(ver.to_string());
        } else if !software.is_empty() {
            c.product = Some(software.to_string());
        }
        if let Some(cmt) = comment {
            c.facts
                .push(("ssh_banner_comment".into(), sanitize_remote_text(cmt.as_bytes(), 80)));
        }
    } else if first.starts_with("RFB ") {
        c.service = Some("vnc");
        c.confidence = Some(Confidence::High);
        c.version = Some(first.trim_start_matches("RFB ").to_string());
    } else if b.len() > 5 && b[3] == 0 && (b[4] == 0x0a || b[4] == 0xff) {
        // MySQL/MariaDB initial handshake (protocol 10) or error packet.
        c.service = Some("mysql");
        c.confidence = Some(if port == 3306 { Confidence::High } else { Confidence::Medium });
        if b[4] == 0x0a {
            let ver: Vec<u8> = b[5..].iter().take_while(|&&x| x != 0).take(40).copied().collect();
            let v = String::from_utf8_lossy(&ver).to_string();
            c.product = Some(
                if v.to_ascii_lowercase().contains("mariadb") {
                    "MariaDB"
                } else {
                    "MySQL"
                }
                .to_string(),
            );
            c.version = Some(v);
        } else {
            c.facts
                .push(("mysql_handshake".into(), "error packet (host not allowed or similar)".into()));
        }
    } else if first.starts_with("220") {
        let up = first.to_ascii_uppercase();
        if up.contains("FTP") || port == 21 || port == 2121 {
            c.service = Some("ftp");
        } else if up.contains("SMTP") || matches!(port, 25 | 465 | 587) {
            c.service = Some("smtp");
        } else {
            c.service = Some("smtp-or-ftp");
        }
        c.confidence = Some(Confidence::Medium);
        if up.contains("MICROSOFT ESMTP") {
            c.product = Some("Microsoft Exchange SMTP".into());
        } else if up.contains("POSTFIX") {
            c.product = Some("Postfix".into());
        } else if up.contains("FILEZILLA") {
            c.product = Some("FileZilla Server".into());
        } else if up.contains("VSFTPD") {
            c.product = Some("vsftpd".into());
        } else if up.contains("MIKROTIK") {
            // "220 gw FTP server (MikroTik 6.49.10) ready"
            c.product = Some(ROUTEROS.into());
            c.version = routeros_version_after(first, "(MikroTik ");
        }
    } else if first.starts_with("+OK") {
        c.service = Some("pop3");
        c.confidence = Some(Confidence::Medium);
    } else if first.starts_with("* OK") {
        c.service = Some("imap");
        c.confidence = Some(Confidence::Medium);
    } else if first.starts_with("-ERR") || first.starts_with("-NOAUTH") || first.starts_with("-DENIED") {
        c.service = Some("redis");
        c.confidence = Some(Confidence::Medium);
    }
    c
}

/// Classify a response to our `HEAD /` probe.
fn classify_probe_response(b: &[u8], port: u16) -> BannerClass {
    let mut c = BannerClass::default();
    if b.is_empty() {
        return c;
    }
    let text = String::from_utf8_lossy(b);
    if b.starts_with(b"HTTP/") {
        c.service = Some("http");
        c.confidence = Some(Confidence::High);
    } else if text.starts_with("-ERR") || text.starts_with("-NOAUTH") || text.starts_with("-DENIED") {
        c.service = Some("redis");
        c.confidence = Some(Confidence::High);
    } else if text.starts_with("ERROR") && (port == 11211 || text.trim() == "ERROR") {
        c.service = Some("memcached");
        c.confidence = Some(Confidence::Medium);
    } else if b[0] == 0x03 && b.len() > 1 && b[1] == 0x00 {
        c.service = Some("rdp");
        c.confidence = Some(Confidence::Medium);
    } else if b[0] == b'E' && text.contains("SFATAL") {
        c.service = Some("postgresql");
        c.confidence = Some(Confidence::High);
    } else if text.contains("MongoDB") {
        c.service = Some("mongodb");
        c.confidence = Some(Confidence::High);
    }
    c
}

fn looks_like_tls_record(b: &[u8]) -> bool {
    b.len() >= 3 && (b[0] == 0x15 || b[0] == 0x16) && b[1] == 0x03
}

/// Port-convention fallback; always low confidence.
pub fn service_by_port(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 465 | 587 => "smtp",
        53 => "dns",
        80 | 8000 | 8008 | 8080 | 8081 | 8888 => "http",
        110 => "pop3",
        135 => "msrpc",
        139 | 445 => "smb",
        143 => "imap",
        389 => "ldap",
        443 | 4443 | 8443 | 9443 | 10443 => "https",
        636 => "ldaps",
        179 => "bgp",
        1194 => "openvpn",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        2049 => "nfs",
        2375 => "docker-api",
        2376 => "docker-api-tls",
        3306 => "mysql",
        3389 => "rdp",
        4786 => "cisco-smart-install",
        5432 => "postgresql",
        5900 => "vnc",
        5985 => "winrm",
        5986 => "winrm-https",
        6180 => "veeam-cloud-connect",
        6379 => "redis",
        6443 => "kubernetes-api",
        8006 => "proxmox-ve",
        8291 => "winbox",
        8728 => "routeros-api",
        8729 => "routeros-api-ssl",
        9200 => "elasticsearch",
        9392 => "veeam-backup-service",
        9401 => "veeam-mount-service",
        11211 => "memcached",
        27017 => "mongodb",
        _ => return None,
    })
}

fn build_connector(alpn: bool) -> tokio_rustls::TlsConnector {
    // ring: pure-Rust/asm build that cross-compiles cleanly (no CMake/NASM).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("rustls protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ObserveOnlyVerifier(provider)))
        .with_no_client_auth();
    if alpn {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// No ALPN: the server speaks HTTP/1.1 to our HEAD request.
fn tls_connector() -> tokio_rustls::TlsConnector {
    static C: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    C.get_or_init(|| build_connector(false)).clone()
}

/// Offers h2 + http/1.1; used only to learn which protocol the server picks.
fn alpn_connector() -> tokio_rustls::TlsConnector {
    static C: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    C.get_or_init(|| build_connector(true)).clone()
}

/// One extra handshake that sends no application data: records the ALPN choice
/// (e.g. "h2" means HTTP/2 is enabled on this binding).
async fn alpn_probe(addr: SocketAddr, cfg: &IdentifyConfig) -> Option<String> {
    let tcp = connect(addr, cfg.connect_timeout).await?;
    let name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
    let tls = timeout(cfg.io_timeout, alpn_connector().connect(name, tcp)).await.ok()?.ok()?;
    let (_, conn) = tls.get_ref();
    Some(
        conn.alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).to_string())
            .unwrap_or_else(|| "none".into()),
    )
}

/// Accepts any certificate. We are recording what the server presents, not
/// trusting it; nothing secret is ever sent over these connections.
#[derive(Debug)]
struct ObserveOnlyVerifier(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for ObserveOnlyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn parse_certificate(der: &[u8]) -> TlsInfo {
    let mut info = TlsInfo::default();
    match x509_parser::parse_x509_certificate(der) {
        Ok((_, cert)) => {
            let subject = cert.subject().to_string();
            let issuer = cert.issuer().to_string();
            info.self_signed = subject == issuer;
            info.subject = Some(sanitize_remote_text(subject.as_bytes(), 200));
            info.issuer = Some(sanitize_remote_text(issuer.as_bytes(), 200));
            let nb = cert.validity().not_before.timestamp();
            let na = cert.validity().not_after.timestamp();
            info.not_before = Utc.timestamp_opt(nb, 0).single();
            info.not_after = Utc.timestamp_opt(na, 0).single();
            if let Some(na) = info.not_after {
                let days = (na - Utc::now()).num_days();
                info.days_to_expiry = Some(days);
                info.expired = na < Utc::now();
            }
            if let Ok(Some(san)) = cert.subject_alternative_name() {
                for gn in san.value.general_names.iter().take(20) {
                    use x509_parser::extensions::GeneralName;
                    match gn {
                        GeneralName::DNSName(d) => info.sans.push(sanitize_remote_text(d.as_bytes(), 120)),
                        GeneralName::IPAddress(b) if b.len() == 4 => {
                            info.sans.push(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string())
                        }
                        _ => {}
                    }
                }
            }
        }
        Err(e) => info.parse_error = Some(format!("certificate parse error: {e}")),
    }
    info
}

async fn connect(addr: SocketAddr, t: Duration) -> Option<TcpStream> {
    match timeout(t, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            Some(s)
        }
        _ => None,
    }
}

async fn send_and_read<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, req: &[u8], wait: Duration) -> Vec<u8> {
    if timeout(wait, s.write_all(req)).await.map(|r| r.is_err()).unwrap_or(true) {
        return Vec::new();
    }
    let _ = timeout(wait, s.flush()).await;
    read_bounded(s, wait, MAX_READ).await
}

/// TLS handshake + optional HEAD over TLS. Returns None if the handshake fails.
async fn tls_probe(addr: SocketAddr, cfg: &IdentifyConfig) -> Option<(TlsInfo, Vec<u8>)> {
    let tcp = connect(addr, cfg.connect_timeout).await?;
    let name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
    let mut tls = timeout(cfg.io_timeout, tls_connector().connect(name, tcp)).await.ok()?.ok()?;
    let (_, conn) = tls.get_ref();
    let mut info = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|der| parse_certificate(der.as_ref()))
        .unwrap_or_default();
    info.protocol_version = conn.protocol_version().map(|v| format!("{v:?}").replace('_', "."));
    info.cipher_suite = conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite()));
    let resp = send_and_read(&mut tls, http_request(addr.ip(), addr.port()).as_bytes(), cfg.io_timeout).await;
    drop(tls);
    info.alpn = alpn_probe(addr, cfg).await;
    Some((info, resp))
}

fn apply(obs: &mut Observation, c: BannerClass, method: &str) {
    if let Some(s) = c.service {
        obs.service = Some(s.to_string());
        obs.id_method = method.to_string();
        obs.id_confidence = c.confidence.unwrap_or(Confidence::Medium);
    }
    if c.product.is_some() {
        obs.product = c.product;
    }
    if c.version.is_some() {
        obs.version = c.version;
    }
    for (k, v) in c.facts {
        obs.facts.insert(k, v);
    }
}

/// Map passive HTTP/TLS observations to product families. Each rule records
/// which observation matched so the operator can judge the evidence.
pub fn product_hints(obs: &mut Observation) {
    let http = obs.http.clone().unwrap_or_default();
    let tls = obs.tls.clone().unwrap_or_default();
    let header = |name: &str| http.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    let server = http.server.clone().unwrap_or_default();
    let location = http.location.clone().unwrap_or_default();
    let cookies = header("set-cookie-names").unwrap_or_default();
    let cert = format!(
        "{} {}",
        tls.subject.clone().unwrap_or_default(),
        tls.issuer.clone().unwrap_or_default()
    );
    let s_low = server.to_ascii_lowercase();
    let l_low = location.to_ascii_lowercase();
    let c_low = cert.to_ascii_lowercase();

    let mut set = |product: &str, why: String| {
        obs.product = Some(product.to_string());
        obs.facts.insert("product_evidence".to_string(), why);
    };

    if l_low.contains("/remote/login") || c_low.contains("fortigate") || c_low.contains("fortinet") {
        set("Fortinet FortiGate / FortiOS", format!("location='{location}' cert='{cert}'"));
    } else if cookies.contains("NSC_")
        || l_low.contains("/vpn/index.html")
        || l_low.contains("/logon/logonpoint")
        || s_low.contains("netscaler")
    {
        set(
            "Citrix NetScaler ADC / Gateway",
            format!("location='{location}' cookies='{cookies}' server='{server}'"),
        );
    } else if l_low.contains("global-protect") {
        set("Palo Alto Networks GlobalProtect", format!("location='{location}'"));
    } else if l_low.contains("/dana-na/") || l_low.contains("/dana-cached/") || cookies.contains("DSSignInURL") {
        set(
            "Ivanti Connect Secure (Pulse Secure)",
            format!("location='{location}' cookies='{cookies}'"),
        );
    } else if s_low.contains("sonicwall") || c_low.contains("sonicwall") {
        set("SonicWall", format!("server='{server}' cert='{cert}'"));
    } else if l_low.contains("/+cscoe+/") || c_low.contains("asa temporary") {
        set("Cisco ASA / Secure Client", format!("location='{location}' cert='{cert}'"));
    } else if header("x-owa-version").is_some() || l_low.contains("/owa") {
        set(
            "Microsoft Exchange (OWA)",
            format!("x-owa-version={:?} location='{location}'", header("x-owa-version")),
        );
    } else if s_low.contains("pve-api-daemon") || c_low.contains("proxmox") {
        set("Proxmox VE", format!("server='{server}' cert='{cert}'"));
    } else if c_low.contains("veeam") || s_low.contains("veeam") {
        set("Veeam", format!("server='{server}' cert='{cert}'"));
    } else if c_low.contains("vmware") || s_low.contains("vmware") {
        set("VMware", format!("server='{server}' cert='{cert}'"));
    } else if header("x-elastic-product").is_some() {
        obs.service = Some("elasticsearch".into());
        set("Elasticsearch", "x-elastic-product header".to_string());
    } else if obs.product.is_none() && !server.is_empty() {
        // Generic web server: "nginx/1.24.0", "Microsoft-IIS/10.0"
        let (p, v) = match server.split_once('/') {
            Some((p, v)) => (p.to_string(), Some(v.split_whitespace().next().unwrap_or(v).to_string())),
            None => (server.clone(), None),
        };
        obs.product = Some(p);
        if obs.version.is_none() {
            obs.version = v;
        }
        obs.facts
            .insert("product_evidence".to_string(), format!("server header '{server}'"));
    }
}

/// Identify the service behind an open port. `first` is the connection made by
/// discovery and is consumed. Never panics; partial results are returned on timeout.
pub async fn identify(ip: IpAddr, port: u16, rtt_ms: f32, first: TcpStream, cfg: &IdentifyConfig) -> Observation {
    let mut obs = Observation {
        ip,
        port,
        transport: "tcp".into(),
        rtt_ms,
        service: None,
        product: None,
        version: None,
        id_confidence: Confidence::Unknown,
        id_method: "none".into(),
        banner: None,
        tls: None,
        http: None,
        facts: BTreeMap::new(),
        observed_at: Utc::now(),
    };
    let finished = timeout(cfg.total, async {
        identify_inner(&mut obs, first, cfg).await;
        run_probes(&mut obs, cfg).await;
    })
    .await
    .is_ok();
    if !finished {
        obs.facts
            .insert("identification".into(), "incomplete: time budget exhausted".into());
    }
    if obs.service.is_none() {
        if let Some(s) = service_by_port(port) {
            obs.service = Some(s.to_string());
            obs.id_method = "port_convention".into();
            obs.id_confidence = Confidence::Low;
        }
    }
    if let Some(pack) = &cfg.intel {
        crate::intel::label_version(&mut obs, pack);
    }
    obs
}

/// Parsed probe response: numeric status, lower-cased header list, body text.
pub struct ProbeResponse {
    pub status: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub body_bytes: Vec<u8>,
}

/// Build date from a gzip member header (RFC 1952 MTIME, bytes 4..8 little endian).
/// NetScaler ships /vpn/js/rdx/core/lang/rdx_en.json.gz with the firmware build time.
pub fn gzip_mtime(b: &[u8]) -> Option<String> {
    if b.len() < 10 || b[0] != 0x1f || b[1] != 0x8b {
        return None;
    }
    let t = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    if t == 0 {
        return None;
    }
    Utc.timestamp_opt(t as i64, 0).single().map(|d| d.format("%Y-%m-%d").to_string())
}

pub fn parse_probe_response(raw: &[u8]) -> ProbeResponse {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match split {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, &raw[raw.len()..]),
    };
    let head = String::from_utf8_lossy(head);
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .filter(|l| l.starts_with("HTTP/"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok());
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    ProbeResponse {
        status,
        headers,
        body: String::from_utf8_lossy(body).into_owned(),
        body_bytes: body.to_vec(),
    }
}

/// Apply a probe's extract rules to a response. Returns true if anything was extracted.
pub fn apply_probe(obs: &mut Observation, p: &crate::intel::Probe, r: &ProbeResponse) -> bool {
    obs.facts.insert(
        format!("fp_{}_status", p.id.replace('-', "_")),
        r.status.map(|c| c.to_string()).unwrap_or_else(|| "no_response".into()),
    );
    let product_before = obs.product.clone();
    let mut version_set = false;
    let mut any = false;
    for e in &p.extract {
        let raw = match e.from.as_str() {
            "status" => r.status.map(|c| c.to_string()).unwrap_or_default(),
            "body" => r.body.clone(),
            "body_gzip_mtime" => gzip_mtime(&r.body_bytes).unwrap_or_default(),
            h if h.starts_with("header_date:") => {
                let name = h.trim_start_matches("header_date:").to_ascii_lowercase();
                r.headers
                    .iter()
                    .find(|(k, _)| *k == name)
                    .and_then(|(_, v)| chrono::DateTime::parse_from_rfc2822(v.trim()).ok())
                    .map(|d| d.with_timezone(&Utc).format("%Y-%m-%d").to_string())
                    .unwrap_or_default()
            }
            h => {
                let name = h.trim_start_matches("header:").to_ascii_lowercase();
                r.headers
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            }
        };
        let value = match &e.regex {
            Some(re) => crate::intel::compile(re)
                .ok()
                .and_then(|rx| {
                    rx.captures(&raw)
                        .map(|c| c.get(1).or_else(|| c.get(0)).map(|m| m.as_str().to_string()))
                })
                .flatten()
                .unwrap_or_default(),
            None => raw,
        };
        let value = sanitize_remote_text(value.trim().as_bytes(), 160);
        if value.is_empty() {
            continue;
        }
        any = true;
        match e.set.as_deref() {
            Some("version") => {
                obs.version = Some(value.clone());
                version_set = true;
            }
            Some("product") => obs.product = Some(value.clone()),
            _ => {}
        }
        obs.facts.insert(e.fact.clone(), value);
    }
    if any {
        if let Some(prod) = &p.product {
            obs.product = Some(prod.clone());
        }
    }
    if let Some(pw) = p.products.iter().find(|pw| obs.facts.contains_key(&pw.fact)) {
        obs.product = Some(pw.product.clone());
    }
    if obs.product != product_before {
        // A device named by its own page replaces a guess from the Server header ("nginx/1.24.0"),
        // and that header's version is the web server's, not the device's.
        let from_server_header = obs
            .facts
            .get("product_evidence")
            .map(|e| e.starts_with("server header"))
            .unwrap_or(false);
        if from_server_header && !version_set {
            obs.version = None;
        }
        obs.facts.insert("product_evidence".to_string(), format!("probe {}", p.id));
    }
    any
}

/// Run the pack's fingerprint probes that match this HTTP(S) service: one
/// read-only request each, capped at MAX_PROBES_PER_SERVICE. Probes can chain on
/// facts set by earlier probes.
async fn run_probes(obs: &mut Observation, cfg: &IdentifyConfig) {
    let Some(pack) = cfg.intel.clone() else { return };
    if !matches!(obs.service.as_deref(), Some("http") | Some("https")) {
        return;
    }
    let mut ran = 0;
    for p in &pack.probes {
        if ran >= crate::intel::MAX_PROBES_PER_SERVICE {
            obs.facts.insert("fp_capped".into(), "probe cap reached".into());
            break;
        }
        if !crate::intel::all(obs, &p.applies) {
            continue;
        }
        ran += 1;
        let raw = probe_request(obs.ip, obs.port, obs.tls.is_some(), &p.method, &p.path, cfg).await;
        let resp = parse_probe_response(&raw);
        apply_probe(obs, p, &resp);
    }
}

async fn probe_request(ip: IpAddr, port: u16, tls: bool, method: &str, path: &str, cfg: &IdentifyConfig) -> Vec<u8> {
    let addr = SocketAddr::new(ip, port);
    let host = match port {
        80 | 443 => ip.to_string(),
        p => format!("{ip}:{p}"),
    };
    let req = format!(
        "{} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        method.to_ascii_uppercase(),
        user_agent()
    );
    let Some(tcp) = connect(addr, cfg.connect_timeout).await else {
        return Vec::new();
    };
    if tls {
        let name = rustls::pki_types::ServerName::IpAddress(ip.into());
        let Ok(Ok(mut s)) = timeout(cfg.io_timeout, tls_connector().connect(name, tcp)).await else {
            return Vec::new();
        };
        if timeout(cfg.io_timeout, s.write_all(req.as_bytes()))
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
        {
            return Vec::new();
        }
        read_bounded(&mut s, cfg.io_timeout, PROBE_MAX_READ).await
    } else {
        let mut s = tcp;
        if timeout(cfg.io_timeout, s.write_all(req.as_bytes()))
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
        {
            return Vec::new();
        }
        read_bounded(&mut s, cfg.io_timeout, PROBE_MAX_READ).await
    }
}

async fn identify_inner(obs: &mut Observation, mut first: TcpStream, cfg: &IdentifyConfig) {
    let addr = SocketAddr::new(obs.ip, obs.port);

    // 1. TLS-first ports: handshake on a fresh connection, then fall back to plain.
    if tls_likely(obs.port) {
        drop(first);
        if let Some((tls, resp)) = tls_probe(addr, cfg).await {
            obs.tls = Some(tls);
            obs.id_method = "tls_handshake".into();
            obs.id_confidence = Confidence::High;
            if let Some(http) = parse_http(&resp) {
                obs.service = Some("https".into());
                obs.http = Some(http);
            } else {
                obs.service = Some("tls".into());
                if !resp.is_empty() {
                    obs.banner = Some(sanitize_remote_text(&resp, BANNER_CHARS));
                }
            }
            product_hints(obs);
            return;
        }
        match connect(addr, cfg.connect_timeout).await {
            Some(s) => first = s,
            None => return,
        }
    }

    // 2. Server-first banner.
    let banner = read_bounded(&mut first, cfg.banner_wait, MAX_READ).await;
    if !banner.is_empty() {
        obs.banner = Some(sanitize_remote_text(&banner, BANNER_CHARS));
        let c = classify_banner(&banner, obs.port);
        if c.service.is_some() {
            apply(obs, c, "banner");
            if obs.service.as_deref() == Some("redis") {
                redis_auth_check(obs, cfg).await;
            }
            return;
        }
        if looks_like_tls_record(&banner) {
            // Unusual: server sent TLS bytes unprompted. Treat as TLS service.
            obs.service = Some("tls".into());
            obs.id_method = "banner".into();
            obs.id_confidence = Confidence::Low;
            return;
        }
    }

    // 3. Client-first: one HEAD / request.
    let resp = send_and_read(
        &mut first,
        http_request(obs.ip, obs.port).as_bytes(),
        cfg.banner_wait.max(Duration::from_millis(800)),
    )
    .await;
    drop(first);
    if resp.is_empty() {
        // Silent on plaintext: many TLS services on non-standard ports just close.
        // One bounded TLS attempt as a last resort (skipped if already tried).
        if !tls_likely(obs.port) {
            if let Some((tls, tresp)) = tls_probe(addr, cfg).await {
                obs.tls = Some(tls);
                obs.id_method = "tls_handshake".into();
                obs.id_confidence = Confidence::High;
                match parse_http(&tresp) {
                    Some(h) => {
                        obs.service = Some("https".into());
                        obs.http = Some(h);
                    }
                    None => obs.service = Some("tls".into()),
                }
                product_hints(obs);
            }
        }
        return;
    }
    if looks_like_tls_record(&resp) || String::from_utf8_lossy(&resp).contains("plain HTTP request was sent to HTTPS port") {
        if let Some((tls, tresp)) = tls_probe(addr, cfg).await {
            obs.tls = Some(tls);
            obs.id_method = "tls_handshake".into();
            obs.id_confidence = Confidence::High;
            match parse_http(&tresp) {
                Some(h) => {
                    obs.service = Some("https".into());
                    obs.http = Some(h);
                }
                None => obs.service = Some("tls".into()),
            }
            product_hints(obs);
        }
        return;
    }
    if obs.banner.is_none() {
        obs.banner = Some(sanitize_remote_text(&resp, BANNER_CHARS));
    }
    let c = classify_probe_response(&resp, obs.port);
    apply(obs, c, "http_probe");
    if obs.service.as_deref() == Some("http") {
        obs.http = parse_http(&resp);
        product_hints(obs);
    } else if obs.service.as_deref() == Some("redis") {
        redis_auth_check(obs, cfg).await;
    }
}

/// Redis: a single PING tells whether commands run without AUTH. Read-only.
async fn redis_auth_check(obs: &mut Observation, cfg: &IdentifyConfig) {
    let addr = SocketAddr::new(obs.ip, obs.port);
    let Some(mut s) = connect(addr, cfg.connect_timeout).await else {
        obs.facts.insert("redis_auth".into(), "unknown: reconnect failed".into());
        return;
    };
    let resp = send_and_read(&mut s, b"PING\r\n", cfg.io_timeout).await;
    let t = String::from_utf8_lossy(&resp);
    let verdict = if t.starts_with("+PONG") {
        "not_required"
    } else if t.starts_with("-NOAUTH") || t.contains("Authentication required") {
        "required"
    } else if t.starts_with("-DENIED") {
        "protected_mode"
    } else {
        "unknown"
    };
    obs.facts.insert("redis_auth".into(), verdict.into());
    obs.facts.insert("redis_ping_response".into(), sanitize_remote_text(&resp, 80));
}
