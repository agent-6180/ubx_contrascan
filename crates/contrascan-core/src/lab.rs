//! Local fixture lab: synthetic services on 127.0.0.1 ephemeral ports.
//!
//! Used by `contrascan-cli lab`, the GUI "Lab demo" button and the integration
//! tests. The engine scans these over real sockets, so the demo exercises the
//! same code path as a production scan. Nothing here leaves the loopback interface.

use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct LabService {
    pub name: &'static str,
    pub port: u16,
    /// What a correct scan should report.
    pub expect: &'static str,
}

pub struct Lab {
    pub services: Vec<LabService>,
    pub closed_port: u16,
    shutdown: CancellationToken,
}

impl Lab {
    pub fn target(&self) -> &'static str {
        "127.0.0.1"
    }
    pub fn ports(&self) -> Vec<u16> {
        let mut p: Vec<u16> = self.services.iter().map(|s| s.port).collect();
        p.push(self.closed_port);
        p.sort_unstable();
        p
    }
    pub fn port_of(&self, name: &str) -> Option<u16> {
        self.services.iter().find(|s| s.name == name).map(|s| s.port)
    }
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

type Handler = Arc<dyn Fn(TcpStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

async fn serve(listener: TcpListener, handler: Handler, stop: CancellationToken) {
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            r = listener.accept() => if let Ok((s, _)) = r {
                let h = handler.clone();
                tokio::spawn(async move { h(s).await });
            }
        }
    }
}

async fn bind() -> std::io::Result<(TcpListener, u16)> {
    let l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let p = l.local_addr()?.port();
    Ok((l, p))
}

fn h<F, Fut>(f: F) -> Handler
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    Arc::new(move |s| Box::pin(f(s)))
}

async fn read_request(s: &mut TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; 2048];
    match tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut buf)).await {
        Ok(Ok(n)) => {
            buf.truncate(n);
            buf
        }
        _ => Vec::new(),
    }
}

fn lab_tls_acceptor(expired: bool, alpn_h2: bool) -> Result<tokio_rustls::TlsAcceptor, String> {
    let mut params = rcgen::CertificateParams::new(vec!["contrascan-lab.invalid".to_string()]).map_err(|e| e.to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cn = if expired {
        "ContraScan Lab Appliance"
    } else {
        "ContraScan Lab Web"
    };
    params.distinguished_name.push(rcgen::DnType::CommonName, cn);
    if expired {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1); // deliberately expired
    } else {
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    }
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .map_err(|e| e.to_string())?;
    if alpn_h2 {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

/// Start all fixture services. They stop when the `Lab` is dropped.
pub async fn start() -> Result<Lab, String> {
    let stop = CancellationToken::new();
    let mut services = Vec::new();
    let io = |e: std::io::Error| e.to_string();

    let mut add = |name: &'static str, expect: &'static str, l: TcpListener, port: u16, handler: Handler| {
        services.push(LabService { name, port, expect });
        tokio::spawn(serve(l, handler, stop.clone()));
    };

    let (l, p) = bind().await.map_err(io)?;
    add(
        "ssh-regresshion-range",
        "ssh OpenSSH 9.6p1 -> potentially_affected CVE-2024-6387 (medium confidence)",
        l,
        p,
        h(|mut s| async move {
            let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6p1\r\n").await;
            let _ = read_request(&mut s).await;
        }),
    );

    let (l, p) = bind().await.map_err(io)?;
    add(
        "ssh-patched",
        "ssh OpenSSH 9.9p1 -> no CVE-2024-6387 result",
        l,
        p,
        h(|mut s| async move {
            let _ = s.write_all(b"SSH-2.0-OpenSSH_9.9p1\r\n").await;
            let _ = read_request(&mut s).await;
        }),
    );

    let (l, p) = bind().await.map_err(io)?;
    add(
        "redis-no-auth",
        "redis -> exposed_service + verified_finding UBX-VER-REDIS-NOAUTH",
        l,
        p,
        h(|mut s| async move {
            let req = read_request(&mut s).await;
            let reply: &[u8] = if req.starts_with(b"PING") {
                b"+PONG\r\n"
            } else {
                b"-ERR unknown command 'HEAD'\r\n"
            };
            let _ = s.write_all(reply).await;
        }),
    );

    let (l, p) = bind().await.map_err(io)?;
    add(
        "redis-auth-required",
        "redis -> exposed_service; NOAUTH check = no_finding_for_completed_checks",
        l,
        p,
        h(|mut s| async move {
            let _ = read_request(&mut s).await;
            let _ = s.write_all(b"-NOAUTH Authentication required.\r\n").await;
        }),
    );

    let (l, p) = bind().await.map_err(io)?;
    add(
        "http-nginx",
        "http nginx 1.24.0, no assessments",
        l,
        p,
        h(|mut s| async move {
            let _ = read_request(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }),
    );

    let (l, p) = bind().await.map_err(io)?;
    add(
        "http-edge-login",
        "http edge-style redirect -> exposed_service + not_assessed gap (fixture, not a real appliance)",
        l,
        p,
        h(|mut s| async move {
            let _ = read_request(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: /remote/login?lang=en\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }),
    );

    let acceptor = lab_tls_acceptor(true, false)?;
    let (l, p) = bind().await.map_err(io)?;
    add(
        "https-expired-selfsigned",
        "https -> verified_finding UBX-VER-TLS-EXPIRED + UBX-EXP-TLS-SELFSIGNED",
        l,
        p,
        h(move |s| {
            let acceptor = acceptor.clone();
            async move {
                if let Ok(Ok(mut tls)) = tokio::time::timeout(std::time::Duration::from_secs(5), acceptor.accept(s)).await {
                    let mut buf = vec![0u8; 2048];
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut buf)).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nServer: lab-appliance\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = tls.shutdown().await;
                }
            }
        }),
    );

    // IIS-style HTTPS: HTTP/2 via ALPN, classic ASP.NET, Forms sign-in redirect.
    let iis = lab_tls_acceptor(false, true)?;
    let (l, p) = bind().await.map_err(io)?;
    add(
        "https-iis-aspnet",
        "IIS + ASP.NET + Forms + h2 -> intel NemesIIS, CVE-2026-105519, IIS2Bleed potentially_affected (fixture, not real IIS)",
        l,
        p,
        h(move |s| {
            let acceptor = iis.clone();
            async move {
                if let Ok(Ok(mut tls)) = tokio::time::timeout(std::time::Duration::from_secs(5), acceptor.accept(s)).await {
                    let mut buf = vec![0u8; 2048];
                    if let Ok(Ok(n)) = tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut buf)).await {
                        if n > 0 {
                            let _ = tls
                                .write_all(
                                    b"HTTP/1.1 302 Found\r\nServer: Microsoft-IIS/10.0\r\nX-Powered-By: ASP.NET\r\nX-AspNet-Version: 4.0.30319\r\nLocation: /Account/Login.aspx?ReturnUrl=%2f\r\nSet-Cookie: ASP.NET_SessionId=labsession; path=/; HttpOnly\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                    }
                    let _ = tls.shutdown().await;
                }
            }
        }),
    );

    // Exchange-style OWA on plain HTTP.
    let (l, p) = bind().await.map_err(io)?;
    add(
        "http-exchange-owa",
        "IIS + OWA redirect -> intel Exchange OWA zero-day potentially_affected; IIS2Bleed not_applicable on plain HTTP (fixture)",
        l,
        p,
        h(|mut s| async move {
            // Path-aware, like a real Exchange front end: EWS leaks the build and
            // front-end server name in its 401; OWA serves the sign-in page.
            let req = String::from_utf8_lossy(&read_request(&mut s).await).to_string();
            let resp: &[u8] = if req.starts_with("GET /EWS/Exchange.asmx") {
                b"HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-IIS/10.0\r\nX-OWA-Version: 15.1.2507.39\r\nX-FEServer: LAB-EXCH01\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else if req.starts_with("GET /owa/auth/logon.aspx") {
                b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><head><title>Outlook</title><link href=\"/owa/auth/15.1.2507/themes/resources/logon.css\"></head></html>"
            } else if req.starts_with("GET /ecp/") {
                b"HTTP/1.1 403 Forbidden\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                b"HTTP/1.1 302 Found\r\nServer: Microsoft-IIS/10.0\r\nLocation: /owa/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = s.write_all(resp).await;
        }),
    );

    // NetScaler Gateway: the gzip header of a static language file carries the firmware build time.
    let (l, p) = bind().await.map_err(io)?;
    add(
        "http-netscaler-gateway",
        "NetScaler Gateway, firmware built 2026-06-01 -> intel NetScaler 2026 RCE potentially_affected (fixture)",
        l,
        p,
        h(|mut s| async move {
            let req = String::from_utf8_lossy(&read_request(&mut s).await).to_string();
            if req.starts_with("GET /vpn/js/rdx/core/lang/rdx_en.json.gz") {
                let t = 1_780_315_200u32.to_le_bytes(); // 2026-06-01T12:00:00Z
                let gz = [0x1f, 0x8b, 8, 0, t[0], t[1], t[2], t[3], 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                let mut out = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz.len()
                )
                .into_bytes();
                out.extend_from_slice(&gz);
                let _ = s.write_all(&out).await;
            } else if req.starts_with("GET /admin_ui/") {
                let _ = s
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            } else {
                let _ = s
                    .write_all(b"HTTP/1.1 302 Found\r\nLocation: /vpn/index.html\r\nSet-Cookie: NSC_TMAS=xyz; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }),
    );

    // Juniper J-Web: only the page title names it, so the title probe has to fetch GET /.
    let (l, p) = bind().await.map_err(io)?;
    add(
        "http-juniper-jweb",
        "J-Web login page -> product via title probe, intel J-Web exposed verified_finding (fixture)",
        l,
        p,
        h(|mut s| async move {
            let _ = read_request(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><head><title>Log In - Juniper Web Device Manager</title></head><body></body></html>")
                .await;
        }),
    );

    let (l, p) = bind().await.map_err(io)?;
    add(
        "telnet",
        "telnet (IAC negotiation) -> exposed_service UBX-EXP-TELNET",
        l,
        p,
        h(|mut s| async move {
            let _ = s.write_all(&[255, 251, 1, 255, 251, 3]).await;
            let _ = s.write_all(b"\r\nlogin: ").await;
            let _ = read_request(&mut s).await;
        }),
    );

    // A port that refuses connections.
    let (l, closed_port) = bind().await.map_err(io)?;
    drop(l);

    Ok(Lab {
        services,
        closed_port,
        shutdown: stop,
    })
}
