//! Shared HTTPS client for control-plane calls (RIPEstat, Freshservice, Brevo).
//! Uses the OS trust store (Windows certificate store) so corporate TLS
//! inspection works; falls back to bundled webpki roots when the store is empty.

use std::sync::Arc;
use std::time::Duration;

pub fn http_agent(timeout: Duration) -> Result<ureq::Agent, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(ureq::AgentBuilder::new()
        .tls_config(Arc::new(tls))
        .timeout(timeout)
        .user_agent(&crate::identify::user_agent())
        .build())
}
