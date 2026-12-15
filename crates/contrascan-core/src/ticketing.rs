//! Turn a finding into a helpdesk ticket.
//!
//! Delivery chain, first success wins:
//!   1. Freshservice API v2 (operator's own API key), assigned to the SOC group
//!   2. SMTP relays, in configured order, to the helpdesk address
//!   3. Brevo transactional email API, to the helpdesk address
//!
//! Every failed attempt is reported back. Secrets (API keys, SMTP passwords) are
//! passed in by the caller from the OS credential store; this module never
//! writes them to disk or logs. All remote-controlled text is HTML-escaped.

use crate::contracts::{Assessment, JobInfo, Observation, Outcome, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Freshservice's built-in "Portal" source. Group, department and custom source
/// ids are specific to each helpdesk: they come from the org profile or Settings,
/// never from this file.
pub const SOURCE_PORTAL: u32 = 2;

// ---------------------------------------------------------------- config ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FreshserviceConfig {
    pub enabled: bool,
    /// e.g. "example.freshservice.com" (no scheme)
    pub domain: String,
    /// Requester email (required by most ticket forms).
    pub requester_email: String,
    pub group_id: u64,
    pub group_name: String,
    /// Some ticket forms require a department; the GUI allows a per-scan override.
    pub department_id: u64,
    pub department_name: String,
    pub source: u32,
    pub ticket_type: String,
    pub extra_tags: Vec<String>,
}

impl Default for FreshserviceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            domain: String::new(),
            requester_email: String::new(),
            group_id: 0,
            group_name: String::new(),
            department_id: 0,
            department_name: String::new(),
            source: SOURCE_PORTAL,
            ticket_type: "Incident".into(),
            extra_tags: vec![],
        }
    }
}

impl FreshserviceConfig {
    pub fn base_url(&self) -> Result<String, String> {
        let d = self
            .domain
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        if d.is_empty() {
            return Err("Freshservice domain is not set".into());
        }
        if !d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') || !d.contains('.') {
            return Err(format!("invalid Freshservice domain '{d}'"));
        }
        Ok(format!("https://{d}"))
    }
    pub fn validate(&self) -> Result<(), String> {
        self.base_url()?;
        if !self.requester_email.contains('@') {
            return Err("Freshservice requester email is not set".into());
        }
        if self.group_id == 0 {
            return Err("SOC group id is not set".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    /// Plain SMTP (port 25 internal relays). Credentials are refused on this mode.
    None,
    /// STARTTLS required (typically 587 or 25).
    StartTls,
    /// TLS from the first byte (typically 465).
    ImplicitTls,
}

impl SmtpSecurity {
    pub fn label(self) -> &'static str {
        match self {
            SmtpSecurity::None => "None (plain)",
            SmtpSecurity::StartTls => "STARTTLS",
            SmtpSecurity::ImplicitTls => "Implicit TLS (SMTPS)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SmtpRelay {
    pub enabled: bool,
    /// Display name; also the credential-store key for the password.
    pub name: String,
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    /// Empty = no authentication (IP-allowlisted relay).
    pub username: String,
    /// For internal relays with self-signed certificates. Off by default.
    pub accept_invalid_certs: bool,
}

impl Default for SmtpRelay {
    fn default() -> Self {
        Self {
            enabled: true,
            name: "relay".into(),
            host: String::new(),
            port: 587,
            security: SmtpSecurity::StartTls,
            username: String::new(),
            accept_invalid_certs: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BrevoConfig {
    pub enabled: bool,
    /// Must be a sender/domain verified in Brevo.
    pub sender_email: String,
    pub sender_name: String,
}

impl Default for BrevoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sender_email: String::new(),
            sender_name: "ContraScan".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct EmailFallback {
    pub helpdesk_to: String,
    /// From address for SMTP relays (Freshservice uses it as the requester).
    pub from_email: String,
    pub from_name: String,
    pub relays: Vec<SmtpRelay>,
    pub brevo: BrevoConfig,
}

impl Default for EmailFallback {
    fn default() -> Self {
        Self {
            helpdesk_to: String::new(),
            from_email: String::new(),
            from_name: "ContraScan".into(),
            relays: vec![],
            brevo: BrevoConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TicketingConfig {
    pub freshservice: FreshserviceConfig,
    pub fallback: EmailFallback,
}

/// Secrets supplied at call time by the front end. Never serialized.
#[derive(Clone, Default)]
pub struct Secrets {
    pub freshservice_api_key: Option<String>,
    /// relay name -> password
    pub smtp_passwords: BTreeMap<String, String>,
    pub brevo_api_key: Option<String>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("freshservice_api_key", &self.freshservice_api_key.as_ref().map(|_| "***"))
            .field("smtp_passwords", &self.smtp_passwords.keys().collect::<Vec<_>>())
            .field("brevo_api_key", &self.brevo_api_key.as_ref().map(|_| "***"))
            .finish()
    }
}

// --------------------------------------------------------------- content ----

/// Findings that get a ticket button.
pub fn is_ticketable(a: &Assessment) -> bool {
    matches!(
        a.outcome,
        Outcome::VerifiedFinding | Outcome::PotentiallyAffected | Outcome::ExposedService
    )
}

/// (priority 1..4, urgency 1..3, impact 1..3)
pub fn priority_for(a: &Assessment) -> (u8, u8, u8) {
    let base = match a.severity {
        Severity::Critical => (4, 3, 3),
        Severity::High => (3, 3, 2),
        Severity::Medium => (2, 2, 2),
        Severity::Low | Severity::Info => (1, 1, 1),
    };
    // Exposure-only results are never raised above High.
    if a.outcome == Outcome::ExposedService && base.0 == 4 {
        (3, 3, 2)
    } else {
        base
    }
}

pub fn priority_label(p: u8) -> &'static str {
    match p {
        4 => "Urgent",
        3 => "High",
        2 => "Medium",
        _ => "Low",
    }
}

pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// Stable marker so duplicates can be found by searching the helpdesk.
pub fn dedup_key(a: &Assessment) -> String {
    format!("{}|{}|{}", a.check_id, a.ip, a.port)
}

pub fn ticket_subject(a: &Assessment) -> String {
    let s = format!("[ContraScan][{}] {} - {}:{}", a.severity.label(), a.title, a.ip, a.port);
    // Header injection guard for email subjects.
    s.replace(['\r', '\n'], " ").chars().take(250).collect()
}

/// Ordered (label, value) facts shared by the HTML and plain-text bodies.
fn facts(a: &Assessment, obs: Option<&Observation>, job: Option<&JobInfo>) -> Vec<(String, String)> {
    let mut f: Vec<(String, String)> = vec![
        ("Target".into(), format!("{}:{} (tcp)", a.ip, a.port)),
        ("Outcome".into(), a.outcome.label().into()),
        ("Severity".into(), a.severity.label().into()),
        ("Evidence confidence".into(), format!("{:?}", a.confidence)),
    ];
    if !a.cves.is_empty() {
        f.push(("CVE".into(), a.cves.join(", ")));
    }
    f.push(("Check".into(), format!("{} ({})", a.check_id, a.detector_version)));
    f.push(("Observed".into(), a.observed_at.to_rfc3339()));
    if let Some(o) = obs {
        let svc = format!(
            "{} {}{}",
            o.service.as_deref().unwrap_or("unknown"),
            o.product.as_deref().unwrap_or(""),
            o.version.as_deref().map(|v| format!(" {v}")).unwrap_or_default()
        );
        f.push(("Service".into(), svc.trim().to_string()));
    }
    if let Some(j) = job {
        f.push(("Scan job".into(), j.job_id.clone()));
        if let Some(l) = &j.label {
            f.push(("Scan label".into(), l.clone()));
        }
        f.push(("Scan started".into(), j.started_at.to_rfc3339()));
    }
    f
}

pub fn ticket_html(a: &Assessment, obs: Option<&Observation>, job: Option<&JobInfo>, preface: Option<&str>) -> String {
    let e = html_escape;
    let mut d = String::new();
    if let Some(p) = preface {
        d.push_str(&format!("<p style=\"color:#a00000\"><b>{}</b></p>", e(p)));
    }
    d.push_str(&format!("<h3>{}</h3><table>", e(&a.title)));
    for (k, v) in facts(a, obs, job) {
        d.push_str(&format!("<tr><td><b>{}</b></td><td>{}</td></tr>", e(&k), e(&v)));
    }
    d.push_str("</table>");
    d.push_str(&format!("<p><b>Evidence</b><br>{}</p>", e(&a.evidence)));
    d.push_str(&format!("<p><b>What this does not establish</b><br>{}</p>", e(&a.limitations)));
    d.push_str(&format!("<p><b>Remediation</b><br>{}</p>", e(&a.remediation)));
    let refs: Vec<String> = a
        .references
        .iter()
        .filter(|r| r.starts_with("https://"))
        .map(|r| format!("<a href=\"{0}\">{0}</a>", e(r)))
        .collect();
    if !refs.is_empty() {
        d.push_str(&format!("<p><b>References</b><br>{}</p>", refs.join("<br>")));
    }
    d.push_str(&format!(
        "<p><small>Generated by UBX ContraScan {}. ContraScan-Key: {}</small></p>",
        e(crate::contracts::ENGINE_VERSION),
        e(&dedup_key(a))
    ));
    d
}

pub fn ticket_text(a: &Assessment, obs: Option<&Observation>, job: Option<&JobInfo>, preface: Option<&str>) -> String {
    let mut t = String::new();
    if let Some(p) = preface {
        t.push_str(p);
        t.push_str("\n\n");
    }
    t.push_str(&a.title);
    t.push_str("\n\n");
    for (k, v) in facts(a, obs, job) {
        t.push_str(&format!("{k}: {v}\n"));
    }
    t.push_str(&format!(
        "\nEvidence:\n{}\n\nWhat this does not establish:\n{}\n\nRemediation:\n{}\n",
        a.evidence, a.limitations, a.remediation
    ));
    if !a.references.is_empty() {
        t.push_str(&format!("\nReferences:\n{}\n", a.references.join("\n")));
    }
    t.push_str(&format!(
        "\nGenerated by UBX ContraScan {}. ContraScan-Key: {}\n",
        crate::contracts::ENGINE_VERSION,
        dedup_key(a)
    ));
    t
}

pub fn ticket_payload(
    cfg: &FreshserviceConfig,
    a: &Assessment,
    obs: Option<&Observation>,
    job: Option<&JobInfo>,
    department_id: u64,
) -> serde_json::Value {
    let (priority, urgency, impact) = priority_for(a);
    let mut tags = vec!["contrascan".to_string(), a.check_id.to_lowercase()];
    tags.extend(a.cves.iter().map(|c| c.to_lowercase()));
    tags.extend(cfg.extra_tags.iter().cloned());
    serde_json::json!({
        "subject": ticket_subject(a),
        "description": ticket_html(a, obs, job, None),
        "email": cfg.requester_email.trim(),
        "status": 2,
        "priority": priority,
        "urgency": urgency,
        "impact": impact,
        "source": cfg.source,
        "type": cfg.ticket_type,
        "group_id": cfg.group_id,
        "department_id": department_id,
        "tags": tags,
    })
}

/// Preface for fallback emails so the helpdesk knows the intended routing.
pub fn fallback_preface(cfg: &TicketingConfig, a: &Assessment, department_id: u64, failures: &[String]) -> String {
    let (p, _, _) = priority_for(a);
    let mut s = format!(
        "Fallback delivery: route to {} (group {}), department {}, priority {}.",
        cfg.freshservice.group_name,
        cfg.freshservice.group_id,
        department_id,
        priority_label(p)
    );
    if !failures.is_empty() {
        s.push_str(&format!(" Freshservice API path failed: {}", failures.join(" | ")));
    }
    s
}

// -------------------------------------------------------------- delivery ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Delivery {
    Freshservice { id: u64, url: String },
    Smtp { relay: String, to: String },
    Brevo { message_id: Option<String>, to: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeliveryRecord {
    pub key: String,
    pub delivery: Delivery,
    pub at: chrono::DateTime<chrono::Utc>,
    /// Attempts that failed before this one succeeded.
    pub failed_attempts: Vec<String>,
}

impl DeliveryRecord {
    pub fn short(&self) -> String {
        match &self.delivery {
            Delivery::Freshservice { id, .. } => format!("Ticket #{id}"),
            Delivery::Smtp { relay, .. } => format!("Emailed via {relay}"),
            Delivery::Brevo { .. } => "Emailed via Brevo".to_string(),
        }
    }
}

/// Parse a Freshservice error body into something readable.
pub fn describe_fs_error(status: u16, body: &str) -> String {
    let parsed: Option<serde_json::Value> = serde_json::from_str(body).ok();
    let detail = parsed
        .as_ref()
        .and_then(|v| v.get("errors"))
        .and_then(|e| e.as_array())
        .map(|errs| {
            errs.iter()
                .map(|x| {
                    format!(
                        "{}: {}",
                        x.get("field").and_then(|f| f.as_str()).unwrap_or("?"),
                        x.get("message").and_then(|m| m.as_str()).unwrap_or("?")
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        })
        .or_else(|| {
            parsed
                .as_ref()
                .and_then(|v| v.get("message"))
                .and_then(|m| m.as_str())
                .map(String::from)
        });
    let hint = match status {
        401 => " (API key rejected)",
        403 => " (API key lacks permission)",
        429 => " (rate limited)",
        _ => "",
    };
    format!(
        "Freshservice HTTP {status}{hint}: {}",
        detail.unwrap_or_else(|| body.chars().take(300).collect())
    )
}

pub fn basic_auth_value(user: &str, pass: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = format!("{user}:{pass}");
    let b = input.as_bytes();
    let mut out = String::new();
    for chunk in b.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    format!("Basic {out}")
}

#[cfg(feature = "online")]
mod online {
    use super::*;
    use std::time::Duration;

    fn call(req: ureq::Request, body: Option<serde_json::Value>, who: &str) -> Result<serde_json::Value, String> {
        let r = match body {
            Some(b) => req
                .set("Content-Type", "application/json")
                .set("Accept", "application/json")
                .send_json(b),
            None => req.set("Accept", "application/json").call(),
        };
        match r {
            Ok(resp) => resp.into_json().map_err(|e| format!("{who} response not JSON: {e}")),
            Err(ureq::Error::Status(code, resp)) => {
                let body = resp.into_string().unwrap_or_default();
                if who == "Freshservice" {
                    Err(describe_fs_error(code, &body))
                } else {
                    Err(format!("{who} HTTP {code}: {}", body.chars().take(300).collect::<String>()))
                }
            }
            Err(e) => Err(format!("{who} request failed: {e}")),
        }
    }

    /// POST /api/v2/tickets (Basic auth: API key as user, "X" as password).
    pub fn create_freshservice_ticket(
        cfg: &FreshserviceConfig,
        api_key: &str,
        payload: serde_json::Value,
    ) -> Result<(u64, String), String> {
        cfg.validate()?;
        if api_key.trim().is_empty() {
            return Err("Freshservice API key is not set".into());
        }
        let base = cfg.base_url()?;
        let agent = crate::net::http_agent(Duration::from_secs(20))?;
        let v = call(
            agent
                .post(&format!("{base}/api/v2/tickets"))
                .set("Authorization", &basic_auth_value(api_key.trim(), "X")),
            Some(payload),
            "Freshservice",
        )?;
        let id = v
            .pointer("/ticket/id")
            .and_then(|x| x.as_u64())
            .ok_or("ticket created but no id returned")?;
        Ok((id, format!("{base}/a/tickets/{id}")))
    }

    /// GET /api/v2/departments (up to 1000).
    pub fn list_departments(cfg: &FreshserviceConfig, api_key: &str) -> Result<Vec<(u64, String)>, String> {
        let base = cfg.base_url()?;
        let agent = crate::net::http_agent(Duration::from_secs(20))?;
        let mut out = Vec::new();
        for page in 1..=10 {
            let v = call(
                agent
                    .get(&format!("{base}/api/v2/departments?per_page=100&page={page}"))
                    .set("Authorization", &basic_auth_value(api_key.trim(), "X")),
                None,
                "Freshservice",
            )?;
            let list = v.get("departments").and_then(|d| d.as_array()).cloned().unwrap_or_default();
            let n = list.len();
            for d in list {
                if let (Some(id), Some(name)) = (d.get("id").and_then(|x| x.as_u64()), d.get("name").and_then(|x| x.as_str())) {
                    out.push((id, name.to_string()));
                }
            }
            if n < 100 {
                break;
            }
        }
        out.sort_by_key(|a| a.1.to_lowercase());
        Ok(out)
    }

    pub fn send_smtp(
        fb: &EmailFallback,
        relay: &SmtpRelay,
        password: Option<&str>,
        subject: &str,
        text: String,
        html: String,
    ) -> Result<(), String> {
        use lettre::message::{Mailbox, MultiPart};
        use lettre::transport::smtp::authentication::Credentials;
        use lettre::transport::smtp::client::{Tls, TlsParameters};
        use lettre::{Message, SmtpTransport, Transport};

        if relay.host.trim().is_empty() {
            return Err(format!("{}: host not set", relay.name));
        }
        let from: Mailbox = format!("{} <{}>", fb.from_name, fb.from_email.trim())
            .parse()
            .map_err(|e| format!("{}: bad from address: {e}", relay.name))?;
        let to: Mailbox = fb.helpdesk_to.trim().parse().map_err(|e| format!("bad helpdesk address: {e}"))?;
        let msg = Message::builder()
            .from(from)
            .to(to)
            .subject(subject)
            .multipart(MultiPart::alternative_plain_html(text, html))
            .map_err(|e| format!("{}: build message: {e}", relay.name))?;

        let host = relay.host.trim();
        let tls_params = || {
            TlsParameters::builder(host.to_string())
                .dangerous_accept_invalid_certs(relay.accept_invalid_certs)
                .build_rustls()
                .map_err(|e| format!("{}: TLS setup: {e}", relay.name))
        };
        let mut b = SmtpTransport::builder_dangerous(host)
            .port(relay.port)
            .timeout(Some(Duration::from_secs(20)));
        b = match relay.security {
            SmtpSecurity::None => b.tls(Tls::None),
            SmtpSecurity::StartTls => b.tls(Tls::Required(tls_params()?)),
            SmtpSecurity::ImplicitTls => b.tls(Tls::Wrapper(tls_params()?)),
        };
        if !relay.username.trim().is_empty() {
            if relay.security == SmtpSecurity::None {
                return Err(format!(
                    "{}: refusing to send credentials over plain SMTP; use STARTTLS or implicit TLS",
                    relay.name
                ));
            }
            let pw = password.ok_or_else(|| format!("{}: password not set", relay.name))?;
            b = b.credentials(Credentials::new(relay.username.trim().to_string(), pw.to_string()));
        }
        b.build()
            .send(&msg)
            .map(|_| ())
            .map_err(|e| format!("{} ({}:{}): {e}", relay.name, host, relay.port))
    }

    /// POST https://api.brevo.com/v3/smtp/email
    pub fn send_brevo(fb: &EmailFallback, api_key: &str, subject: &str, text: String, html: String) -> Result<Option<String>, String> {
        if fb.brevo.sender_email.trim().is_empty() {
            return Err("Brevo: sender email not set".into());
        }
        let agent = crate::net::http_agent(Duration::from_secs(20))?;
        let body = serde_json::json!({
            "sender": { "name": fb.brevo.sender_name, "email": fb.brevo.sender_email.trim() },
            "to": [ { "email": fb.helpdesk_to.trim() } ],
            "subject": subject,
            "htmlContent": html,
            "textContent": text,
            "tags": ["contrascan"],
        });
        let v = call(
            agent.post("https://api.brevo.com/v3/smtp/email").set("api-key", api_key.trim()),
            Some(body),
            "Brevo",
        )?;
        Ok(v.get("messageId").and_then(|m| m.as_str()).map(String::from))
    }
}

#[cfg(feature = "online")]
pub use online::{create_freshservice_ticket, list_departments, send_brevo, send_smtp};

/// Run the delivery chain. Blocking; call from a worker thread.
/// Returns the successful record, or every failure message.
#[cfg(feature = "online")]
pub fn deliver(
    cfg: &TicketingConfig,
    secrets: &Secrets,
    a: &Assessment,
    obs: Option<&Observation>,
    job: Option<&JobInfo>,
    department_id: u64,
) -> Result<DeliveryRecord, Vec<String>> {
    let mut failures: Vec<String> = Vec::new();
    let record = |delivery: Delivery, failures: &Vec<String>| DeliveryRecord {
        key: dedup_key(a),
        delivery,
        at: chrono::Utc::now(),
        failed_attempts: failures.clone(),
    };

    // 1. Freshservice API
    if cfg.freshservice.enabled {
        let key = secrets.freshservice_api_key.clone().unwrap_or_default();
        let payload = ticket_payload(&cfg.freshservice, a, obs, job, department_id);
        match create_freshservice_ticket(&cfg.freshservice, &key, payload) {
            Ok((id, url)) => return Ok(record(Delivery::Freshservice { id, url }, &failures)),
            Err(e) => failures.push(e),
        }
    } else {
        failures.push("Freshservice API disabled in settings".into());
    }

    let fb = &cfg.fallback;
    if !fb.helpdesk_to.contains('@') {
        failures.push("email fallback: helpdesk address not set".into());
        return Err(failures);
    }
    let subject = ticket_subject(a);
    let preface = fallback_preface(cfg, a, department_id, &failures);

    // 2. SMTP relays in order
    for relay in fb.relays.iter().filter(|r| r.enabled) {
        if !fb.from_email.contains('@') {
            failures.push("SMTP: from address not set".into());
            break;
        }
        let pw = secrets.smtp_passwords.get(&relay.name).map(String::as_str);
        match send_smtp(
            fb,
            relay,
            pw,
            &subject,
            ticket_text(a, obs, job, Some(&preface)),
            ticket_html(a, obs, job, Some(&preface)),
        ) {
            Ok(()) => {
                return Ok(record(
                    Delivery::Smtp {
                        relay: relay.name.clone(),
                        to: fb.helpdesk_to.clone(),
                    },
                    &failures,
                ))
            }
            Err(e) => failures.push(format!("SMTP {e}")),
        }
    }

    // 3. Brevo API
    if fb.brevo.enabled {
        match secrets.brevo_api_key.as_deref().filter(|k| !k.trim().is_empty()) {
            None => failures.push("Brevo: API key not set".into()),
            Some(k) => match send_brevo(
                fb,
                k,
                &subject,
                ticket_text(a, obs, job, Some(&preface)),
                ticket_html(a, obs, job, Some(&preface)),
            ) {
                Ok(message_id) => {
                    return Ok(record(
                        Delivery::Brevo {
                            message_id,
                            to: fb.helpdesk_to.clone(),
                        },
                        &failures,
                    ))
                }
                Err(e) => failures.push(e),
            },
        }
    }
    if fb.relays.iter().all(|r| !r.enabled) && !fb.brevo.enabled {
        failures.push("no email fallback configured (add an SMTP relay or enable Brevo)".into());
    }
    Err(failures)
}
