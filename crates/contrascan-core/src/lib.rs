//! UBX ContraScan engine.
//!
//! - [`scope`]: strict target parsing, exclusions, authorization (engine-enforced)
//! - [`engine`]: bounded async TCP-connect discovery with pause/stop
//! - [`identify`]: banner / HTTP / TLS identification, bounded and non-destructive
//! - [`detectors`]: detector pack with explicit outcomes and limitations
//! - [`intel`]: threat-intel corpus (hot / exploited / previously exploited / risky), signed updates
//! - [`asn`]: ASN prefix proposals (RIPEstat, with org-profile snapshots offline)
//! - [`wan`]: public address and registered-block detection, inside/outside vantage
//! - [`lan`]: the private subnet this PC is on, for local network scans
//! - [`org`]: optional organization profile (network presets, ticketing defaults)
//! - [`diff`]: what changed since the last scan of the same addresses
//! - [`fixplan`]: findings grouped into actions
//! - [`confirm`]: operator confirmations ("checked on the host, fixed") that travel with reports
//! - [`mitigations`]: the signed mitigation pack (how to fix what definitions find)
//! - [`export`]: report building and JSON/CSV/TXT/ZIP export
//! - [`ticketing`]: Freshservice tickets for findings, SMTP relay / Brevo email fallback
//! - [`contracts`]: versioned event and report schema (NDJSON for dashboards)

pub mod asn;
pub mod confirm;
pub mod contracts;
pub mod detectors;
pub mod diff;
pub mod engine;
pub mod export;
pub mod fixplan;
pub mod identify;
pub mod intel;
#[cfg(feature = "lab")]
pub mod lab;
pub mod lan;
pub mod mitigations;
#[cfg(feature = "online")]
pub mod net;
pub mod org;
pub mod paths;
pub mod profiles;
pub mod scope;
pub mod ticketing;
pub mod wan;

pub use contracts::*;
pub use engine::{start_job, JobControl, JobHandle, JobSpec};
pub use scope::{Authorization, ScopeError, TargetSet};
