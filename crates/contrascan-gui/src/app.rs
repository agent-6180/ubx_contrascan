use crate::store::{self, Settings};
use crate::w95;
use contrascan_core::asn::{self, AsnSnapshot};
use contrascan_core::export::{export_basename, write_zip_with, ReportBuilder};
use contrascan_core::intel;
use contrascan_core::lan::{self, LanOffer, LocalNet};
use contrascan_core::org::OrgProfile;
use contrascan_core::profiles::{parse_ports, profile, PROFILES};
use contrascan_core::scope::{Authorization, ScopeError, TargetSet, DEFAULT_MAX_ADDRESSES, PUBLIC_MAX_ADDRESSES};
use contrascan_core::ticketing::{self, DeliveryRecord, Secrets, SmtpRelay, SmtpSecurity};
use contrascan_core::wan::{self, RangeOffer, Vantage, WanInfo};
use contrascan_core::*;
use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

/// The simple target choices of the public edition.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Choice {
    /// The public address this connection appears from.
    MyIp,
    /// The registered block around it, when small enough to be one organization's.
    MyRange,
    /// The private subnet this PC is plugged into.
    MyLan,
    /// A network saved by name.
    Saved(usize),
    /// Typed addresses.
    Other,
}

fn operator() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "operator".into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Hot,
    Exploited,
    Previous,
    Risky,
    /// Rows the operator confirmed fixed on the host. Shown once there is one.
    Confirmed,
    All,
    Services,
    Coverage,
    Log,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    /// Every prefix the ASN announces (the default).
    Asn,
    /// One /24 (a bare IPv4 address is widened to its /24).
    Single,
}

#[derive(Clone, Copy)]
enum Art {
    Logo,
    Trio,
}

struct AuthPrompt {
    uncovered: Vec<String>,
    confirmed: bool,
}

#[derive(Default)]
struct SecretEdits {
    freshservice: String,
    brevo: String,
    smtp: BTreeMap<String, String>,
}

pub struct ScreenshotPlan {
    pub path: PathBuf,
    pub view: String,
    frame_done: Option<u32>,
    requested: bool,
}

impl ScreenshotPlan {
    pub fn new(path: PathBuf, view: String) -> Self {
        Self {
            path,
            view,
            frame_done: None,
            requested: false,
        }
    }
}

enum Bg {
    Wan(Result<WanInfo, String>),
    Intel(Result<intel::UpdateReport, String>),
    Asn(Result<AsnSnapshot, String>),
    Ticket(String, Result<DeliveryRecord, Vec<String>>),
    Departments(Result<Vec<(u64, String)>, String>),
}

pub struct App {
    rt: tokio::runtime::Runtime,
    settings: Settings,
    /// None = public edition: no network presets, no helpdesk integration.
    org: Option<OrgProfile>,
    /// Where the organization profile was read from, shown so the edition is never a surprise.
    org_path: Option<PathBuf>,
    /// The operator's "checked on the host, fixed" statements on this PC.
    confirm_store: contrascan_core::confirm::ConfirmStore,
    /// The row whose confirmation window is open.
    confirm_dialog: Option<(String, std::net::IpAddr, u16)>,
    confirm_note: String,
    // public edition scope inputs
    choice: Choice,
    /// Private networks this PC is on, read from its own adapter table at start. Nothing is sent.
    lan: Vec<LocalNet>,
    wan: Option<WanInfo>,
    wan_busy: bool,
    wan_error: Option<String>,
    other_targets: String,
    /// The exact target text the operator ticked "these are mine" for.
    attested_for: Option<String>,
    save_name: String,
    // what changed since the last scan of the same targets
    baseline: Option<JobReport>,
    changes: Option<contrascan_core::diff::ReportDiff>,
    finish_handled: bool,
    show_changes: bool,
    /// Fix plan text while its window is open.
    fixplan: Option<String>,
    show_about: bool,
    // org edition scope inputs
    /// Index into the org profile's presets; None = a custom ASN.
    preset: Option<usize>,
    asn_input: String,
    asn_snapshot: Option<AsnSnapshot>,
    asn_status: String,
    asn_busy: bool,
    prefix_selected: Vec<bool>,
    targets: String,
    exclusions: String,
    port_profile: String,
    ports_text: String,
    label: String,
    mode: ScanMode,
    single_net: String,
    advanced: bool,
    /// `Some(accepted)` while the splash / authorized-use screen is up.
    splash: Option<bool>,
    // job
    control: Option<JobControl>,
    events: Option<mpsc::Receiver<EventEnvelope>>,
    rb: ReportBuilder,
    lab: Option<contrascan_core::lab::Lab>,
    // ui
    tab: Tab,
    selected: Option<(String, std::net::IpAddr, u16)>,
    show_info: bool,
    status: Option<(String, bool)>,
    auth_prompt: Option<AuthPrompt>,
    show_settings: bool,
    show_details: bool,
    show_auth_editor: bool,
    secret_edits: SecretEdits,
    // tickets
    deliveries: BTreeMap<String, DeliveryRecord>,
    pending: HashSet<String>,
    ticket_errors: BTreeMap<String, Vec<String>>,
    department: (u64, String),
    // background
    bg_tx: mpsc::Sender<Bg>,
    intel: std::sync::Arc<intel::IntelPack>,
    intel_status: intel::IntelStatus,
    /// The running update check was asked for, so its result is always shown.
    intel_manual: bool,
    intel_busy: bool,
    bg_rx: mpsc::Receiver<Bg>,
    logo: Option<egui::TextureHandle>,
    trio: Option<egui::TextureHandle>,
    /// `--scan`: an ASN or target list to start once the splash is accepted.
    auto_scan: Option<String>,
    scan_after_lookup: bool,
    /// Set once an automated (`--scan`) job finishes and its report ZIP has been written.
    auto_export: Option<bool>,
    /// A finished report opened with `--open-report` (no scan is run).
    opened_report: bool,
    started_at: std::time::Instant,
    frame: u32,
    screenshot: Option<ScreenshotPlan>,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        screenshot: Option<ScreenshotPlan>,
        auto_scan: Option<String>,
        open_report: Option<std::path::PathBuf>,
    ) -> Self {
        w95::apply(&cc.egui_ctx);
        let mut settings = store::load_settings();
        let mut startup_status = None;
        let mut org_path = None;
        let org = match contrascan_core::org::load() {
            Ok(Some((p, path))) => {
                startup_status = Some((format!("Org profile {} loaded from {}", p.name, path.display()), false));
                org_path = Some(path);
                Some(p)
            }
            Ok(None) => None,
            Err(e) => {
                startup_status = Some((format!("Org profile ignored: {e}"), true));
                None
            }
        };
        // First run with a profile: start from the organization's helpdesk defaults.
        if let Some(t) = org.as_ref().and_then(|o| o.ticketing.clone()) {
            if settings.ticketing == Default::default() {
                settings.ticketing = t;
            }
        }
        let (bg_tx, bg_rx) = mpsc::channel();
        let (intel_pack, intel_status) =
            intel::load_active(&contrascan_core::paths::intel_cache_dir(), &settings.intel_update.trusted_keys());
        let splash = match &screenshot {
            // Terms accepted on an earlier run stay ticked: one click to continue.
            None => Some(settings.terms_accepted_at.is_some()),
            Some(p) if p.view == "splash" => Some(true),
            Some(_) => None,
        };
        let department = (
            settings.ticketing.freshservice.department_id,
            settings.ticketing.freshservice.department_name.clone(),
        );
        // Addresses saved by another edition are not offered: a settings file left by an
        // organization edition must not put that organization's ranges in front of a public user.
        let (last_targets, last_exclusions) = store::reusable_scope(&settings, org.as_ref().map(|o| o.name.as_str()));
        // A screenshot run never reads the operator's own confirmations.
        let confirm_store = if screenshot.is_some() {
            Default::default()
        } else {
            let (st, warn) = contrascan_core::confirm::load();
            if let Some(w) = warn {
                startup_status = Some((w, true));
            }
            st
        };
        let mut app = Self {
            rt: tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("contrascan-engine")
                .build()
                .expect("tokio runtime"),
            choice: Choice::MyIp,
            lan: Vec::new(),
            wan: None,
            wan_busy: false,
            wan_error: None,
            other_targets: if org.is_none() { last_targets.clone() } else { String::new() },
            attested_for: None,
            save_name: String::new(),
            baseline: None,
            changes: None,
            finish_handled: false,
            show_changes: false,
            fixplan: None,
            show_about: false,
            preset: org.as_ref().filter(|o| !o.presets.is_empty()).map(|_| 0),
            asn_input: String::new(),
            asn_snapshot: None,
            asn_status: String::new(),
            asn_busy: false,
            prefix_selected: Vec::new(),
            targets: last_targets,
            exclusions: last_exclusions,
            port_profile: if settings.last_profile.is_empty() {
                "rapid-edge".into()
            } else {
                settings.last_profile.clone()
            },
            ports_text: settings.last_ports.clone(),
            label: String::new(),
            mode: ScanMode::Asn,
            single_net: String::new(),
            advanced: false,
            splash,
            control: None,
            events: None,
            rb: ReportBuilder::default(),
            lab: None,
            tab: Tab::Hot,
            selected: None,
            show_info: false,
            status: startup_status,
            auth_prompt: None,
            show_settings: false,
            show_details: false,
            show_auth_editor: false,
            secret_edits: SecretEdits::default(),
            deliveries: store::load_deliveries(),
            pending: HashSet::new(),
            ticket_errors: BTreeMap::new(),
            department,
            bg_tx,
            intel: intel_pack,
            intel_status,
            intel_manual: false,
            intel_busy: false,
            bg_rx,
            logo: None,
            trio: None,
            auto_scan,
            scan_after_lookup: false,
            auto_export: None,
            opened_report: false,
            started_at: std::time::Instant::now(),
            frame: 0,
            screenshot,
            settings,
            org,
            org_path,
            confirm_store,
            confirm_dialog: None,
            confirm_note: String::new(),
        };
        // Every start opens on "My public IP": a local-network port list left over from the
        // last run would be the wrong default for it.
        if app.port_profile == "local-network" {
            app.port_profile = "rapid-edge".into();
            app.ports_text.clear();
        }
        if app.ports_text.is_empty() {
            app.apply_profile();
        }
        // Offline-first: show the profile's dated snapshot immediately; live refresh is one click.
        if let Some(p) = app.org.as_ref().and_then(|o| o.presets.first()).cloned() {
            if p.asn != 0 {
                app.asn_input = format!("AS{}", p.asn);
            }
            app.use_snapshot(Some(p.snapshot()));
        } else if app.org.is_some() {
            app.asn_status = "Enter an ASN and press Look up.".into();
        }
        if app.screenshot.is_some() && app.org.is_none() {
            app.wan = Some(demo_wan());
            app.lan = demo_lan();
        } else if app.org.is_none() {
            app.lan = lan::detect();
        }
        if let Some(path) = open_report {
            match std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|j| serde_json::from_str::<contrascan_core::contracts::JobReport>(&j).map_err(|e| e.to_string()))
            {
                Ok(r) => {
                    app.rb = ReportBuilder::from_report(r);
                    // The report's own statements stay; this PC's are considered as well.
                    for c in app.confirm_store.items.clone() {
                        app.rb
                            .confirmations
                            .retain(|x| !(x.ip == c.ip && x.port == c.port && x.check_id == c.check_id));
                        app.rb.confirmations.push(c);
                    }
                    app.opened_report = true;
                    app.finish_handled = true;
                    app.tab = if app.tab_rows(Tab::Hot).is_empty() { Tab::All } else { Tab::Hot };
                    app.status = Some((format!("Opened report {}", path.display()), false));
                }
                Err(e) => app.status = Some((format!("Could not open {}: {e}", path.display()), true)),
            }
        }
        app
    }

    fn running(&self) -> bool {
        self.control.is_some() && !self.rb.state.map(|s| s.is_terminal()).unwrap_or(false)
    }

    fn set_status(&mut self, msg: impl Into<String>, error: bool) {
        self.status = Some((msg.into(), error));
    }

    /// Public edition: no org profile is installed.
    fn public(&self) -> bool {
        self.org.is_none()
    }

    fn org_name(&self) -> String {
        self.org.as_ref().map(|o| o.name.clone()).unwrap_or_else(|| "the operator".into())
    }

    fn tickets_available(&self) -> bool {
        self.org.as_ref().map(|o| o.ticketing.is_some()).unwrap_or(false)
    }

    fn tickets_on(&self) -> bool {
        self.tickets_available() && self.settings.ticketing_enabled
    }

    fn max_addresses(&self) -> u64 {
        match &self.org {
            Some(o) => o.max_addresses.unwrap_or(DEFAULT_MAX_ADDRESSES),
            None => PUBLIC_MAX_ADDRESSES,
        }
    }

    fn preset_label(&self, p: Option<usize>) -> String {
        p.and_then(|i| self.org.as_ref().and_then(|o| o.presets.get(i)))
            .map(|x| x.label.clone())
            .unwrap_or_else(|| "Custom ASN".into())
    }

    fn saved_snapshot(&self, n: u32) -> Option<AsnSnapshot> {
        self.org.as_ref().and_then(|o| o.preset_for_asn(n)).map(|p| p.snapshot())
    }

    fn detect_wan(&mut self, ctx: &egui::Context) {
        if self.wan_busy {
            return;
        }
        self.wan_busy = true;
        self.wan_error = None;
        let tx = self.bg_tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Bg::Wan(wan::detect()));
            ctx.request_repaint();
        });
    }

    fn parsed_targets(&self) -> Result<TargetSet, ScopeError> {
        TargetSet::parse(&self.effective_targets(), &self.exclusions, self.max_addresses())
    }

    /// Keep the port list in step with the target choice: the local network profile for
    /// "My local network", the edge profile for everything else. A list the operator chose
    /// by hand (any other profile, or custom ports) is left alone.
    fn choice_changed(&mut self, before: Choice) {
        if self.choice == before {
            return;
        }
        let swap = match (before == Choice::MyLan, self.choice == Choice::MyLan, self.port_profile.as_str()) {
            (false, true, "rapid-edge") => Some("local-network"),
            (true, false, "local-network") => Some("rapid-edge"),
            _ => None,
        };
        if let Some(id) = swap {
            let unchanged = profile(&self.port_profile)
                .map(|p| parse_ports(&self.ports_text).map(|v| v == p.ports).unwrap_or(false))
                .unwrap_or(false);
            if unchanged {
                self.port_profile = id.into();
                self.apply_profile();
            }
        }
    }

    fn apply_profile(&mut self) {
        if let Some(p) = profile(&self.port_profile) {
            self.ports_text = p.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        }
    }

    fn use_snapshot(&mut self, snap: Option<AsnSnapshot>) {
        if let Some(s) = snap {
            self.asn_status = format!(
                "AS{} {} - {} prefixes - {} {}",
                s.asn,
                s.holder,
                s.prefixes.len(),
                if s.bundled { "saved snapshot" } else { "live RIPEstat" },
                s.retrieved_at.format("%Y-%m-%d %H:%M UTC")
            );
            if s.bundled && s.source.contains("failed") {
                self.asn_status.push_str(" (live lookup failed)");
            }
            self.prefix_selected = vec![true; s.prefixes.len()];
            self.asn_snapshot = Some(s);
            self.sync_targets_from_prefixes();
        }
    }

    fn sync_targets_from_prefixes(&mut self) {
        if let Some(s) = &self.asn_snapshot {
            self.targets = s
                .prefixes
                .iter()
                .zip(&self.prefix_selected)
                .filter(|(_, sel)| **sel)
                .map(|(p, _)| p.clone())
                .collect::<Vec<_>>()
                .join("\n");
        }
    }

    fn lookup_asn(&mut self, ctx: &egui::Context) {
        let Some(n) = asn::parse_asn(&self.asn_input) else {
            self.set_status(format!("'{}' is not an ASN", self.asn_input), true);
            return;
        };
        self.asn_busy = true;
        self.asn_status = format!("Looking up AS{n} (RIPEstat)...");
        let tx = self.bg_tx.clone();
        let ctx = ctx.clone();
        let saved = self.saved_snapshot(n);
        std::thread::spawn(move || {
            let _ = tx.send(Bg::Asn(asn::lookup(n, saved.as_ref())));
            ctx.request_repaint();
        });
    }

    fn authorization(&self) -> Authorization {
        if self.public() {
            // Nothing is authorized ahead of time. The operator's tick covers exactly
            // the targets on screen and lapses as soon as they change.
            let mut a = Authorization::new(false);
            let t = self.effective_targets();
            if !t.trim().is_empty() && self.attested_for.as_deref() == Some(t.trim()) {
                let _ = a.add_spec(&t, &format!("attested by {} in the app", operator()));
            }
            return a;
        }
        let mut a = Authorization::new(self.settings.allow_non_public);
        // Invalid lines are surfaced in the editor; ignore here.
        for line in self.settings.authorized_scope.lines() {
            let _ = a.add_spec(line, "authorized scope (settings)");
        }
        a
    }

    /// What the scanner will be given, from the simple choice on screen.
    fn effective_targets(&self) -> String {
        if self.public() {
            return match self.choice {
                Choice::MyIp => self.wan.as_ref().map(|w| w.ip.to_string()).unwrap_or_default(),
                Choice::MyRange => match self.wan.as_ref().map(wan::offer_range) {
                    Some(RangeOffer::Offer { range, .. }) => range.to_string(),
                    _ => String::new(),
                },
                Choice::MyLan => match lan::offer(&self.lan) {
                    LanOffer::Offer(n) => n.range.to_string(),
                    _ => String::new(),
                },
                Choice::Saved(i) => self.settings.my_networks.get(i).map(|n| n.targets.clone()).unwrap_or_default(),
                Choice::Other => self.other_targets.clone(),
            };
        }
        match self.mode {
            ScanMode::Asn => self.targets.clone(),
            ScanMode::Single => widen_to_24(&self.single_net),
        }
    }

    fn build_spec(&self) -> Result<JobSpec, String> {
        let targets = self.parsed_targets().map_err(|e| match e {
            ScopeError::TooLarge { count, limit } if self.public() => {
                format!("That is {count} addresses. This edition scans up to {limit} per run: split the range into smaller scans.")
            }
            e => e.to_string(),
        })?;
        let ports = parse_ports(&self.ports_text).map_err(|e| e.to_string())?;
        let mut caveats = Vec::new();
        match (&self.wan, wan::vantage(self.wan.as_ref(), &targets)) {
            (_, Vantage::Local) => {}
            (Some(w), Vantage::Inside) => caveats.push(wan::inside_caveat(w.ip)),
            (None, _) if self.public() => caveats.push(wan::unknown_vantage_note()),
            _ => {}
        }
        if lan::touches_local_network(&targets) {
            caveats.push(lan::local_view_note());
        }
        let port_profile = match profile(&self.port_profile) {
            Some(p) if p.ports == ports.as_slice() => format!("{}@{}", p.id, p.version),
            _ => "custom".into(),
        };
        Ok(JobSpec {
            label: Some(self.label.trim().to_string()).filter(|s| !s.is_empty()),
            targets,
            port_profile,
            ports,
            settings: self.settings.speed.settings(),
            intel: Some(self.intel.clone()),
            caveats,
        })
    }

    fn try_start(&mut self, ctx: &egui::Context) {
        let spec = match self.build_spec() {
            Ok(s) => s,
            Err(e) => return self.set_status(e, true),
        };
        let auth = self.authorization();
        if let Err(uncovered) = auth.check(&spec.targets) {
            if self.public() {
                return self.set_status(
                    "Tick the box first: these addresses must be yours, or you must have written permission to scan them.",
                    true,
                );
            }
            self.auth_prompt = Some(AuthPrompt {
                uncovered: uncovered.iter().map(|r| r.to_string()).collect(),
                confirmed: false,
            });
            return;
        }
        self.lab = None;
        self.launch(ctx, spec, &auth);
        self.settings.last_targets = if self.public() {
            self.other_targets.clone()
        } else {
            self.targets.clone()
        };
        self.settings.last_exclusions = self.exclusions.clone();
        self.settings.last_scope_edition = store::edition_tag(self.org.as_ref().map(|o| o.name.as_str()));
        self.settings.last_profile = self.port_profile.clone();
        self.settings.last_ports = self.ports_text.clone();
        let _ = store::save_settings(&self.settings);
    }

    /// `--scan AS64500` (live RIPEstat lookup, then scan) or `--scan 198.51.100.0/24,203.0.113.5`.
    /// Authorization is enforced exactly as for a manual scan: in the public edition the
    /// targets are filled in and the operator still has to tick the box and press Scan.
    fn begin_auto_scan(&mut self, ctx: &egui::Context) {
        let Some(spec) = self.auto_scan.take() else { return };
        if self.public() {
            self.choice = Choice::Other;
            self.other_targets = spec.split(',').map(str::trim).collect::<Vec<_>>().join(", ");
            self.auto_export = Some(false);
            return self.set_status("Targets filled in from --scan. Confirm they are yours, then press Scan.", false);
        }
        self.auto_export = Some(false);
        self.mode = ScanMode::Asn;
        if let Some(n) = asn::parse_asn(spec.trim()) {
            self.preset = self.org.as_ref().and_then(|o| o.presets.iter().position(|p| p.asn == n));
            self.asn_input = format!("AS{n}");
            self.scan_after_lookup = true;
            self.lookup_asn(ctx);
        } else {
            self.preset = None;
            self.asn_snapshot = None;
            self.prefix_selected.clear();
            self.targets = spec.split(',').map(str::trim).collect::<Vec<_>>().join("\n");
            self.try_start(ctx);
        }
    }

    fn start_lab(&mut self, ctx: &egui::Context) {
        let lab = match self.rt.block_on(contrascan_core::lab::start()) {
            Ok(l) => l,
            Err(e) => return self.set_status(format!("lab failed to start: {e}"), true),
        };
        let spec = JobSpec {
            label: Some("fixture-lab".into()),
            targets: TargetSet::parse(lab.target(), "", 4).expect("loopback"),
            port_profile: "fixture-lab".into(),
            ports: lab.ports(),
            settings: ScanSettings {
                rate_limit_pps: 0,
                ..SpeedProfile::Fast.settings()
            },
            intel: Some(self.intel.clone()),
            caveats: Vec::new(),
        };
        self.lab = Some(lab);
        self.launch(ctx, spec, &Authorization::new(true));
        self.set_status(
            "Lab demo: synthetic services on 127.0.0.1 only. Results are from real sockets, not real appliances.",
            false,
        );
    }

    fn launch(&mut self, ctx: &egui::Context, spec: JobSpec, auth: &Authorization) {
        let _guard = self.rt.enter();
        match start_job(spec, auth) {
            Ok(mut h) => {
                let (tx, rx) = mpsc::channel();
                let ctx = ctx.clone();
                self.rt.spawn(async move {
                    while let Some(ev) = h.events.recv().await {
                        if tx.send(ev).is_err() {
                            break;
                        }
                        ctx.request_repaint();
                    }
                });
                self.control = Some(h.control);
                self.events = Some(rx);
                self.rb = ReportBuilder {
                    cta: Some(self.intel.cta.clone()),
                    confirmations: self.confirm_store.items.clone(),
                    ..Default::default()
                };
                self.selected = None;
                self.confirm_dialog = None;
                self.ticket_errors.clear();
                self.status = None;
                self.baseline = None;
                self.changes = None;
                self.fixplan = None;
                self.show_changes = false;
                self.finish_handled = false;
            }
            Err(e) => self.set_status(e.to_string(), true),
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.events {
            while let Ok(ev) = rx.try_recv() {
                self.rb.apply(&ev);
            }
        }
        if !self.finish_handled && self.control.is_some() && self.rb.state.map(|s| s.is_terminal()).unwrap_or(false) {
            self.finish_handled = true;
            self.on_finished();
        }
        while let Ok(msg) = self.bg_rx.try_recv() {
            match msg {
                Bg::Wan(r) => {
                    self.wan_busy = false;
                    match r {
                        Ok(w) => {
                            self.wan_error = None;
                            self.wan = Some(w);
                        }
                        Err(e) => {
                            self.wan_error = Some(e);
                            if self.wan.is_none() && self.choice == Choice::MyIp {
                                self.choice = Choice::Other;
                            }
                        }
                    }
                }
                Bg::Asn(r) => {
                    self.asn_busy = false;
                    match r {
                        Ok(s) => {
                            self.use_snapshot(Some(s));
                            if std::mem::take(&mut self.scan_after_lookup) {
                                self.try_start(ctx);
                            }
                        }
                        Err(e) => {
                            self.asn_status = format!("Lookup failed: {e}");
                            if std::mem::take(&mut self.scan_after_lookup) {
                                // Live lookup failed: fall back to the profile's dated snapshot, and say so.
                                if let Some(n) = asn::parse_asn(&self.asn_input) {
                                    let saved = self.saved_snapshot(n);
                                    self.use_snapshot(saved);
                                }
                                self.try_start(ctx);
                            }
                        }
                    }
                }
                Bg::Ticket(key, r) => {
                    self.pending.remove(&key);
                    match r {
                        Ok(rec) => {
                            let msg = if rec.failed_attempts.is_empty() {
                                format!("{} created.", rec.short())
                            } else {
                                format!("{} (after {} failed attempt(s)).", rec.short(), rec.failed_attempts.len())
                            };
                            self.ticket_errors.insert(key.clone(), rec.failed_attempts.clone());
                            self.deliveries.insert(key, rec);
                            let _ = store::save_deliveries(&self.deliveries);
                            self.set_status(msg, false);
                        }
                        Err(errs) => {
                            self.set_status(format!("Ticket not delivered: {}", errs.last().cloned().unwrap_or_default()), true);
                            self.ticket_errors.insert(key, errs);
                        }
                    }
                }
                Bg::Intel(r) => {
                    self.intel_busy = false;
                    match r {
                        Ok(report) => {
                            if report.changed() {
                                let (p, st) = intel::load_active(
                                    &contrascan_core::paths::intel_cache_dir(),
                                    &self.settings.intel_update.trusted_keys(),
                                );
                                self.intel = p;
                                self.intel_status = st;
                            }
                            // A routine check that finds nothing new stays quiet unless the operator asked.
                            if report.changed() || report.problem() || self.intel_manual {
                                self.set_status(report.summary(), report.problem());
                            }
                        }
                        Err(e) => self.set_status(format!("Threat intel not updated: {e}"), true),
                    }
                    self.intel_manual = false;
                    let _ = store::save_settings(&self.settings);
                }
                Bg::Departments(r) => match r {
                    Ok(list) => {
                        let n = list.len();
                        self.settings.departments = list;
                        let _ = store::save_settings(&self.settings);
                        self.set_status(format!("Freshservice connection OK - {n} departments loaded."), false);
                    }
                    Err(e) => self.set_status(format!("Freshservice: {e}"), true),
                },
            }
        }
    }

    /// A real scan just ended: compare it with the last scan of the same targets,
    /// then keep it as the next baseline. Lab runs and opened reports are skipped.
    fn on_finished(&mut self) {
        if self.lab.is_some() || !self.settings.keep_history {
            return;
        }
        let Some(report) = self.rb.report() else { return };
        let dir = store::history_dir();
        if let Some(old) = contrascan_core::diff::load_baseline(&dir, &report) {
            let d = contrascan_core::diff::diff_reports(&old, &report);
            self.set_status(d.headline(), false);
            self.changes = Some(d);
            self.baseline = Some(old);
        }
        if self.rb.state == Some(JobState::Completed) {
            if let Err(e) = contrascan_core::diff::save_baseline(&dir, &report) {
                self.set_status(format!("Could not keep this scan for comparison: {e}"), true);
            }
        }
    }

    fn secrets(&self) -> Secrets {
        let mut s = Secrets {
            freshservice_api_key: store::get_secret(store::FRESHSERVICE_KEY),
            brevo_api_key: store::get_secret(store::BREVO_KEY),
            ..Default::default()
        };
        for r in &self.settings.ticketing.fallback.relays {
            if let Some(p) = store::get_secret(&store::smtp_secret_name(&r.name)) {
                s.smtp_passwords.insert(r.name.clone(), p);
            }
        }
        s
    }

    fn create_ticket(&mut self, ctx: &egui::Context, a: Assessment) {
        let key = ticketing::dedup_key(&a);
        if self.pending.contains(&key) {
            return;
        }
        self.pending.insert(key.clone());
        let obs = self.rb.services.iter().find(|o| o.ip == a.ip && o.port == a.port).cloned();
        let job = self.rb.job.clone();
        let cfg = self.settings.ticketing.clone();
        let secrets = self.secrets();
        let dept = self.department.0;
        let tx = self.bg_tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = ticketing::deliver(&cfg, &secrets, &a, obs.as_ref(), job.as_ref(), dept);
            let _ = tx.send(Bg::Ticket(key, r));
            ctx.request_repaint();
        });
    }

    fn update_intel(&mut self, ctx: &egui::Context) {
        if self.intel_busy {
            return;
        }
        self.intel_busy = true;
        self.settings.intel_update.last_check = Some(chrono::Utc::now().to_rfc3339());
        let cfg = self.settings.intel_update.clone();
        let (seq, mseq) = (self.intel_status.sequence, self.intel_status.mitigations.sequence);
        let tx = self.bg_tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Bg::Intel(intel::update(
                &cfg,
                &contrascan_core::paths::intel_cache_dir(),
                seq,
                mseq,
            )));
            ctx.request_repaint();
        });
    }

    /// "Need help?" box with the UBX trio; text and link come from the signed intel pack.
    fn cta_box(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let trio = self.art(ctx, Art::Trio);
        let c = self.intel.cta.clone();
        let inner = egui::Frame::none()
            .fill(Color32::WHITE)
            .stroke(egui::Stroke::new(1.0_f32, w95::BLACK))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                w95::title_strip(ui, &c.headline);
                egui::Frame::none().inner_margin(egui::Margin::same(8.0)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(egui::Image::new(&trio).fit_to_exact_size(egui::vec2(120.0, 97.0)));
                        ui.vertical(|ui| {
                            ui.add(egui::Label::new(RichText::new(&c.body).color(w95::BLACK)).wrap());
                            ui.add_space(4.0);
                            let b = egui::Button::new(RichText::new(&c.button).strong().color(Color32::WHITE))
                                .fill(w95::UBX_BLUE)
                                .stroke(egui::Stroke::new(1.5_f32, w95::BLACK))
                                .min_size(egui::vec2(150.0, 30.0));
                            if ui.add(b).on_hover_text(&c.url).clicked() {
                                ctx.open_url(egui::OpenUrl::new_tab(&c.url));
                            }
                            ui.label(
                                RichText::new(format!(
                                    "{}  ·  {}",
                                    c.url.trim_start_matches("https://").trim_start_matches("www."),
                                    c.email
                                ))
                                .small()
                                .color(w95::DARK),
                            );
                        });
                    });
                });
            });
        let _ = inner;
    }

    fn export(&mut self) {
        let Some(report) = self.rb.report() else {
            return self.set_status("Nothing to export yet.", true);
        };
        let path = store::export_dir().join(format!("{}.zip", export_basename(&report)));
        match write_zip_with(&path, &report, self.baseline.as_ref()) {
            Ok(n) => self.set_status(format!("Exported {n} bytes to {}", path.display()), false),
            Err(e) => self.set_status(format!("Export failed: {e}"), true),
        }
    }

    fn art(&mut self, ctx: &egui::Context, which: Art) -> egui::TextureHandle {
        let (slot, bytes, name): (&mut Option<egui::TextureHandle>, &[u8], &str) = match which {
            Art::Logo => (&mut self.logo, include_bytes!("../assets/contrascan-logo.png"), "logo"),
            Art::Trio => (&mut self.trio, include_bytes!("../assets/trio.png"), "trio"),
        };
        slot.get_or_insert_with(|| {
            let img = image::load_from_memory(bytes).expect("bundled png").to_rgba8();
            let size = [img.width() as usize, img.height() as usize];
            ctx.load_texture(
                name,
                egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw()),
                egui::TextureOptions::LINEAR,
            )
        })
        .clone()
    }
}

/// Stand-in local network for `--screenshot` runs.
fn demo_lan() -> Vec<LocalNet> {
    lan::local_nets(
        &[lan::AdapterAddr {
            name: "Wi-Fi".into(),
            ip: std::net::Ipv4Addr::new(192, 168, 1, 20),
            prefix: 24,
        }],
        Some(std::net::Ipv4Addr::new(192, 168, 1, 20)),
    )
}

/// Stand-in detection result for `--screenshot` runs: documentation addresses, no network calls.
fn demo_wan() -> WanInfo {
    WanInfo {
        ip: std::net::Ipv4Addr::new(203, 0, 113, 7),
        sources: vec!["ubxcloud.com".into(), "ipify.org".into()],
        local_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20))),
        registered: Some(wan::RegisteredNet {
            range: contrascan_core::scope::parse_token("203.0.113.0/24").expect("static"),
            name: "EXAMPLE-NET-1".into(),
            org: Some("Example Org".into()),
            kind: Some("DIRECT ALLOCATION".into()),
            source: "demo".into(),
        }),
        bgp_prefix: Some("203.0.113.0/24".into()),
        asn: Some(64500),
        as_holder: Some("EXAMPLE-AS".into()),
        detected_at: chrono::Utc::now(),
        notes: Vec::new(),
    }
}

/// "198.51.100.7" -> "198.51.100.0/24"; anything else is passed through for the parser to judge.
fn widen_to_24(s: &str) -> String {
    let t = s.trim();
    match t.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            let o = ip.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Err(_) => t.to_string(),
    }
}

/// Navy side panel with the UBX trio, like the bitmap on a Windows 95 wizard page.
fn side_art(ui: &mut egui::Ui, ctx: &egui::Context, trio: &egui::TextureHandle, cta: &intel::Cta) {
    egui::Frame::none()
        .fill(w95::NAVY)
        .stroke(egui::Stroke::new(1.0_f32, w95::DARK))
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_width(170.0);
            ui.set_min_height(420.0);
            ui.vertical_centered(|ui| {
                ui.add(egui::Image::new(trio).fit_to_exact_size(egui::vec2(160.0, 130.0)));
                ui.add_space(6.0);
                ui.label(RichText::new("The UBX Cloud team").strong().color(Color32::WHITE));
                ui.label(RichText::new(&cta.body).small().color(Color32::from_rgb(223, 228, 255)));
                ui.add_space(8.0);
                let b = egui::Button::new(RichText::new(&cta.button).strong().color(Color32::WHITE))
                    .fill(w95::UBX_BLUE)
                    .stroke(egui::Stroke::new(1.5_f32, Color32::WHITE))
                    .min_size(egui::vec2(140.0, 28.0));
                if ui.add(b).on_hover_text(&cta.url).clicked() {
                    ctx.open_url(egui::OpenUrl::new_tab(&cta.url));
                }
            });
        });
}

fn open_path(p: &std::path::Path) {
    let _ = std::fs::create_dir_all(p);
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(p).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(p).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(p).spawn();
}

fn outcome_color(o: Outcome) -> Color32 {
    match o {
        Outcome::VerifiedFinding => w95::RED,
        Outcome::PotentiallyAffected => w95::ORANGE,
        Outcome::ExposedService => w95::NAVY,
        Outcome::NotAssessed | Outcome::Inconclusive => Color32::from_rgb(110, 60, 140),
        _ => w95::GREEN,
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.frame += 1;
        self.poll(ctx);
        self.drive_screenshot(ctx);

        if self.splash.is_some() {
            self.splash_screen(ctx);
            return;
        }
        if self.auto_scan.is_some() && self.frame >= 3 {
            self.begin_auto_scan(ctx);
        }
        if self.auto_export == Some(false) && self.rb.state.map(|s| s.is_terminal()).unwrap_or(false) {
            self.auto_export = Some(true);
            self.export();
        }

        egui::TopBottomPanel::top("menu")
            .frame(egui::Frame::none().fill(w95::BG).inner_margin(egui::Margin::symmetric(6.0, 3.0)))
            .show(ctx, |ui| self.menu_bar(ui, ctx));
        egui::TopBottomPanel::bottom("status")
            .frame(egui::Frame::none().fill(w95::BG).inner_margin(egui::Margin::symmetric(6.0, 4.0)))
            .show(ctx, |ui| self.status_bar(ui));
        egui::SidePanel::left("scope")
            .resizable(true)
            .default_width(440.0)
            .min_width(400.0)
            .frame(egui::Frame::none().fill(w95::BG).inner_margin(egui::Margin::same(8.0)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| self.left_panel(ui, ctx));
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(w95::BG).inner_margin(egui::Margin::same(8.0)))
            .show(ctx, |ui| self.results(ui, ctx));

        self.auth_window(ctx);
        self.settings_window(ctx);
        self.auth_editor_window(ctx);
        self.about_window(ctx);
        self.fixplan_window(ctx);
        self.changes_window(ctx);
        self.confirm_window(ctx);

        if self.running() || !self.pending.is_empty() || self.asn_busy || self.wan_busy {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }
}

impl App {
    /// Launch screen: product art, authorized-use terms, and an explicit tick before anything else.
    fn splash_screen(&mut self, ctx: &egui::Context) {
        let logo = self.art(ctx, Art::Logo);
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(w95::TEAL))
            .show(ctx, |_| {});
        let mut accepted = self.splash.unwrap_or(false);
        let mut go = false;
        let mut exit = false;
        egui::Window::new("UBX ContraScan")
            .id(egui::Id::new("splash"))
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .fixed_size([700.0, 0.0])
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(w95::window_frame())
            .show(ctx, |ui| {
                w95::title_strip(ui, "UBX ContraScan");
                ui.add_space(4.0);
                w95::sunken(ui, Color32::WHITE, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add(egui::Image::new(&logo).fit_to_exact_size(egui::vec2(500.0, 346.0)));
                    });
                });
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Version {}  ·  Threat intel pack {} (CISA KEV {})",
                            ENGINE_VERSION,
                            self.intel_status.pack_version,
                            self.intel_status.kev_catalog_version.as_deref().unwrap_or("-")
                        ))
                        .small()
                        .color(w95::DARK),
                    );
                });
                ui.add_space(4.0);
                w95::group(ui, "Authorized use only", |ui| {
                    ui.label(
                        RichText::new(
                            "ContraScan sends network probes to the addresses you choose. Scan only systems you own \
                             or have written permission to test. Unauthorized scanning can break computer misuse laws \
                             (such as the US CFAA and the UK Computer Misuse Act) and provider terms of service.",
                        )
                        .color(w95::BLACK),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(
                            "Results are point-in-time observations from the network, not proof that a system is secure \
                             or vulnerable. The software is provided as is, without warranty. You are responsible for how \
                             you use it. UBX Cloud is not liable for misuse or for actions taken on its output.",
                        )
                        .color(w95::BLACK),
                    );
                    ui.add_space(4.0);
                    ui.checkbox(
                        &mut accepted,
                        RichText::new("I am authorized to scan the targets I will enter, and I accept these terms.").strong(),
                    );
                    let mut daily = self.settings.intel_update.policy != intel::UpdatePolicy::Manual;
                    if ui
                        .checkbox(&mut daily, "Get new threat definitions and fixes from ubxcloud.com each day")
                        .on_hover_text(
                            "Downloads two signed files when they change. Nothing about you or your scans is sent. \
                             A pack is used only if it is signed by UBX Cloud and newer than the one in use.",
                        )
                        .changed()
                    {
                        self.settings.intel_update.policy = if daily {
                            intel::UpdatePolicy::Daily
                        } else {
                            intel::UpdatePolicy::Manual
                        };
                    }
                    if self.org.is_none() {
                        ui.checkbox(
                            &mut self.settings.detect_wan_at_start,
                            "Look up my public IP address when I continue",
                        )
                        .on_hover_text(
                            "Asks ubxcloud.com and ipify.org which address this connection appears from, then \
                             the public registry (RDAP, RIPEstat) which network that address belongs to. Nothing else is sent.",
                        );
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("© 2026 UBX Cloud  ·  ubxcloud.com  ·  support@ubxcares.com")
                            .small()
                            .color(w95::DARK),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if w95::button_sized(ui, "Exit", true, egui::vec2(110.0, 30.0), false).clicked() {
                            exit = true;
                        }
                        let r = w95::button_sized(ui, "Continue", accepted, egui::vec2(120.0, 30.0), true);
                        if r.clicked() || (accepted && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                            go = true;
                        }
                    });
                });
            });
        self.splash = Some(accepted);
        if go && accepted {
            self.splash = None;
            if self.screenshot.is_none() {
                if self.settings.terms_accepted_at.is_none() {
                    self.settings.terms_accepted_at = Some(chrono::Utc::now().to_rfc3339());
                }
                let _ = store::save_settings(&self.settings);
                if self.public() && self.settings.detect_wan_at_start && self.wan.is_none() {
                    self.detect_wan(ctx);
                }
                // Only after the first screen, where the daily check can be declined.
                if self.settings.intel_update.due(chrono::Utc::now(), true) {
                    self.update_intel(ctx);
                }
            }
        }
        if exit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn menu_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let running = self.running();
        let has_results = self.rb.job.is_some();
        egui::menu::bar(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.add_enabled(has_results, egui::Button::new("Export report (ZIP)")).clicked() {
                    self.export();
                    ui.close_menu();
                }
                if ui.button("Open exports folder").clicked() {
                    open_path(&store::export_dir());
                    ui.close_menu();
                }
                ui.separator();
                if ui.button("Settings...").clicked() {
                    self.show_settings = true;
                    ui.close_menu();
                }
                if !self.public() && ui.button("Authorized scope...").clicked() {
                    self.show_auth_editor = true;
                    ui.close_menu();
                }
                ui.separator();
                if ui.button("Exit").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            ui.menu_button("Scan", |ui| {
                if ui.add_enabled(!running, egui::Button::new("Start")).clicked() {
                    self.try_start(ctx);
                    ui.close_menu();
                }
                let paused = self.control.as_ref().map(|c| c.is_paused()).unwrap_or(false);
                if ui
                    .add_enabled(running, egui::Button::new(if paused { "Resume" } else { "Pause" }))
                    .clicked()
                {
                    if let Some(c) = &self.control {
                        if paused {
                            c.resume()
                        } else {
                            c.pause()
                        }
                    }
                    ui.close_menu();
                }
                if ui.add_enabled(running, egui::Button::new("Stop")).clicked() {
                    if let Some(c) = &self.control {
                        c.stop();
                    }
                    ui.close_menu();
                }
                ui.separator();
                if ui
                    .add_enabled(!running, egui::Button::new("Self-test (lab on 127.0.0.1)"))
                    .on_hover_text("Scans synthetic services on this PC only")
                    .clicked()
                {
                    self.start_lab(ctx);
                    ui.close_menu();
                }
                ui.checkbox(&mut self.advanced, "Advanced options");
            });
            ui.menu_button("Intel", |ui| {
                if ui.add_enabled(!self.intel_busy, egui::Button::new("Update now")).clicked() {
                    self.intel_manual = true;
                    self.update_intel(ctx);
                    ui.close_menu();
                }
                if ui.button("Update settings...").clicked() {
                    self.show_settings = true;
                    ui.close_menu();
                }
                ui.separator();
                ui.label(RichText::new(format!("Definitions {}", self.intel_status.pack_version)).small());
                ui.label(RichText::new(format!("Mitigations {}", self.intel_status.mitigations.pack_version)).small());
                for r in self.intel.rules_in(Tier::Hot) {
                    ui.label(
                        RichText::new(format!("HOT  {} ({})", r.name, r.cves.join(", ")))
                            .small()
                            .color(w95::RED),
                    );
                }
            });
            ui.menu_button("Help", |ui| {
                if ui.button("About ContraScan").clicked() {
                    self.show_about = true;
                    ui.close_menu();
                }
                if ui.button("Terms of use").clicked() {
                    self.splash = Some(true);
                    ui.close_menu();
                }
                if ui.button("ubxcloud.com").clicked() {
                    ctx.open_url(egui::OpenUrl::new_tab(self.intel.cta.url.clone()));
                    ui.close_menu();
                }
            });
        });
    }

    /// Org edition: the profile's network presets, a custom ASN, or one /24.
    fn org_scope(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Network presets come from a profile file on this PC, never from the program:
        // say so, and say where the file is, so nobody takes them for built-in defaults.
        let org_line = format!("{} profile: network presets come from a file on this PC", self.org_name());
        let org_hover = format!(
            "{}\nRemove or rename that file and ContraScan starts as the public edition, with no preset networks.",
            self.org_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default()
        );
        ui.add(egui::Label::new(RichText::new(org_line).small().color(w95::NOTE)).truncate())
            .on_hover_text(org_hover);
        w95::group(ui, "What do you want to scan?", |ui| {
            egui::Grid::new("scope_choice").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                ui.radio_value(&mut self.mode, ScanMode::Asn, RichText::new("Entire ASN").strong());
                ui.horizontal(|ui| {
                    let before = self.preset;
                    let count = self.org.as_ref().map(|o| o.presets.len()).unwrap_or(0);
                    egui::ComboBox::from_id_salt("preset")
                        .width(230.0)
                        .selected_text(self.preset_label(self.preset))
                        .show_ui(ui, |ui| {
                            for p in (0..count).map(Some).chain([None]) {
                                let label = self.preset_label(p);
                                ui.selectable_value(&mut self.preset, p, label);
                            }
                        });
                    if self.preset != before {
                        self.mode = ScanMode::Asn;
                        let chosen = self.preset.and_then(|i| self.org.as_ref().and_then(|o| o.presets.get(i)).cloned());
                        if let Some(p) = chosen {
                            self.asn_input = if p.asn != 0 { format!("AS{}", p.asn) } else { String::new() };
                            self.use_snapshot(Some(p.snapshot()));
                        } else {
                            self.asn_snapshot = None;
                            self.prefix_selected.clear();
                            self.targets.clear();
                            self.asn_status = "Enter an ASN and press Look up.".into();
                        }
                    }
                });
                ui.end_row();
                if self.preset.is_none() && self.mode == ScanMode::Asn {
                    ui.label("");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.asn_input)
                                .desired_width(110.0)
                                .hint_text("AS64500"),
                        );
                        if w95::button(ui, if self.asn_busy { "Looking up..." } else { "Look up" }, !self.asn_busy).clicked() {
                            self.lookup_asn(ctx);
                        }
                    });
                    ui.end_row();
                }
                ui.radio_value(&mut self.mode, ScanMode::Single, "Single /24");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.single_net)
                        .desired_width(230.0)
                        .hint_text("198.51.100.0/24 or any IP in it"),
                );
                if r.gained_focus() || r.changed() {
                    self.mode = ScanMode::Single;
                }
                ui.end_row();
            });
            let targets = self.effective_targets();
            let parsed = self.parsed_targets();
            match (&parsed, self.mode) {
                (Ok(t), ScanMode::Asn) => {
                    let n = self.asn_snapshot.as_ref().map(|s| s.prefixes.len()).unwrap_or(0);
                    let src = self
                        .asn_snapshot
                        .as_ref()
                        .map(|s| if s.bundled { "saved snapshot" } else { "live from RIPEstat" })
                        .unwrap_or("custom list");
                    ui.label(
                        RichText::new(format!("{n} prefixes · {} addresses · {src}", t.len()))
                            .small()
                            .color(w95::DARK),
                    )
                    .on_hover_text(&self.asn_status);
                }
                (Ok(t), ScanMode::Single) => {
                    ui.label(
                        RichText::new(format!("{} · {} addresses", targets, t.len()))
                            .small()
                            .color(w95::DARK),
                    );
                }
                (Err(e), _) if !targets.trim().is_empty() => {
                    ui.label(RichText::new(e.to_string()).small().color(w95::RED));
                }
                _ => {
                    ui.label(RichText::new(&self.asn_status).small().color(w95::DARK));
                }
            }
            ui.separator();
            let pname = profile(&self.port_profile)
                .map(|p| format!("{} ({})", p.name, p.ports.len()))
                .unwrap_or_else(|| format!("Custom ({})", parse_ports(&self.ports_text).map(|p| p.len()).unwrap_or(0)));
            ui.label(format!("Ports: {pname}     Speed: {}", self.settings.speed.label()));
            if let Ok(t) = &parsed {
                let auth = self.authorization();
                let ok = auth.check(t).is_ok();
                ui.label(
                    RichText::new(if ok {
                        format!("Authorized scope: covered ✔  ({} ranges on file)", auth.ranges.len())
                    } else {
                        "Authorized scope: not covered yet (you will be asked to confirm)".to_string()
                    })
                    .small()
                    .color(if ok { w95::NAVY } else { w95::RED }),
                );
            }
        });
    }

    fn left_panel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let running = self.running();
        if self.public() {
            self.public_scope(ui, ctx);
        } else {
            self.org_scope(ui, ctx);
        }
        ui.add_space(6.0);
        if self.tickets_available()
            && ui
                .checkbox(
                    &mut self.settings.ticketing_enabled,
                    "Create helpdesk tickets  (internal, optional)",
                )
                .changed()
        {
            let _ = store::save_settings(&self.settings);
        }
        // Public edition: Scan stays off until the targets parse and the box is ticked.
        let can_scan = !self.public()
            || self
                .parsed_targets()
                .map(|t| self.authorization().check(&t).is_ok())
                .unwrap_or(false);
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 12.0) / 2.0;
            if running {
                if w95::button_sized(ui, "Stop", true, egui::vec2(w, 38.0), true).clicked() {
                    if let Some(c) = &self.control {
                        c.stop();
                    }
                }
            } else if w95::button_sized(ui, "Scan", can_scan, egui::vec2(w, 38.0), true).clicked() {
                self.try_start(ctx);
            }
            let label = if self.advanced { "<< Advanced" } else { "Advanced >>" };
            if w95::button_sized(ui, label, true, egui::vec2(w, 38.0), false).clicked() {
                self.advanced = !self.advanced;
            }
        });
        ui.add_space(6.0);
        if self.advanced {
            self.advanced_options(ui, ctx);
            ui.add_space(6.0);
        }
        self.progress_box(ui);
        ui.add_space(6.0);
        self.cta_box(ui, ctx);
    }

    /// Public edition: this connection's address, its registered block, a saved
    /// network or typed addresses, and one tick to approve.
    fn public_scope(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let choice_before = self.choice;
        let offer = self.wan.as_ref().map(wan::offer_range).unwrap_or(RangeOffer::Unknown);
        w95::group(ui, "What do you want to scan?", |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(self.wan.is_some(), |ui| {
                    ui.radio_value(&mut self.choice, Choice::MyIp, RichText::new("My public IP").strong());
                });
                let shown = match (&self.wan, self.wan_busy) {
                    (Some(w), _) => w.ip.to_string(),
                    (None, true) => "detecting...".into(),
                    (None, false) => "not detected".into(),
                };
                ui.label(RichText::new(shown).monospace().strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let label = match (self.wan_busy, self.wan.is_some()) {
                        (true, _) => "Detecting...",
                        (false, true) => "Detect again",
                        (false, false) => "Detect",
                    };
                    if w95::button(ui, label, !self.wan_busy)
                        .on_hover_text(
                            "Asks ubxcloud.com and ipify.org which address this connection appears from, \
                             then the public registry which network it belongs to. Nothing else is sent.",
                        )
                        .clicked()
                    {
                        self.detect_wan(ctx);
                    }
                });
            });
            if let Some(w) = &self.wan {
                let mut line = w.network_label();
                if !line.is_empty() {
                    line.push_str(" · ");
                }
                line.push_str(&format!("confirmed by {}", w.sources.join(" and ")));
                let r = ui.label(RichText::new(line).small().color(w95::NOTE));
                if !w.notes.is_empty() {
                    r.on_hover_text(w.notes.join("\n"));
                }
            }
            if let Some(e) = &self.wan_error {
                ui.add(egui::Label::new(RichText::new(format!("Could not detect: {e}")).small().color(w95::RED)).wrap());
            }
            match &offer {
                RangeOffer::Offer { range, addresses, name } => {
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut self.choice, Choice::MyRange, "My network block");
                        ui.label(RichText::new(range.to_string()).monospace());
                    });
                    ui.label(
                        RichText::new(format!(
                            "{addresses} addresses, registered to {name}. Choose this only if the block is yours."
                        ))
                        .small()
                        .color(w95::NOTE),
                    );
                }
                RangeOffer::TooLarge { addresses, name } => {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "Your address sits in a block of {addresses} addresses registered to {name}. \
                                 That is your provider's network, not yours, so it is not offered."
                            ))
                            .small()
                            .color(w95::NOTE),
                        )
                        .wrap(),
                    );
                }
                RangeOffer::Unknown => {}
            }
            match lan::offer(&self.lan) {
                LanOffer::Offer(n) => {
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut self.choice, Choice::MyLan, "My local network");
                        ui.label(RichText::new(n.range.to_string()).monospace());
                    });
                    ui.label(
                        RichText::new(format!(
                            "{} addresses, this PC is {} on {}. Choose this only if the network is yours.",
                            n.range.len(),
                            n.ip,
                            n.interface
                        ))
                        .small()
                        .color(w95::NOTE),
                    );
                }
                LanOffer::TooLarge(n) => {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "This PC is on {}, a local network of {} addresses. That is too large to scan as \
                                 one block: type the part you want under Other addresses.",
                                n.range,
                                n.range.len()
                            ))
                            .small()
                            .color(w95::NOTE),
                        )
                        .wrap(),
                    );
                }
                LanOffer::None => {}
            }
            let saved = self.settings.my_networks.clone();
            for (i, n) in saved.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.radio_value(&mut self.choice, Choice::Saved(i), &n.name);
                    ui.label(RichText::new(&n.targets).monospace().small());
                });
            }
            ui.horizontal(|ui| {
                ui.radio_value(&mut self.choice, Choice::Other, "Other addresses");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.other_targets)
                        .desired_width(f32::INFINITY)
                        .hint_text("IP, CIDR or range"),
                );
                if r.gained_focus() || r.changed() {
                    self.choice = Choice::Other;
                }
            });
            self.choice_changed(choice_before);

            let targets = self.effective_targets();
            let parsed = self.parsed_targets();
            match &parsed {
                Ok(t) => {
                    let v = wan::vantage(self.wan.as_ref(), t);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{} {}", t.len(), if t.len() == 1 { "address" } else { "addresses" }))
                                .small()
                                .color(w95::NOTE),
                        );
                        match v {
                            Vantage::Inside => {
                                ui.label(RichText::new("·  inside view").small().strong().color(w95::ORANGE));
                            }
                            Vantage::Outside => {
                                ui.label(RichText::new("·  outside view ✔").small().strong().color(w95::GREEN))
                                    .on_hover_text("This connection is not one of the targets: you see what the internet sees.");
                            }
                            Vantage::Local => {
                                ui.label(RichText::new("·  local network view").small().strong().color(w95::NOTE))
                                    .on_hover_text(
                                        "Shows what devices on this network expose to each other. It is not what the \
                                         internet sees: scan your public IP for that.",
                                    );
                            }
                            Vantage::Unknown => {}
                        }
                    });
                    if v == Vantage::Inside {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "You are behind this address, and routers answer their own address differently from \
                                     inside. For what the internet sees, save this network and scan it from another \
                                     connection, such as a phone hotspot.",
                                )
                                .small()
                                .color(w95::NOTE),
                            )
                            .wrap(),
                        );
                    }
                }
                Err(ScopeError::TooLarge { count, limit }) => {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "That is {count} addresses. This edition scans up to {limit} per run: split the range."
                            ))
                            .small()
                            .color(w95::RED),
                        )
                        .wrap(),
                    );
                }
                Err(e) if !targets.trim().is_empty() => {
                    ui.add(egui::Label::new(RichText::new(e.to_string()).small().color(w95::RED)).wrap());
                }
                Err(_) => {
                    ui.label(RichText::new("Choose what to scan.").small().color(w95::NOTE));
                }
            }
            ui.separator();
            let key = targets.trim().to_string();
            let mut ticked = !key.is_empty() && self.attested_for.as_deref() == Some(key.as_str());
            if ui
                .add_enabled(
                    parsed.is_ok(),
                    egui::Checkbox::new(
                        &mut ticked,
                        RichText::new("These addresses are mine, or I have written permission to scan them.").strong(),
                    ),
                )
                .on_hover_text("Recorded in the report. The tick clears when the targets change.")
                .changed()
            {
                self.attested_for = ticked.then_some(key);
            }
            let pname = profile(&self.port_profile)
                .map(|p| format!("{} ({})", p.name, p.ports.len()))
                .unwrap_or_else(|| format!("Custom ({})", parse_ports(&self.ports_text).map(|p| p.len()).unwrap_or(0)));
            ui.label(
                RichText::new(format!("Ports: {pname}     Speed: {}", self.settings.speed.label()))
                    .small()
                    .color(w95::NOTE),
            );
        });
    }

    /// Public edition extras under Advanced: saved networks and local history.
    fn public_advanced(&mut self, ui: &mut egui::Ui) {
        let mut dirty = false;
        ui.separator();
        ui.label(RichText::new("Saved networks").strong());
        ui.add(
            egui::Label::new(
                RichText::new("Save a network by name, then scan it from another connection for a true outside view.")
                    .small()
                    .color(w95::NOTE),
            )
            .wrap(),
        );
        let mut remove = None;
        for (i, n) in self.settings.my_networks.iter().enumerate() {
            ui.horizontal(|ui| {
                if w95::button(ui, "Remove", true).clicked() {
                    remove = Some(i);
                }
                ui.label(format!("{}:", n.name));
                ui.label(RichText::new(&n.targets).monospace());
            });
        }
        if let Some(i) = remove {
            self.settings.my_networks.remove(i);
            if matches!(self.choice, Choice::Saved(_)) {
                self.choice = Choice::Other;
            }
            dirty = true;
        }
        let current = self.effective_targets();
        let can_save = !matches!(self.choice, Choice::Saved(_))
            && self.settings.my_networks.len() < 12
            && !self.save_name.trim().is_empty()
            && TargetSet::parse(&current, "", self.max_addresses()).is_ok();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.save_name)
                    .desired_width(150.0)
                    .hint_text("name, e.g. Office"),
            );
            if w95::button(ui, "Save current target", can_save).clicked() {
                self.settings.my_networks.push(store::SavedNetwork {
                    name: self.save_name.trim().chars().take(40).collect(),
                    targets: current.trim().to_string(),
                    saved_at: chrono::Utc::now().to_rfc3339(),
                });
                self.save_name.clear();
                dirty = true;
            }
        });
        ui.separator();
        dirty |= ui
            .checkbox(
                &mut self.settings.keep_history,
                "Keep the last result for each target on this PC, to show what changed",
            )
            .changed();
        dirty |= ui
            .checkbox(&mut self.settings.detect_wan_at_start, "Look up my public IP address at start")
            .changed();
        if dirty {
            let _ = store::save_settings(&self.settings);
        }
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        if !self.show_about {
            return;
        }
        let mut open = true;
        let mut terms = false;
        let trio = self.art(ctx, Art::Trio);
        let edition = match &self.org {
            Some(o) => format!("{} profile", o.name),
            None => "Public edition".to_string(),
        };
        let profile_path = self.org_path.as_ref().map(|p| p.display().to_string());
        let license = env!("CARGO_PKG_LICENSE");
        egui::Window::new(w95::title("About ContraScan"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size([470.0, 0.0])
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new(&trio).fit_to_exact_size(egui::vec2(99.0, 80.0)));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(format!("UBX ContraScan {ENGINE_VERSION}")).strong().size(17.0));
                        ui.label(edition);
                        if let Some(p) = &profile_path {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("Profile file: {p}. Without it this is the public edition."))
                                        .small()
                                        .color(w95::NOTE),
                                )
                                .wrap(),
                            );
                        }
                        ui.add(
                            egui::Label::new(
                                "Shows what a network exposes to the internet, and which of it attackers are using right now.",
                            )
                            .wrap(),
                        );
                    });
                });
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "Definitions {} · CISA KEV {} · {}",
                        self.intel_status.pack_version,
                        self.intel_status.kev_catalog_version.as_deref().unwrap_or("-"),
                        self.intel_status.source
                    ))
                    .small(),
                );
                ui.label(
                    RichText::new(format!(
                        "Mitigations {} · {}",
                        self.intel_status.mitigations.pack_version, self.intel_status.mitigations.source
                    ))
                    .small(),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "TCP connect discovery and read-only identification (GET and HEAD). It never sends exploit traffic \
                             and never changes a target.",
                        )
                        .small(),
                    )
                    .wrap(),
                );
                ui.horizontal(|ui| {
                    ui.label(RichText::new("© 2026 UBX Cloud").small());
                    if license.contains("Source-Available") {
                        ui.label(RichText::new("·  Source available, free to use").small());
                    } else if !license.starts_with("LicenseRef") {
                        ui.label(RichText::new(format!("·  {license} license")).small());
                    }
                    ui.hyperlink_to(RichText::new("ubxcloud.com").small(), &self.intel.cta.url);
                });
                ui.add_space(10.0);
                ui.label(
                    RichText::new("With thanks to friends of UBX, including Mike Blackston, Hew Majzlik and Mike Zayti.")
                        .small()
                        .italics()
                        .color(Color32::from_rgb(112, 112, 112)),
                );
                ui.add_space(8.0);
                if w95::button(ui, "Terms of use...", true).clicked() {
                    terms = true;
                }
            });
        if terms {
            self.splash = Some(true);
            open = false;
        }
        self.show_about = open;
    }

    /// The report as a short list of actions, ready to paste into a ticket or an email.
    fn fixplan_window(&mut self, ctx: &egui::Context) {
        let Some(text) = self.fixplan.clone() else { return };
        let mut open = true;
        let mut copied = false;
        egui::Window::new(w95::title("Fix plan"))
            .open(&mut open)
            .default_size([760.0, 540.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("One entry per action, most urgent first. Also saved as fix-plan.md in every export.");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if w95::button(ui, "Copy", true).clicked() {
                            ctx.copy_text(text.clone());
                            copied = true;
                        }
                    });
                });
                w95::sunken(ui, Color32::WHITE, |ui| {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut text.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                    });
                });
            });
        if copied {
            self.set_status("Fix plan copied to the clipboard.", false);
        }
        if !open {
            self.fixplan = None;
        }
    }

    fn changes_window(&mut self, ctx: &egui::Context) {
        if !self.show_changes {
            return;
        }
        let Some(d) = &self.changes else {
            self.show_changes = false;
            return;
        };
        let text = contrascan_core::diff::diff_text(d);
        let mut open = true;
        egui::Window::new(w95::title("What changed"))
            .open(&mut open)
            .default_size([700.0, 460.0])
            .show(ctx, |ui| {
                ui.add(
                    egui::Label::new(
                        "Compared with the last scan of the same addresses kept on this PC. A service that stopped \
                         answering may be filtered, moved or closed: confirm on the host before calling it fixed.",
                    )
                    .wrap(),
                );
                w95::sunken(ui, Color32::WHITE, |ui| {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut text.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                    });
                });
            });
        self.show_changes = open;
    }

    fn advanced_options(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        w95::group(ui, "Ports", |ui| {
            let before = self.port_profile.clone();
            for p in PROFILES {
                ui.radio_value(
                    &mut self.port_profile,
                    p.id.to_string(),
                    format!("{} ({} ports)", p.name, p.ports.len()),
                );
            }
            ui.radio_value(&mut self.port_profile, "custom".to_string(), "Custom");
            if self.port_profile != before {
                self.apply_profile();
            }
            if ui
                .add(
                    egui::TextEdit::multiline(&mut self.ports_text)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                )
                .changed()
            {
                let matches = profile(&self.port_profile)
                    .map(|p| parse_ports(&self.ports_text).map(|v| v == p.ports).unwrap_or(false))
                    .unwrap_or(false);
                if !matches {
                    self.port_profile = "custom".into();
                }
            }
            if let Err(e) = parse_ports(&self.ports_text) {
                ui.label(RichText::new(e.to_string()).small().color(w95::RED));
            }
        });
        ui.add_space(6.0);
        w95::group(ui, "Speed", |ui| {
            ui.horizontal(|ui| {
                ui.radio_value(&mut self.settings.speed, SpeedProfile::Fast, SpeedProfile::Fast.label());
                ui.radio_value(&mut self.settings.speed, SpeedProfile::Polite, SpeedProfile::Polite.label());
            });
            let s = self.settings.speed.settings();
            ui.label(
                RichText::new(format!(
                    "{} in flight · {} per host · {} conn/s · {} ms connect timeout",
                    s.concurrency, s.per_host_concurrency, s.rate_limit_pps, s.connect_timeout_ms
                ))
                .small()
                .color(w95::DARK),
            );
        });
        ui.add_space(6.0);
        w95::group(ui, "Scope and exclusions", |ui| {
            if !self.public() && self.mode == ScanMode::Asn {
                let mut changed = false;
                if let Some(s) = self.asn_snapshot.clone() {
                    ui.label(RichText::new("Announced prefixes (candidates; authorization is separate):").small());
                    ui.horizontal_wrapped(|ui| {
                        for (i, p) in s.prefixes.iter().enumerate() {
                            if let Some(sel) = self.prefix_selected.get_mut(i) {
                                changed |= ui.checkbox(sel, RichText::new(p).monospace()).changed();
                            }
                        }
                    });
                    if self.preset.is_some()
                        && s.asn != 0
                        && w95::button(
                            ui,
                            if self.asn_busy { "Looking up..." } else { "Refresh from RIPEstat" },
                            !self.asn_busy,
                        )
                        .clicked()
                    {
                        self.lookup_asn(ctx);
                    }
                }
                if changed {
                    self.sync_targets_from_prefixes();
                }
                ui.label("Targets sent to the scanner (IP, CIDR or range):");
                ui.add(
                    egui::TextEdit::multiline(&mut self.targets)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            }
            egui::Grid::new("adv_scope").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                ui.label("Exclude:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.exclusions)
                        .desired_width(f32::INFINITY)
                        .hint_text("e.g. 198.51.100.1, 198.51.100.254"),
                );
                ui.end_row();
                ui.label("Label:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.label)
                        .desired_width(f32::INFINITY)
                        .hint_text("customer / ticket reference"),
                );
                ui.end_row();
            });
            if self.public() {
                self.public_advanced(ui);
            } else {
                ui.horizontal(|ui| {
                    if w95::button(ui, "Authorized scope...", true).clicked() {
                        self.show_auth_editor = true;
                    }
                    ui.checkbox(&mut self.settings.allow_non_public, "Allow private / loopback targets");
                });
                ui.label(
                    RichText::new("Targets outside the authorized scope are refused before any probe is sent.")
                        .small()
                        .color(w95::DARK),
                );
            }
            if self.tickets_on() {
                ui.horizontal(|ui| {
                    ui.label("Ticket department:");
                    let depts = self.settings.departments.clone();
                    egui::ComboBox::from_id_salt("dept")
                        .width(200.0)
                        .selected_text(&self.department.1)
                        .show_ui(ui, |ui| {
                            if depts.is_empty() {
                                ui.label("Load departments in Settings");
                            }
                            for (id, name) in depts {
                                if ui.selectable_label(self.department.0 == id, &name).clicked() {
                                    self.department = (id, name);
                                }
                            }
                        });
                });
            }
        });
    }

    fn progress_box(&mut self, ui: &mut egui::Ui) {
        w95::group(ui, "Progress", |ui| {
            let p = self.rb.progress.clone();
            // Nothing has run yet: an empty bar with no number. A full "100%" bar before the first
            // scan would be a counter that measured nothing.
            let (fraction, text, fill) = match self.rb.state {
                // The bar's own background colour, so not even the rounded end cap shows.
                None => (0.0, String::new(), ui.visuals().extreme_bg_color),
                Some(_) => (p.percent() / 100.0, format!("{:.0}%", p.percent()), w95::NAVY),
            };
            ui.add(
                egui::ProgressBar::new(fraction)
                    .desired_width(ui.available_width())
                    .fill(fill)
                    .text(RichText::new(text).color(Color32::WHITE)),
            );
            match self.rb.state {
                None => {
                    ui.label(
                        RichText::new("Ready. Press Scan, or Scan > Self-test for a safe local demo.")
                            .small()
                            .color(w95::DARK),
                    );
                }
                Some(st) => {
                    let services = self.rb.services.len();
                    if st.is_terminal() {
                        ui.label(format!(
                            "{} in {:.0}s · {} probes · {} open services",
                            st.label(),
                            p.elapsed_ms as f64 / 1000.0,
                            p.completed,
                            services
                        ));
                    } else {
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "{} · {}/{} probes · {:.0} conn/s",
                                st.label(),
                                p.completed,
                                p.total,
                                p.rate_pps
                            ));
                            let paused = self.control.as_ref().map(|c| c.is_paused()).unwrap_or(false);
                            if w95::button(ui, if paused { "Resume" } else { "Pause" }, true).clicked() {
                                if let Some(c) = &self.control {
                                    if paused {
                                        c.resume()
                                    } else {
                                        c.pause()
                                    }
                                }
                            }
                        });
                    }
                    if let Some(s) = &self.rb.summary {
                        let c = &s.coverage;
                        ui.label(
                            RichText::new(if c.discovery_complete {
                                format!("Coverage: complete ({} gap notes, see Coverage)", c.gaps.len())
                            } else {
                                "Coverage: INCOMPLETE (see Coverage)".to_string()
                            })
                            .small()
                            .color(if c.discovery_complete { w95::DARK } else { w95::RED }),
                        );
                    }
                }
            }
        });
    }

    fn tab_rows(&self, tab: Tab) -> Vec<Assessment> {
        let actionable = |a: &&Assessment| {
            matches!(
                a.outcome,
                Outcome::VerifiedFinding | Outcome::PotentiallyAffected | Outcome::ExposedService
            )
        };
        let tier = |a: &Assessment| a.intel.as_ref().map(|i| i.tier);
        // A row the operator confirmed fixed on the host leaves its tier tab for its own.
        // It stays under All, with the scan result unchanged.
        let open = |a: &Assessment| !self.rb.confirmed_fixed(a);
        let mut rows: Vec<Assessment> = self
            .rb
            .assessments
            .iter()
            .filter(|a| match tab {
                Tab::Hot => actionable(a) && tier(a) == Some(Tier::Hot) && open(a),
                Tab::Exploited => actionable(a) && tier(a) == Some(Tier::Exploited) && open(a),
                Tab::Previous => actionable(a) && tier(a) == Some(Tier::PreviouslyExploited) && open(a),
                Tab::Risky => actionable(a) && tier(a) == Some(Tier::Risky) && open(a),
                Tab::Confirmed => actionable(a) && !open(a),
                Tab::All => self.show_info || actionable(a),
                _ => false,
            })
            .cloned()
            .collect();
        rows.sort_by_key(|a| (priority(a), a.severity, a.ip, a.port));
        rows
    }

    fn results(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.hot_banner(ui);
        if let Some((headline, worse, any)) = self.changes.as_ref().map(|d| {
            (
                d.headline(),
                !d.new_findings.is_empty() || !d.new_services.is_empty(),
                !d.is_empty(),
            )
        }) {
            ui.horizontal(|ui| {
                ui.label(RichText::new(headline).strong().color(if worse { w95::RED } else { w95::NAVY }));
                if any && w95::button(ui, "What changed...", true).clicked() {
                    self.show_changes = true;
                }
            });
        }
        let mut tabs: Vec<(Tab, String, Color32)> = vec![
            (Tab::Hot, format!("Hot now ({})", self.tab_rows(Tab::Hot).len()), w95::RED),
            (
                Tab::Exploited,
                format!("Exploited ({})", self.tab_rows(Tab::Exploited).len()),
                w95::BLACK,
            ),
            (
                Tab::Previous,
                format!("Prev. exploited ({})", self.tab_rows(Tab::Previous).len()),
                w95::BLACK,
            ),
            (Tab::Risky, format!("Still risky ({})", self.tab_rows(Tab::Risky).len()), w95::BLACK),
        ];
        let confirmed = self.tab_rows(Tab::Confirmed).len();
        if confirmed > 0 || self.tab == Tab::Confirmed {
            tabs.push((Tab::Confirmed, format!("Confirmed fixed ({confirmed})"), w95::GREEN));
        }
        tabs.push((Tab::All, format!("All ({})", self.tab_rows(Tab::All).len()), w95::BLACK));
        if self.advanced {
            tabs.push((Tab::Services, format!("Services ({})", self.rb.services.len()), w95::BLACK));
            tabs.push((Tab::Coverage, "Coverage".into(), w95::BLACK));
            tabs.push((Tab::Log, format!("Log ({})", self.rb.log.len()), w95::BLACK));
        } else if matches!(self.tab, Tab::Services | Tab::Coverage | Tab::Log) {
            self.tab = Tab::All;
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            for (t, label, color) in tabs {
                if w95::tab(ui, &label, self.tab == t, color).clicked() {
                    self.tab = t;
                    self.selected = None;
                }
            }
        });
        let footer_h = 64.0;
        w95::sunken(ui, Color32::WHITE, |ui| {
            ui.set_min_size(egui::vec2(ui.available_width(), (ui.available_height() - footer_h).max(160.0)));
            ui.set_max_height((ui.available_height() - footer_h).max(160.0));
            match self.tab {
                Tab::Services => self.services_tab(ui),
                Tab::Coverage => self.coverage_tab(ui),
                Tab::Log => {
                    egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                        for l in &self.rb.log {
                            ui.label(RichText::new(l).monospace().small());
                        }
                    });
                }
                t => self.findings_table(ui, ctx, t),
            }
        });
        ui.label(
            RichText::new(if self.tab == Tab::Confirmed {
                "Your statements, not scan results. Each lapses when a new CVE is listed for the check or the service reports a different version."
            } else {
                "HOT means the attack precondition is exposed. Patch level can't be seen from the network: check on the host, then open Details to mark it confirmed fixed."
            })
            .small()
            .color(w95::DARK),
        );
        let sel = self
            .selected
            .clone()
            .and_then(|k| self.rb.assessments.iter().find(|a| a.key() == k).cloned());
        ui.horizontal(|ui| {
            if w95::button_sized(ui, "Details...", sel.is_some(), egui::vec2(120.0, 28.0), false).clicked() {
                self.show_details = !self.show_details;
            }
            if w95::button_sized(ui, "Fix plan...", self.rb.job.is_some(), egui::vec2(120.0, 28.0), false)
                .on_hover_text("One entry per action, most urgent first. Ready to paste into a ticket or an email.")
                .clicked()
            {
                self.fixplan = self.rb.report().map(|r| contrascan_core::fixplan::fix_plan_markdown(&r));
            }
            if w95::button_sized(ui, "Export report", self.rb.job.is_some(), egui::vec2(140.0, 28.0), false).clicked() {
                self.export();
            }
            if self.tickets_on() {
                let can = sel
                    .as_ref()
                    .map(|a| {
                        let k = ticketing::dedup_key(a);
                        ticketing::is_ticketable(a)
                            && !self.deliveries.contains_key(&k)
                            && !self.pending.contains(&k)
                            && !self.rb.confirmed_fixed(a)
                    })
                    .unwrap_or(false);
                if w95::button_sized(ui, "Create ticket", can, egui::vec2(140.0, 28.0), false).clicked() {
                    if let Some(a) = sel.clone() {
                        self.create_ticket(ctx, a);
                    }
                }
            }
            if self.tab == Tab::All {
                ui.checkbox(&mut self.show_info, "Include no-finding / inconclusive rows");
            }
        });
        if self.show_details {
            if let Some(a) = sel {
                self.details_window(ctx, a);
            } else {
                self.show_details = false;
            }
        }
    }

    fn hot_banner(&self, ui: &mut egui::Ui) {
        let hot = self.tab_rows(Tab::Hot);
        if hot.is_empty() {
            return;
        }
        let hosts: HashSet<std::net::IpAddr> = hot.iter().map(|a| a.ip).collect();
        let mut cves: Vec<String> = hot.iter().flat_map(|a| a.cves.clone()).collect();
        cves.sort();
        cves.dedup();
        egui::Frame::none()
            .fill(Color32::from_rgb(255, 255, 225))
            .stroke(egui::Stroke::new(1.0_f32, w95::BLACK))
            .inner_margin(egui::Margin::same(8.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::hover());
                    ui.painter()
                        .circle(r.center(), 16.0, w95::RED, egui::Stroke::new(1.0_f32, w95::BLACK));
                    ui.painter().text(
                        r.center(),
                        egui::Align2::CENTER_CENTER,
                        "!",
                        egui::FontId::proportional(22.0),
                        Color32::WHITE,
                    );
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "HOT THIS WEEK: {} {} flaws attackers are using now",
                                hosts.len(),
                                if hosts.len() == 1 { "host matches" } else { "hosts match" }
                            ))
                            .strong()
                            .size(15.0)
                            .color(w95::RED),
                        );
                        ui.label(RichText::new(cves.join(" · ")).small().color(w95::BLACK));
                    });
                });
            });
        ui.add_space(6.0);
    }

    fn findings_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, tab: Tab) {
        let rows = self.tab_rows(tab);
        if rows.is_empty() {
            let msg = match (self.rb.job.is_some(), tab) {
                (false, _) => "No scan yet. Choose what to scan on the left and press Scan.",
                (true, Tab::Hot) => "Nothing matches this week's hot list. Check the other tabs; a quiet result is not proof of safety.",
                (true, Tab::Confirmed) => "Nothing is marked confirmed fixed. Open Details on a finding after you checked the host.",
                (true, _) => "Nothing in this group.",
            };
            ui.label(RichText::new(msg).color(w95::DARK));
            return;
        }
        let tickets = self.tickets_on();
        let adv = self.advanced;
        let h = ui.available_height();
        let mut clicked: Option<(String, std::net::IpAddr, u16)> = None;
        let mut ticket_req: Option<Assessment> = None;
        let mut open_details = false;
        ui.push_id(("findings", tab as u8), |ui| {
            let mut tb = TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .max_scroll_height(h)
                .min_scrolled_height(h)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::exact(96.0))
                .column(Column::initial(150.0).at_least(110.0));
            if adv {
                tb = tb.column(Column::initial(130.0).at_least(90.0));
            }
            tb = tb
                .column(Column::remainder().at_least(220.0))
                .column(Column::initial(230.0).at_least(140.0));
            if tickets {
                tb = tb.column(Column::exact(120.0));
            }
            let mut headers = vec!["Tier", "Host"];
            if adv {
                headers.push("Result");
            }
            headers.extend(["What we saw", "Do this"]);
            if tickets {
                headers.push("Helpdesk");
            }
            tb.header(24.0, |mut hr| {
                for t in headers {
                    hr.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(30.0, rows.len(), |mut row| {
                    let a = &rows[row.index()];
                    let key = a.key();
                    let sel = self.selected.as_ref() == Some(&key);
                    row.set_selected(sel);
                    let fg = if sel { Color32::WHITE } else { w95::BLACK };
                    row.col(|ui| {
                        let scan = badge(a);
                        let conf = self.rb.confirmation(a);
                        let (text, bg) = match &conf {
                            Some(c) if c.applies() => ("CONFIRMED", w95::GREEN),
                            _ => scan,
                        };
                        let kev = a
                            .intel
                            .as_ref()
                            .and_then(|i| i.kev_date_added.as_deref().map(|d| format!("CISA KEV {d}")))
                            .unwrap_or_else(|| "Not on CISA KEV".into());
                        ui.add(egui::Label::new(
                            RichText::new(format!(" {text} "))
                                .strong()
                                .color(Color32::WHITE)
                                .background_color(bg),
                        ))
                        .on_hover_text(match &conf {
                            Some(c) if c.applies() => {
                                format!("Operator statement: {}.\nThe scan still says {} ({kev}).", c.statement(), scan.0)
                            }
                            Some(c) => format!(
                                "{kev}\nA confirmation from {} no longer applies: {}.",
                                c.confirmed_at.format("%Y-%m-%d"),
                                c.lapsed.as_deref().unwrap_or_default()
                            ),
                            None => kev,
                        });
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(a.target()).monospace().color(fg));
                    });
                    if adv {
                        row.col(|ui| {
                            ui.label(RichText::new(a.outcome.label()).small().color(if sel {
                                Color32::WHITE
                            } else {
                                outcome_color(a.outcome)
                            }));
                        });
                    }
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(&a.title).color(fg)).truncate())
                            .on_hover_text(&a.evidence);
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(first_sentence(&a.remediation)).color(fg)).truncate())
                            .on_hover_text(&a.remediation);
                    });
                    if tickets {
                        row.col(|ui| self.helpdesk_cell(ui, ctx, a, &mut ticket_req));
                    }
                    let r = row.response();
                    if r.clicked() {
                        clicked = Some(key.clone());
                    }
                    if r.double_clicked() {
                        clicked = Some(key);
                        open_details = true;
                    }
                });
            });
        });
        if let Some(k) = clicked {
            self.selected = Some(k);
            if open_details {
                self.show_details = true;
            }
        }
        if let Some(a) = ticket_req {
            self.create_ticket(ctx, a);
        }
    }

    fn helpdesk_cell(&self, ui: &mut egui::Ui, ctx: &egui::Context, a: &Assessment, req: &mut Option<Assessment>) {
        if !ticketing::is_ticketable(a) {
            return;
        }
        let dk = ticketing::dedup_key(a);
        if let Some(rec) = self.deliveries.get(&dk) {
            match &rec.delivery {
                ticketing::Delivery::Freshservice { url, .. } => {
                    if ui.link(rec.short()).on_hover_text(url).clicked() {
                        ctx.open_url(egui::OpenUrl::new_tab(url));
                    }
                }
                _ => {
                    ui.label(RichText::new(rec.short()).small())
                        .on_hover_text(format!("{:?}", rec.delivery));
                }
            }
        } else if self.pending.contains(&dk) {
            ui.spinner();
            ui.label("Sending...");
        } else if self.rb.confirmed_fixed(a) {
            ui.label(RichText::new("confirmed fixed").small().color(w95::DARK));
        } else {
            let failed = self.ticket_errors.get(&dk).map(|e| !e.is_empty()).unwrap_or(false);
            let r = w95::button(ui, if failed { "Retry" } else { "Create" }, true).on_hover_text(format!(
                "Freshservice -> {} (email fallback if the API fails)",
                self.settings.ticketing.freshservice.group_name
            ));
            if r.clicked() {
                *req = Some(a.clone());
            }
        }
    }

    fn details_window(&mut self, ctx: &egui::Context, a: Assessment) {
        let mut open = true;
        let trio = self.art(ctx, Art::Trio);
        let conf = self.rb.confirmation(&a);
        let can_confirm = contrascan_core::confirm::confirmable(&a);
        let mut open_confirm = false;
        egui::Window::new(w95::title("Details"))
            .open(&mut open)
            .default_width(620.0)
            .default_height(420.0)
            .vscroll(true)
            .show(ctx, |ui| {
                let (text, bg) = match &conf {
                    Some(c) if c.applies() => ("CONFIRMED", w95::GREEN),
                    _ => badge(&a),
                };
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new(&trio).fit_to_exact_size(egui::vec2(62.0, 50.0)));
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(format!(" {text} "))
                                .strong()
                                .color(Color32::WHITE)
                                .background_color(bg),
                        );
                        ui.label(RichText::new(&a.title).strong().size(15.0).color(w95::NAVY));
                    });
                });
                if can_confirm || conf.is_some() {
                    ui.horizontal(|ui| {
                        let applies = conf.as_ref().map(|c| c.applies()).unwrap_or(false);
                        let label = if applies {
                            "Confirmation..."
                        } else {
                            "Confirm fixed on the host..."
                        };
                        if w95::button(ui, label, true).clicked() {
                            open_confirm = true;
                        }
                        ui.label(
                            RichText::new(if applies {
                                "You marked this fixed on the host."
                            } else {
                                "Already patched? Check the host, then record it here."
                            })
                            .small()
                            .color(w95::NOTE),
                        );
                    });
                    ui.add_space(2.0);
                }
                egui::Grid::new("detail_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .striped(true)
                    .show(ui, |ui| {
                        let mut line = |k: &str, v: String| {
                            ui.label(RichText::new(k).strong());
                            ui.add(egui::Label::new(v).wrap());
                            ui.end_row();
                        };
                        line("Target", a.target());
                        line(
                            "Result",
                            format!(
                                "{} · {} severity · {:?} confidence",
                                a.outcome.label(),
                                a.severity.label(),
                                a.confidence
                            ),
                        );
                        if let Some(i) = &a.intel {
                            line(
                                "Threat intel",
                                format!(
                                    "{}{}{}",
                                    i.tier.label(),
                                    i.kev_date_added.as_deref().map(|d| format!(" · CISA KEV {d}")).unwrap_or_default(),
                                    if i.ransomware_use { " · known ransomware use" } else { "" }
                                ),
                            );
                        }
                        if !a.cves.is_empty() {
                            line("CVE", a.cves.join(", "));
                        }
                        line("What we saw", a.evidence.clone());
                        line("Not established", a.limitations.clone());
                        line("Do this", a.remediation.clone());
                        match &conf {
                            Some(c) if c.applies() => line(
                                "Operator",
                                format!(
                                    "Confirmed fixed on the host by {} on {}: {}",
                                    c.confirmed_by,
                                    c.confirmed_at.format("%Y-%m-%d"),
                                    c.note
                                ),
                            ),
                            Some(c) => line(
                                "Operator",
                                format!(
                                    "A confirmation from {} no longer applies: {}.",
                                    c.confirmed_at.format("%Y-%m-%d"),
                                    c.lapsed.as_deref().unwrap_or_default()
                                ),
                            ),
                            None => {}
                        }
                        line("Check", format!("{} ({})", a.check_id, a.detector_version));
                    });
                for r in &a.references {
                    ui.hyperlink(r);
                }
            });
        if open_confirm {
            self.confirm_note.clear();
            self.confirm_dialog = Some(a.key());
        }
        if !open {
            self.show_details = false;
        }
    }

    /// Record, show or remove the operator's "checked on the host, fixed" statement for one row.
    fn confirm_window(&mut self, ctx: &egui::Context) {
        let Some(key) = self.confirm_dialog.clone() else { return };
        let Some(a) = self.rb.assessments.iter().find(|a| a.key() == key).cloned() else {
            self.confirm_dialog = None;
            return;
        };
        let existing = self.rb.confirmation(&a);
        let applies = existing.as_ref().map(|c| c.applies()).unwrap_or(false);
        let mut open = true;
        let mut confirm = false;
        let mut remove = false;
        let mut close = false;
        egui::Window::new(w95::title("Confirmed fixed on the host"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .fixed_size([540.0, 0.0])
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.add(egui::Label::new(RichText::new(&a.title).strong().color(w95::NAVY)).wrap());
                ui.label(RichText::new(format!("{}   {}", a.target(), a.cves.join(", "))).monospace().small());
                ui.add_space(6.0);
                match &existing {
                    Some(c) if applies => {
                        ui.label(format!("Confirmed by {} on {}.", c.confirmed_by, c.confirmed_at.format("%Y-%m-%d")));
                        ui.add(egui::Label::new(format!("How it was checked: {}", c.note)).wrap());
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "This is your statement, not a scan result. It stays in every report next to what the \
                                     scan saw, and lapses when a new CVE is listed for this check or the service reports a \
                                     different version.",
                                )
                                .small()
                                .color(w95::NOTE),
                            )
                            .wrap(),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if w95::button(ui, "Remove confirmation", true).clicked() {
                                remove = true;
                            }
                            if w95::button(ui, "Close", true).clicked() {
                                close = true;
                            }
                        });
                    }
                    other => {
                        if let Some(c) = other {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "The confirmation from {} no longer applies: {}.",
                                        c.confirmed_at.format("%Y-%m-%d"),
                                        c.lapsed.as_deref().unwrap_or_default()
                                    ))
                                    .color(w95::RED),
                                )
                                .wrap(),
                            );
                            ui.add_space(4.0);
                        }
                        ui.add(
                            egui::Label::new(
                                "Use this after you checked the host itself. The scan cannot see patch level from the \
                                 network, so this row keeps matching until what it sees changes.",
                            )
                            .wrap(),
                        );
                        if a.confidence == Confidence::High {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "The scan is confident about this one. Read What we saw in Details first, and \
                                         confirm only if the host shows otherwise.",
                                    )
                                    .color(w95::ORANGE),
                                )
                                .wrap(),
                            );
                        }
                        ui.add_space(6.0);
                        ui.label(RichText::new("How did you check?").strong());
                        ui.add(
                            egui::TextEdit::singleline(&mut self.confirm_note)
                                .desired_width(f32::INFINITY)
                                .char_limit(contrascan_core::confirm::NOTE_MAX)
                                .hint_text("Update or build number, ticket, who checked"),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "Recorded as {} today, and kept in every report next to what the scan saw. It lapses \
                                     when a new CVE is listed for this check or the service reports a different version.",
                                    operator()
                                ))
                                .small()
                                .color(w95::NOTE),
                            )
                            .wrap(),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            let ready = !self.confirm_note.trim().is_empty();
                            if w95::button(ui, "Mark confirmed fixed", ready).clicked() {
                                confirm = true;
                            }
                            if w95::button(ui, "Cancel", true).clicked() {
                                close = true;
                            }
                        });
                    }
                }
            });
        if confirm {
            match contrascan_core::confirm::confirm(&a, &self.rb.services, &operator(), &self.confirm_note, chrono::Utc::now()) {
                Ok(c) => {
                    self.rb.confirmations.retain(|x| !x.is_about(&a));
                    self.rb.confirmations.push(c.clone());
                    // The built-in lab runs on throwaway local ports: nothing about it is kept.
                    let saved = if self.lab.is_some() || self.screenshot.is_some() {
                        Ok(())
                    } else {
                        self.confirm_store.put(c);
                        contrascan_core::confirm::save(&self.confirm_store)
                    };
                    match saved {
                        Ok(()) => self.set_status(
                            format!("{} marked confirmed fixed on the host. It is under Confirmed fixed.", a.target()),
                            false,
                        ),
                        Err(e) => self.set_status(format!("Confirmed for this session only; could not save it: {e}"), true),
                    }
                    self.confirm_note.clear();
                    close = true;
                }
                Err(e) => self.set_status(e, true),
            }
        }
        if remove {
            self.rb.confirmations.retain(|x| !x.is_about(&a));
            if self.confirm_store.remove(&a.check_id, a.ip, a.port) > 0 {
                if let Err(e) = contrascan_core::confirm::save(&self.confirm_store) {
                    self.set_status(format!("Could not save: {e}"), true);
                }
            }
            self.set_status(
                format!("Confirmation removed for {}. The row shows what the scan says.", a.target()),
                false,
            );
            close = true;
        }
        if close || !open {
            self.confirm_dialog = None;
        }
    }

    fn services_tab(&self, ui: &mut egui::Ui) {
        let rows = &self.rb.services;
        if rows.is_empty() {
            ui.label(RichText::new("No open services observed yet.").color(w95::DARK));
            return;
        }
        ui.push_id("services", |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(150.0))
                .column(Column::initial(90.0))
                .column(Column::initial(200.0))
                .column(Column::initial(120.0))
                .column(Column::initial(190.0))
                .column(Column::remainder())
                .header(22.0, |mut h| {
                    for t in [
                        "Endpoint",
                        "Service",
                        "Product / version",
                        "Identified by",
                        "TLS certificate",
                        "Banner (inert text)",
                    ] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, rows.len(), |mut row| {
                        let o = &rows[row.index()];
                        row.col(|ui| {
                            ui.label(RichText::new(o.target()).monospace());
                        });
                        row.col(|ui| {
                            ui.label(o.service.as_deref().unwrap_or("?"));
                        });
                        row.col(|ui| {
                            ui.label(format!(
                                "{} {}",
                                o.product.as_deref().unwrap_or(""),
                                o.version.as_deref().unwrap_or("")
                            ));
                        });
                        row.col(|ui| {
                            ui.label(format!("{} ({:?})", o.id_method, o.id_confidence));
                        });
                        row.col(|ui| {
                            if let Some(t) = &o.tls {
                                let exp = t.not_after.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default();
                                let color = if t.expired { w95::RED } else { w95::BLACK };
                                ui.label(
                                    RichText::new(format!("{} exp {exp}", t.subject.as_deref().unwrap_or("?")))
                                        .small()
                                        .color(color),
                                )
                                .on_hover_text(format!(
                                    "issuer: {}\nSANs: {}",
                                    t.issuer.as_deref().unwrap_or("?"),
                                    t.sans.join(", ")
                                ));
                            }
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(o.banner.as_deref().unwrap_or("")).monospace().small()).truncate());
                        });
                    });
                });
        });
    }

    fn coverage_tab(&self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            let Some(job) = &self.rb.job else {
                ui.label(RichText::new("Coverage appears once a scan starts.").color(w95::DARK));
                return;
            };
            let p = &self.rb.progress;
            ui.label(RichText::new(format!("Job {}", job.job_id)).strong());
            ui.label(format!(
                "Engine {} - schema {} - detectors {}",
                job.engine_version, job.schema_version, job.detector_pack
            ));
            ui.label(format!("Targets: {}", job.targets.join(", ")));
            ui.label(format!("Ports: {} ({} ports)", job.port_profile, job.ports.len()));
            ui.label(format!("Authorization: {}", job.authorization.join("; ")));
            ui.add_space(6.0);
            ui.label(format!(
                "Probes {}/{} - open {} - closed {} - no reply {} - errors {} - hosts replying {}",
                p.completed, p.total, p.open, p.closed, p.filtered, p.errors, p.hosts_responding
            ));
            if let Some(s) = &self.rb.summary {
                let c = &s.coverage;
                ui.label(
                    RichText::new(if c.discovery_complete {
                        "Discovery coverage: complete"
                    } else {
                        "Discovery coverage: INCOMPLETE"
                    })
                    .strong()
                    .color(if c.discovery_complete { w95::GREEN } else { w95::RED }),
                );
                ui.label(format!(
                    "Open services {} - identified {} - unidentified {} - identification incomplete {}",
                    c.services_open, c.services_identified, c.services_unidentified, c.identification_incomplete
                ));
                ui.add_space(4.0);
                ui.label(RichText::new("Gaps (an empty findings list never means 'clean'):").strong());
                for g in &c.gaps {
                    ui.label(format!("- {g}"));
                }
            } else {
                ui.label(RichText::new("Job in progress; coverage is final when it ends.").color(w95::DARK));
            }
        });
    }

    fn status_bar(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let hot = self.tab_rows(Tab::Hot).len();
            let exploited = self.tab_rows(Tab::Exploited).len();
            let state = self.rb.state.map(|s| s.label()).unwrap_or("Ready");
            w95::sunken(ui, w95::BG, |ui| {
                ui.set_width(300.0);
                ui.label(if self.rb.job.is_some() {
                    format!("{state} · {hot} hot, {exploited} exploited, {} services", self.rb.services.len())
                } else {
                    state.to_string()
                });
            });
            w95::sunken(ui, w95::BG, |ui| {
                ui.set_width(380.0);
                ui.label(format!(
                    "Intel pack {} · CISA KEV {} · {}",
                    self.intel_status.pack_version,
                    self.intel_status.kev_catalog_version.as_deref().unwrap_or("-"),
                    self.intel_status.source
                ))
                .on_hover_text(&self.intel_status.source);
            });
            w95::sunken(ui, w95::BG, |ui| {
                ui.set_width(ui.available_width() - 6.0);
                match &self.status {
                    Some((msg, err)) => {
                        ui.add(egui::Label::new(RichText::new(msg).color(if *err { w95::RED } else { w95::NAVY })).truncate());
                    }
                    None => {
                        ui.label(RichText::new("Authorized use only").color(w95::DARK));
                    }
                }
            });
        });
    }

    fn auth_window(&mut self, ctx: &egui::Context) {
        if self.auth_prompt.is_none() {
            return;
        }
        let trio = self.art(ctx, Art::Trio);
        let org_name = self.org_name();
        let Some(prompt) = &mut self.auth_prompt else { return };
        let mut close = false;
        let mut start = false;
        egui::Window::new(w95::title("Authorization required"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new(&trio).fit_to_exact_size(egui::vec2(74.0, 60.0)));
                    ui.label(RichText::new("Before we scan: only assess ranges you are allowed to test.").strong());
                });
                ui.label("These targets are outside your authorized scope:");
                w95::sunken(ui, Color32::WHITE, |ui| {
                    egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
                        for r in &prompt.uncovered {
                            ui.label(RichText::new(r).monospace());
                        }
                    });
                });
                ui.label(RichText::new("An ASN lookup proposes ranges; it does not prove you may scan them.").small());
                ui.checkbox(
                    &mut prompt.confirmed,
                    format!("I confirm {org_name} is authorized to assess these ranges"),
                );
                ui.horizontal(|ui| {
                    if w95::button(ui, "Authorize and start", prompt.confirmed).clicked() {
                        start = true;
                    }
                    if w95::button(ui, "Cancel", true).clicked() {
                        close = true;
                    }
                });
            });
        if start {
            let who = operator();
            let mut add = format!("\n# authorized via GUI by {who} at {}\n", chrono::Utc::now().to_rfc3339());
            for r in &prompt.uncovered {
                add.push_str(r);
                add.push('\n');
            }
            self.settings.authorized_scope.push_str(&add);
            let _ = store::save_settings(&self.settings);
            self.auth_prompt = None;
            self.try_start(ctx);
        } else if close {
            self.auth_prompt = None;
        }
    }

    fn auth_editor_window(&mut self, ctx: &egui::Context) {
        if !self.show_auth_editor {
            return;
        }
        let mut open = true;
        let trio = self.art(ctx, Art::Trio);
        egui::Window::new(w95::title("Authorized scope"))
            .open(&mut open)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new(&trio).fit_to_exact_size(egui::vec2(62.0, 50.0)));
                    ui.label("One range per line. # starts a comment. Stored in settings.json.");
                });
                ui.add(
                    egui::TextEdit::multiline(&mut self.settings.authorized_scope)
                        .desired_rows(14)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
                let bad: Vec<String> = self
                    .settings
                    .authorized_scope
                    .lines()
                    .filter_map(|l| contrascan_core::scope::parse_spec(l).err().map(|e| e.to_string()))
                    .collect();
                for b in &bad {
                    ui.label(RichText::new(b).small().color(w95::RED));
                }
                if w95::button(ui, "Save", bad.is_empty()).clicked() {
                    match store::save_settings(&self.settings) {
                        Ok(()) => self.set_status("Authorized scope saved.", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
            });
        self.show_auth_editor = open;
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let mut open = true;
        let mut save = false;
        let mut load_depts = false;
        let mut update_intel_now = false;
        let trio = self.art(ctx, Art::Trio);
        let cta = self.intel.cta.clone();
        let tickets_available = self.tickets_available();
        egui::Window::new(w95::title("Settings")).open(&mut open).default_width(800.0).default_height(660.0).show(ctx, |ui| {
            ui.horizontal_top(|ui| {
            side_art(ui, ctx, &trio, &cta);
            ui.vertical(|ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
            w95::group(ui, "Threat intel updates (you decide when)", |ui| {
                let u = &mut self.settings.intel_update;
                ui.label(
                    RichText::new(format!(
                        "Definitions {} · {} · KEV {}",
                        self.intel_status.pack_version,
                        self.intel_status.source,
                        self.intel_status.kev_catalog_version.as_deref().unwrap_or("-")
                    ))
                    .small(),
                );
                ui.label(
                    RichText::new(format!(
                        "Mitigations {} · {} · {} entries",
                        self.intel_status.mitigations.pack_version,
                        self.intel_status.mitigations.source,
                        self.intel_status.mitigations.entries
                    ))
                    .small(),
                );
                egui::Grid::new("intelcfg").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                    ui.label("Feed URL:");
                    ui.add(egui::TextEdit::singleline(&mut u.feed_url).hint_text(intel::DEFAULT_FEED_URL).desired_width(320.0));
                    ui.end_row();
                    ui.label("Policy:");
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut u.policy, intel::UpdatePolicy::Manual, "Manual");
                        ui.radio_value(&mut u.policy, intel::UpdatePolicy::OnLaunch, "On launch");
                        ui.radio_value(&mut u.policy, intel::UpdatePolicy::Daily, "Daily");
                    });
                    ui.end_row();
                    ui.label("Extra trusted keys:");
                    ui.add(egui::TextEdit::multiline(&mut u.extra_trusted_keys).desired_rows(2).desired_width(320.0).hint_text("key_id base64-public-key (self-hosted feeds only)"));
                    ui.end_row();
                });
                let keys = u.trusted_keys();
                ui.label(
                    RichText::new(if keys.is_empty() {
                        "This build trusts no signing key, so downloaded packs are refused and the bundled ones are used.".to_string()
                    } else {
                        format!("Trusted keys: {}", keys.iter().map(|k| k.key_id.clone()).collect::<Vec<_>>().join(", "))
                    })
                    .small()
                    .color(if keys.is_empty() { w95::RED } else { w95::DARK }),
                );
                if w95::button(ui, if self.intel_busy { "Updating..." } else { "Update now" }, !self.intel_busy).clicked() {
                    update_intel_now = true;
                }
            });
            ui.add_space(6.0);
            if tickets_available {
            let fs = &mut self.settings.ticketing.freshservice;
            w95::group(ui, "Freshservice API (primary)", |ui| {
                ui.checkbox(&mut fs.enabled, "Create tickets through the Freshservice API");
                egui::Grid::new("fs").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                    ui.label("Domain:");
                    ui.add(egui::TextEdit::singleline(&mut fs.domain).hint_text("yourcompany.freshservice.com").desired_width(300.0));
                    ui.end_row();
                    ui.label("Requester email:");
                    ui.add(egui::TextEdit::singleline(&mut fs.requester_email).desired_width(300.0));
                    ui.end_row();
                    ui.label("Assign to group:");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut fs.group_name).desired_width(150.0));
                        let mut gid = fs.group_id.to_string();
                        if ui.add(egui::TextEdit::singleline(&mut gid).desired_width(120.0)).changed() {
                            fs.group_id = gid.trim().parse().unwrap_or(fs.group_id);
                        }
                    });
                    ui.end_row();
                    ui.label("Default department:");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut fs.department_name).desired_width(150.0));
                        let mut did = fs.department_id.to_string();
                        if ui.add(egui::TextEdit::singleline(&mut did).desired_width(120.0)).changed() {
                            fs.department_id = did.trim().parse().unwrap_or(fs.department_id);
                        }
                    });
                    ui.end_row();
                    ui.label("API key:");
                    ui.horizontal(|ui| {
                        let stored = store::get_secret(store::FRESHSERVICE_KEY).is_some();
                        ui.add(egui::TextEdit::singleline(&mut self.secret_edits.freshservice).password(true).desired_width(200.0).hint_text(if stored { "stored" } else { "not set" }));
                        if w95::button(ui, "Save key", !self.secret_edits.freshservice.is_empty()).clicked() {
                            match store::set_secret(store::FRESHSERVICE_KEY, self.secret_edits.freshservice.trim()) {
                                Ok(()) => {
                                    self.secret_edits.freshservice.clear();
                                    self.status = Some(("Freshservice API key saved to Credential Manager.".into(), false));
                                }
                                Err(e) => self.status = Some((e, true)),
                            }
                        }
                    });
                    ui.end_row();
                });
                ui.horizontal(|ui| {
                    if w95::button(ui, "Test and load departments", true).clicked() {
                        load_depts = true;
                    }
                    ui.label(RichText::new(format!("{} departments cached", self.settings.departments.len())).small());
                });
            });
            ui.add_space(6.0);
            let fb = &mut self.settings.ticketing.fallback;
            w95::group(ui, "Email fallback (used when the API call fails)", |ui| {
                egui::Grid::new("fb").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                    ui.label("Helpdesk address:");
                    ui.add(egui::TextEdit::singleline(&mut fb.helpdesk_to).desired_width(300.0));
                    ui.end_row();
                    ui.label("From address:");
                    ui.add(egui::TextEdit::singleline(&mut fb.from_email).desired_width(300.0).hint_text("contrascan@example.com"));
                    ui.end_row();
                    ui.label("From name:");
                    ui.add(egui::TextEdit::singleline(&mut fb.from_name).desired_width(300.0));
                    ui.end_row();
                });
                ui.label(RichText::new("SMTP relays, tried top to bottom:").strong());
                let mut remove: Option<usize> = None;
                let mut up: Option<usize> = None;
                let count = fb.relays.len();
                for (i, r) in fb.relays.iter_mut().enumerate() {
                    w95::sunken(ui, Color32::from_rgb(220, 220, 220), |ui| {
                        ui.push_id(i, |ui| {
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut r.enabled, "");
                                ui.add(egui::TextEdit::singleline(&mut r.name).desired_width(110.0).hint_text("name"));
                                ui.add(egui::TextEdit::singleline(&mut r.host).desired_width(170.0).hint_text("smtp.host"));
                                let mut port = r.port.to_string();
                                if ui.add(egui::TextEdit::singleline(&mut port).desired_width(46.0)).changed() {
                                    r.port = port.trim().parse().unwrap_or(r.port);
                                }
                                if i > 0 && ui.small_button("Up").clicked() {
                                    up = Some(i);
                                }
                                if ui.small_button("Remove").clicked() {
                                    remove = Some(i);
                                }
                            });
                            ui.horizontal(|ui| {
                                egui::ComboBox::from_id_salt("sec").width(150.0).selected_text(r.security.label()).show_ui(ui, |ui| {
                                    for s in [SmtpSecurity::StartTls, SmtpSecurity::ImplicitTls, SmtpSecurity::None] {
                                        ui.selectable_value(&mut r.security, s, s.label());
                                    }
                                });
                                ui.add(egui::TextEdit::singleline(&mut r.username).desired_width(140.0).hint_text("username (blank = none)"));
                                let pw = self.secret_edits.smtp.entry(r.name.clone()).or_default();
                                let stored = store::get_secret(&store::smtp_secret_name(&r.name)).is_some();
                                ui.add(egui::TextEdit::singleline(pw).password(true).desired_width(110.0).hint_text(if stored { "stored" } else { "password" }));
                                if ui.small_button("Save pw").clicked() && !pw.is_empty() {
                                    match store::set_secret(&store::smtp_secret_name(&r.name), pw) {
                                        Ok(()) => pw.clear(),
                                        Err(e) => self.status = Some((e, true)),
                                    }
                                }
                            });
                            ui.checkbox(&mut r.accept_invalid_certs, "Accept self-signed certificate (internal relays only)");
                        });
                    });
                    let _ = count;
                }
                if let Some(i) = remove {
                    fb.relays.remove(i);
                }
                if let Some(i) = up {
                    fb.relays.swap(i, i - 1);
                }
                if w95::button(ui, "Add SMTP relay", true).clicked() {
                    fb.relays.push(SmtpRelay { name: format!("relay-{}", fb.relays.len() + 1), ..Default::default() });
                }
                ui.add_space(4.0);
                ui.label(RichText::new("Brevo API (last resort):").strong());
                ui.checkbox(&mut fb.brevo.enabled, "Use Brevo transactional email");
                ui.horizontal(|ui| {
                    ui.label("Sender:");
                    ui.add(egui::TextEdit::singleline(&mut fb.brevo.sender_email).desired_width(200.0).hint_text("verified sender"));
                    ui.add(egui::TextEdit::singleline(&mut fb.brevo.sender_name).desired_width(140.0));
                });
                ui.horizontal(|ui| {
                    ui.label("API key:");
                    let stored = store::get_secret(store::BREVO_KEY).is_some();
                    ui.add(egui::TextEdit::singleline(&mut self.secret_edits.brevo).password(true).desired_width(220.0).hint_text(if stored { "stored" } else { "not set" }));
                    if w95::button(ui, "Save key", !self.secret_edits.brevo.is_empty()).clicked() {
                        match store::set_secret(store::BREVO_KEY, self.secret_edits.brevo.trim()) {
                            Ok(()) => self.secret_edits.brevo.clear(),
                            Err(e) => self.status = Some((e, true)),
                        }
                    }
                });
                ui.label(
                    RichText::new("Fallback emails become tickets through Freshservice email-to-ticket. To land them in the SOC group, add a Freshservice workflow rule: subject starts with [ContraScan] -> your SOC group.")
                        .small()
                        .color(w95::DARK),
                );
            });
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Secrets: Windows Credential Manager (\"UBX ContraScan\"), or env vars such as {}.", store::secret_env_hint(store::FRESHSERVICE_KEY))).small().color(w95::DARK));
            }
            if w95::button(ui, "Save settings", true).clicked() {
                save = true;
            }
            });
            });
            });
        });
        if save {
            match store::save_settings(&self.settings) {
                Ok(()) => self.set_status(format!("Settings saved to {}", store::config_dir().display()), false),
                Err(e) => self.set_status(e, true),
            }
        }
        if update_intel_now {
            self.intel_manual = true;
            let _ = store::save_settings(&self.settings);
            self.update_intel(ctx);
        }
        if load_depts {
            let cfg = self.settings.ticketing.freshservice.clone();
            let key = store::get_secret(store::FRESHSERVICE_KEY).unwrap_or_default();
            let tx = self.bg_tx.clone();
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(Bg::Departments(ticketing::list_departments(&cfg, &key)));
                ctx.request_repaint();
            });
        }
        self.show_settings = open;
    }

    /// `--screenshot <png> [--view findings|settings|services]`: run the lab, capture, exit.
    fn drive_screenshot(&mut self, ctx: &egui::Context) {
        let Some(plan) = &mut self.screenshot else { return };
        if self.frame == 3 {
            let view = plan.view.clone();
            if view == "splash" || view == "lan" {
                plan.frame_done = Some(self.frame);
            } else if self.auto_scan.is_none() && !self.opened_report {
                self.start_lab(ctx);
            }
            if view == "lan" {
                // The first screen as it looks with "My local network" chosen, before a scan.
                let before = self.choice;
                self.choice = Choice::MyLan;
                self.choice_changed(before);
            }
            if self.public() {
                // Show the approval ticked for the demo address, as it looks just before Scan.
                self.attested_for = Some(self.effective_targets().trim().to_string());
            }
            match view.as_str() {
                "settings" => self.show_settings = true,
                "about" => self.show_about = true,
                "advanced" => self.advanced = true,
                "services" => {
                    self.advanced = true;
                    self.tab = Tab::Services
                }
                "coverage" => {
                    self.advanced = true;
                    self.tab = Tab::Coverage
                }
                _ => {}
            }
        }
        let Some(plan) = &mut self.screenshot else { return };
        let done = self.rb.state.map(|s| s.is_terminal()).unwrap_or(false) || self.auth_prompt.is_some();
        if done && plan.frame_done.is_none() {
            plan.frame_done = Some(self.frame);
            if plan.view == "details" {
                self.show_details = true;
            }
            if plan.view == "fixplan" {
                self.fixplan = self.rb.report().map(|r| contrascan_core::fixplan::fix_plan_markdown(&r));
            }
            if plan.view == "changes" {
                // Demo baseline: the same lab run with one service and one finding missing.
                if let Some(new) = self.rb.report() {
                    let mut old = new.clone();
                    old.job.job_id = "cs-previous-demo".into();
                    old.job.started_at -= chrono::Duration::days(7);
                    if let Some(s) = old.services.pop() {
                        old.assessments.retain(|a| a.port != s.port);
                    }
                    self.changes = Some(contrascan_core::diff::diff_reports(&old, &new));
                    self.show_changes = true;
                }
            }
            if plan.view == "confirm" || plan.view == "confirmed" {
                // Demo: the HOT row whose patch state the scan cannot see, as the operator confirms it.
                let hot = self
                    .rb
                    .assessments
                    .iter()
                    .filter(|a| a.intel.as_ref().map(|i| i.tier == Tier::Hot).unwrap_or(false))
                    .filter(|a| a.outcome == Outcome::PotentiallyAffected)
                    .max_by_key(|a| a.check_id.contains("NEMESIIS"))
                    .cloned();
                if let Some(a) = hot {
                    let note = "December .NET Framework update installed, checked in update history";
                    self.selected = Some(a.key());
                    if plan.view == "confirm" {
                        self.confirm_note = note.into();
                        self.confirm_dialog = Some(a.key());
                    } else if let Ok(c) = contrascan_core::confirm::confirm(&a, &self.rb.services, "operator", note, chrono::Utc::now()) {
                        self.rb.confirmations.push(c);
                        self.tab = Tab::Confirmed;
                    }
                }
            }
            if plan.view == "findings" || plan.view == "details" {
                self.selected = self
                    .rb
                    .assessments
                    .iter()
                    .filter(|a| a.intel.as_ref().map(|i| i.tier == Tier::Hot).unwrap_or(false))
                    .find(|a| a.outcome == Outcome::PotentiallyAffected)
                    .map(|a| a.key());
            }
        }
        let Some(plan) = &mut self.screenshot else { return };
        if let Some(f) = plan.frame_done {
            if self.frame >= f + 8 && !plan.requested {
                plan.requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
            }
        }
        let path = plan.path.clone();
        let mut saved = false;
        ctx.input(|i| {
            for e in &i.raw.events {
                if let egui::Event::Screenshot { image, .. } = e {
                    let px: Vec<u8> = image.pixels.iter().flat_map(|c| [c.r(), c.g(), c.b(), c.a()]).collect();
                    if let Some(buf) = image::RgbaImage::from_raw(image.width() as u32, image.height() as u32, px) {
                        if let Some(p) = path.parent() {
                            let _ = std::fs::create_dir_all(p);
                        }
                        saved = buf.save(&path).is_ok();
                    }
                }
            }
        });
        if saved {
            println!("screenshot written to {}", path.display());
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if self.started_at.elapsed() > Duration::from_secs(45 * 60) {
            eprintln!("screenshot timed out");
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        ctx.request_repaint();
    }
}

/// Display priority: what to fix first.
fn priority(a: &Assessment) -> u8 {
    let tier = a.intel.as_ref().map(|i| i.tier);
    let real = matches!(a.outcome, Outcome::VerifiedFinding | Outcome::PotentiallyAffected);
    match (tier, real, a.outcome) {
        (Some(Tier::Hot), true, _) => 0,
        (_, _, Outcome::VerifiedFinding) => 1,
        (Some(Tier::Exploited), _, _) => 2,
        (_, _, Outcome::PotentiallyAffected) => 3,
        (Some(Tier::Risky), _, _) => 4,
        (_, _, Outcome::ExposedService) => 5,
        (Some(Tier::PreviouslyExploited), _, _) => 6,
        _ => 7,
    }
}

/// Badge text and color: intel tier first, otherwise what the check concluded.
fn badge(a: &Assessment) -> (&'static str, Color32) {
    if let Some(i) = &a.intel {
        return (i.tier.label(), tier_colors(i.tier).0);
    }
    match a.outcome {
        Outcome::VerifiedFinding => ("VERIFIED", Color32::from_rgb(128, 0, 128)),
        Outcome::PotentiallyAffected => ("CHECK", w95::ORANGE),
        Outcome::ExposedService => ("EXPOSED", w95::NAVY),
        _ => ("INFO", w95::DARK),
    }
}

fn first_sentence(s: &str) -> String {
    let t = s.trim();
    match t.find(". ") {
        Some(i) => t[..=i].to_string(),
        None => t.to_string(),
    }
}

fn tier_colors(t: Tier) -> (Color32, Color32) {
    match t {
        Tier::Hot => (w95::RED, Color32::WHITE),
        Tier::Exploited => (Color32::from_rgb(224, 112, 0), Color32::WHITE),
        Tier::Risky => (Color32::from_rgb(128, 128, 0), Color32::WHITE),
        Tier::PreviouslyExploited => (Color32::from_rgb(184, 134, 11), Color32::WHITE),
    }
}
