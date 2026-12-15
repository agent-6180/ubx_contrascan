//! `contrascan-cli` - headless UBX ContraScan.
//!
//! Exit codes: 0 completed, no high/critical verified or potential findings;
//! 2 completed with high/critical findings; 3 scope/authorization error;
//! 4 stopped (Ctrl+C); 1 any other error.
//! A finding the operator confirmed fixed on the host (`confirm add`) does not
//! count toward exit code 2 while that confirmation applies; `scan
//! --no-confirmations` reports every row as the scan sees it.
//!
//! The quickest start is `contrascan-cli scan --my-ip --i-am-authorized`.

use anyhow::{anyhow, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use contrascan_core::asn;
use contrascan_core::export::{export_basename, summary_text, write_dir_with, ReportBuilder};
use contrascan_core::profiles::{resolve_ports, PROFILES};
use contrascan_core::scope::{Authorization, TargetSet, DEFAULT_MAX_ADDRESSES, PUBLIC_MAX_ADDRESSES};
use contrascan_core::*;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "contrascan-cli",
    version,
    about = "UBX ContraScan - check what your network exposes to the internet",
    after_help = "Quick start:  contrascan-cli scan --my-ip --i-am-authorized --out reports\nScan only addresses you own or have written permission to test."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Scan authorized targets (TCP connect discovery + identification + detectors).
    Scan(ScanArgs),
    /// Scan the built-in local fixture lab on 127.0.0.1 (safe demo / self-test).
    Lab(OutputArgs),
    /// Show the public address of this connection, the block it is registered in, and whether
    /// that block is small enough to be offered as "my range". Asks public IP-echo services.
    Wan {
        /// Skip detection and look up this address instead (registry and BGP only).
        #[arg(long)]
        ip: Option<std::net::Ipv4Addr>,
        #[arg(long)]
        json: bool,
    },
    /// What changed between two reports of the same addresses (report.json files).
    Diff {
        /// The older report.json.
        old: PathBuf,
        /// The newer report.json.
        new: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Print the fix plan for a finished report: one entry per action, most urgent first.
    FixPlan {
        /// A report.json written by `scan --out`.
        report: PathBuf,
    },
    /// Propose announced IPv4 prefixes for an ASN (RIPEstat; org-profile snapshot offline). Grants no authorization.
    Asn {
        /// e.g. AS64500
        asn: String,
        /// Append the prefixes to this authorized-scope file (explicit operator authorization).
        #[arg(long)]
        authorize_into: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show the local network this PC is on (its private subnet), as `scan --my-lan` would use it. Sends nothing.
    Lan {
        #[arg(long)]
        json: bool,
    },
    /// List port profiles and their exact ports.
    Profiles,
    /// Threat-intel corpus: status, show, update, and publisher tools (build, keygen, sign, verify).
    #[command(subcommand)]
    Intel(IntelCmd),
    /// Findings you checked on the host and found fixed. Patch level cannot be seen from the
    /// network, so a patched server keeps matching: a confirmation records what you verified.
    #[command(subcommand)]
    Confirm(ConfirmCmd),
}

#[derive(Subcommand)]
enum ConfirmCmd {
    /// List the confirmations stored on this PC.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Confirm a finding from a report as fixed on the host. It stays in every report as your
    /// statement, and lapses when a new CVE is listed for the check or the service reports a
    /// different version.
    Add {
        /// A report.json written by `scan --out`.
        report: PathBuf,
        /// The endpoint, as ip:port.
        #[arg(long)]
        target: String,
        /// The check id. Needed when more than one finding on that endpoint can be confirmed.
        #[arg(long)]
        check: Option<String>,
        /// How it was checked on the host, for example the update or build number.
        #[arg(long)]
        note: String,
        /// Who confirms. Default: the signed-in user.
        #[arg(long)]
        by: Option<String>,
    },
    /// Remove a confirmation. The row goes back to what the scan says.
    Remove {
        /// The endpoint, as ip:port.
        #[arg(long)]
        target: String,
        /// The check id. Without it, every confirmation on that endpoint is removed.
        #[arg(long)]
        check: Option<String>,
    },
}

#[derive(Subcommand)]
enum IntelCmd {
    /// Active pack version, source, KEV catalog and update settings.
    Status,
    /// List the corpus by tier (hot, risky, exploited, previously-exploited).
    Show {
        /// Only this tier: hot | risky | exploited | previously-exploited
        #[arg(long)]
        tier: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Check the feed and install the definition and mitigation packs that are signed and newer.
    Update {
        /// Override the configured feed URL for this run.
        #[arg(long)]
        feed: Option<String>,
    },
    /// Configure the update feed and policy (stored per user).
    Config {
        /// Feed directory URL (https). Empty string goes back to the UBX Cloud feed.
        /// To stop automatic checks use --policy manual.
        #[arg(long)]
        feed: Option<String>,
        /// manual | on-launch | daily
        #[arg(long)]
        policy: Option<String>,
        /// Trust an extra signing key: "key_id base64-public-key" (for self-hosted feeds).
        #[arg(long)]
        add_key: Option<String>,
    },
    /// Publisher: build a pack from a CISA KEV catalog and the curated rules.
    Build {
        /// KEV catalog JSON (download from CISA).
        #[arg(long)]
        kev: PathBuf,
        #[arg(long, default_value = "data/intel/curated.json")]
        curated: PathBuf,
        #[arg(long, default_value = "data/intel/pack.json")]
        out: PathBuf,
        /// Monotonic sequence; default = UTC yyyymmddHHMM.
        #[arg(long)]
        sequence: Option<u64>,
        /// Curated mitigations to stamp alongside (skipped when the file is absent).
        #[arg(long, default_value = "data/intel/mitigations.curated.json")]
        mitigations_curated: PathBuf,
        #[arg(long, default_value = "data/intel/mitigations.json")]
        mitigations_out: PathBuf,
    },
    /// Publisher: assemble the feed directory (definitions, mitigations, signatures, manifest).
    Feed {
        #[arg(long, default_value = "data/intel/pack.json")]
        definitions: PathBuf,
        #[arg(long, default_value = "data/intel/mitigations.json")]
        mitigations: PathBuf,
        /// Directory to write, e.g. feed/v1.
        #[arg(long)]
        out: PathBuf,
        /// Write the feed even when a signature is missing (clients will ignore unsigned packs).
        #[arg(long)]
        allow_unsigned: bool,
    },
    /// Publisher: create an Ed25519 signing key pair. Keep the secret offline.
    Keygen {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Publisher: sign a definitions or mitigations pack, writing <pack>.sig.
    Sign {
        pack: PathBuf,
        /// File holding the base64 secret key (or set CONTRASCAN_INTEL_SIGNING_KEY).
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        key_id: String,
    },
    /// Verify a pack signature against the trusted keys.
    Verify { pack: PathBuf },
}

#[derive(Args)]
struct OutputArgs {
    /// Stream NDJSON events on stdout (one JSON object per line) instead of human output.
    #[arg(long)]
    json: bool,
    /// Write report.json, CSVs, summary.txt and events.jsonl into DIR/<job-name>/.
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Speed {
    Fast,
    Polite,
}

#[derive(Args)]
struct ScanArgs {
    /// Targets: IPs, CIDRs, ranges (a.b.c.d-e.f.g.h or a.b.c.d-N), comma or space separated.
    #[arg(short, long, required_unless_present_any = ["targets_file", "my_ip", "my_range", "my_lan"])]
    target: Vec<String>,
    /// Scan the public address this connection appears from (detected; see `contrascan-cli wan`).
    #[arg(long)]
    my_ip: bool,
    /// Scan the registered block around that address, when it is small enough to be one organization's.
    #[arg(long, conflicts_with = "my_ip")]
    my_range: bool,
    /// Scan the local network this PC is on: its own private subnet, up to 1,024 addresses
    /// (see `contrascan-cli lan`). Uses the local-network port profile unless you choose one,
    /// and always needs --i-am-authorized or a scope file: a network you are plugged into is
    /// not automatically yours to scan.
    #[arg(long, conflicts_with_all = ["my_ip", "my_range"])]
    my_lan: bool,
    /// State that the targets of this run are yours, or that you have written permission to scan
    /// them. Recorded in the report. Without it, public targets need --scope-file or --authorize.
    #[arg(long)]
    i_am_authorized: bool,
    /// Compare with this earlier report.json and write changes.txt next to the new report.
    #[arg(long, value_name = "REPORT")]
    baseline: Option<PathBuf>,
    /// File with one target per line (# comments allowed).
    #[arg(long)]
    targets_file: Option<PathBuf>,
    /// Addresses/ranges to exclude.
    #[arg(short = 'x', long)]
    exclude: Vec<String>,
    /// Port profile (see `contrascan-cli profiles`).
    /// Default: rapid-edge, or local-network with --my-lan.
    #[arg(short, long)]
    profile: Option<String>,
    /// Explicit port list, overrides --profile (e.g. 22,80,443,8000-8100).
    #[arg(long)]
    ports: Option<String>,
    #[arg(long, value_enum, default_value = "fast")]
    speed: Speed,
    /// Override: max simultaneous probes.
    #[arg(long)]
    concurrency: Option<usize>,
    /// Override: new connections per second (0 = unlimited).
    #[arg(long)]
    rate: Option<u32>,
    /// Override: TCP connect timeout in ms.
    #[arg(long)]
    timeout_ms: Option<u64>,
    /// Discovery only: skip banner/TLS/HTTP identification.
    #[arg(long)]
    no_identify: bool,
    /// Authorized-scope file (one range per line). Public targets must be covered by it or --authorize.
    #[arg(long, env = "CONTRASCAN_SCOPE_FILE")]
    scope_file: Option<PathBuf>,
    /// Authorize these ranges for this run (recorded in the report).
    #[arg(long)]
    authorize: Vec<String>,
    /// Require even private/loopback targets to be listed in the scope.
    #[arg(long)]
    strict_scope: bool,
    /// Most addresses one scan may cover. Default: 65,536, or the org profile's limit.
    #[arg(long)]
    max_addresses: Option<u64>,
    /// Free-text label stored with the job (customer, ticket...).
    #[arg(long)]
    label: Option<String>,
    /// Ignore the confirmations stored on this PC: report every row as the scan sees it.
    #[arg(long)]
    no_confirmations: bool,
    #[command(flatten)]
    output: OutputArgs,
}

fn main() {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(c) => c,
        Err(e) => {
            let scope = e.downcast_ref::<ScopeError>().is_some();
            eprintln!("error: {e:#}");
            if matches!(e.downcast_ref::<ScopeError>(), Some(ScopeError::NotAuthorized(_))) {
                eprintln!("hint: if these addresses are yours, or you have written permission to scan them, add --i-am-authorized");
            }
            if scope {
                3
            } else {
                1
            }
        }
    };
    std::process::exit(code);
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("tokio runtime")
}

fn run(cli: Cli) -> Result<i32> {
    match cli.cmd {
        Cmd::Profiles => {
            for p in PROFILES {
                println!(
                    "{}@{}  {}  ({} ports)\n  {}\n  {}\n",
                    p.id,
                    p.version,
                    p.name,
                    p.ports.len(),
                    p.description,
                    p.ports.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")
                );
            }
            Ok(0)
        }
        Cmd::Asn {
            asn: a,
            authorize_into,
            json,
        } => {
            let n = asn::parse_asn(&a).ok_or_else(|| anyhow!("not an ASN: {a}"))?;
            let org = contrascan_core::org::load().map_err(|e| anyhow!(e))?;
            let saved = org.as_ref().and_then(|(p, _)| p.preset_for_asn(n)).map(|p| p.snapshot());
            let snap = asn::lookup(n, saved.as_ref()).map_err(|e| anyhow!(e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!("AS{} {}", snap.asn, snap.holder);
                println!("source: {} ({})", snap.source, snap.retrieved_at.to_rfc3339());
                for p in &snap.prefixes {
                    println!("  {p}");
                }
                println!("These are candidates. They are NOT authorized until you add them to a scope file.");
            }
            if let Some(path) = authorize_into {
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .with_context(|| format!("open {}", path.display()))?;
                writeln!(
                    f,
                    "# AS{} {} - authorized {} from {}",
                    snap.asn,
                    snap.holder,
                    chrono::Utc::now().to_rfc3339(),
                    snap.source
                )?;
                for p in &snap.prefixes {
                    writeln!(f, "{p}")?;
                }
                eprintln!("appended {} prefixes to {}", snap.prefixes.len(), path.display());
            }
            Ok(0)
        }
        Cmd::Lab(out) => {
            let rt = runtime()?;
            rt.block_on(async {
                let lab = contrascan_core::lab::start().await.map_err(|e| anyhow!(e))?;
                if !out.json {
                    eprintln!("Fixture lab on 127.0.0.1 (synthetic services, loopback only):");
                    for s in &lab.services {
                        eprintln!("  :{:<5} {:<26} expect: {}", s.port, s.name, s.expect);
                    }
                    eprintln!("  :{:<5} {:<26} expect: closed", lab.closed_port, "closed-port");
                }
                let settings = ScanSettings {
                    rate_limit_pps: 0,
                    ..SpeedProfile::Fast.settings()
                };
                let spec = JobSpec {
                    label: Some("fixture-lab".into()),
                    targets: TargetSet::parse(lab.target(), "", 4)?,
                    port_profile: "fixture-lab".into(),
                    ports: lab.ports(),
                    settings,
                    intel: Some(active_intel(out.json)),
                    caveats: Vec::new(),
                };
                let h = start_job(spec, &Authorization::new(true))?;
                // The lab is a self-test: the operator's confirmations never apply to it.
                drive(h, &out, None, Vec::new()).await
            })
        }
        Cmd::Scan(a) => scan(a),
        Cmd::Lan { json } => {
            let nets = lan::detect();
            if json {
                println!("{}", serde_json::to_string_pretty(&nets)?);
            } else {
                print_lan(&nets);
            }
            Ok(if nets.is_empty() { 1 } else { 0 })
        }
        Cmd::Wan { ip, json } => {
            let w = match ip {
                Some(ip) => wan::lookup(ip),
                None => wan::detect(),
            }
            .map_err(|e| anyhow!(e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&w)?);
            } else {
                print_wan(&w);
            }
            Ok(0)
        }
        Cmd::Diff { old, new, json } => {
            let (a, b) = (read_report(&old)?, read_report(&new)?);
            let (a, b) = if a.job.started_at <= b.job.started_at { (a, b) } else { (b, a) };
            let d = diff::diff_reports(&a, &b);
            if json {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                print!("{}", diff::diff_text(&d).replace("\r\n", "\n"));
            }
            Ok(0)
        }
        Cmd::FixPlan { report } => {
            print!("{}", contrascan_core::fixplan::fix_plan_markdown(&read_report(&report)?));
            Ok(0)
        }
        Cmd::Intel(c) => intel_cmd(c),
        Cmd::Confirm(c) => confirm_cmd(c),
    }
}

fn parse_endpoint(s: &str) -> Result<(std::net::IpAddr, u16)> {
    let a: std::net::SocketAddr = s
        .trim()
        .parse()
        .map_err(|_| anyhow!("not an endpoint: {s} (expected ip:port, for example 203.0.113.10:443)"))?;
    Ok((a.ip(), a.port()))
}

fn confirm_cmd(c: ConfirmCmd) -> Result<i32> {
    use contrascan_core::confirm;
    let (mut store, warn) = confirm::load();
    if let Some(w) = warn {
        eprintln!("warning: {w}");
    }
    match c {
        ConfirmCmd::List { json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(&store.items)?);
                return Ok(0);
            }
            if store.items.is_empty() {
                println!("No confirmations on this PC ({}).", confirm::store_path().display());
                return Ok(0);
            }
            for c in &store.items {
                println!("{}:{}  {}  {}", c.ip, c.port, c.check_id, c.title);
                println!("    {} on {}: {}", c.confirmed_by, c.confirmed_at.format("%Y-%m-%d"), c.note);
                println!(
                    "    covers {}; service then: {}",
                    c.cves.join(", "),
                    if c.observed.is_empty() { "not identified" } else { &c.observed }
                );
            }
            println!("\n{} stored in {}", store.items.len(), confirm::store_path().display());
            Ok(0)
        }
        ConfirmCmd::Add {
            report,
            target,
            check,
            note,
            by,
        } => {
            let r = read_report(&report)?;
            let (ip, port) = parse_endpoint(&target)?;
            let on_endpoint: Vec<&Assessment> = r.assessments.iter().filter(|a| a.ip == ip && a.port == port).collect();
            if on_endpoint.is_empty() {
                return Err(anyhow!("{} has no result for {ip}:{port}", report.display()));
            }
            let a = match &check {
                Some(id) => *on_endpoint
                    .iter()
                    .find(|a| a.check_id.eq_ignore_ascii_case(id) && confirm::confirmable(a))
                    .or_else(|| on_endpoint.iter().find(|a| a.check_id.eq_ignore_ascii_case(id)))
                    .ok_or_else(|| anyhow!("no check {id} on {ip}:{port} in {}", report.display()))?,
                None => {
                    let can: Vec<&&Assessment> = on_endpoint.iter().filter(|a| confirm::confirmable(a)).collect();
                    match can.len() {
                        0 => {
                            return Err(anyhow!(
                                "nothing on {ip}:{port} can be confirmed fixed: a confirmation is for a named flaw whose patch \
                             state the scan could not see. Fix verified findings and exposures, then scan again"
                            ))
                        }
                        1 => *can[0],
                        _ => {
                            eprintln!("More than one finding on {ip}:{port} can be confirmed. Name one with --check:");
                            for a in can {
                                eprintln!("  {}  {}", a.check_id, a.title);
                            }
                            return Ok(1);
                        }
                    }
                }
            };
            let who = by.unwrap_or_else(confirm::operator);
            let c = confirm::confirm(a, &r.services, &who, &note, chrono::Utc::now()).map_err(|e| anyhow!(e))?;
            println!("Confirmed fixed on the host: {}:{}  {}", c.ip, c.port, c.title);
            println!("    {} on {}: {}", c.confirmed_by, c.confirmed_at.format("%Y-%m-%d"), c.note);
            println!(
                "    It stays in every report as your statement. It lapses when a new CVE is listed for this check \
                 or the service reports a different version."
            );
            store.put(c);
            confirm::save(&store).map_err(|e| anyhow!(e))?;
            Ok(0)
        }
        ConfirmCmd::Remove { target, check } => {
            let (ip, port) = parse_endpoint(&target)?;
            let ids: Vec<String> = store
                .items
                .iter()
                .filter(|c| c.ip == ip && c.port == port)
                .filter(|c| check.as_ref().map(|id| c.check_id.eq_ignore_ascii_case(id)).unwrap_or(true))
                .map(|c| c.check_id.clone())
                .collect();
            if ids.is_empty() {
                println!("No confirmation matches {ip}:{port}.");
                return Ok(1);
            }
            for id in &ids {
                store.remove(id, ip, port);
                println!("Removed: {ip}:{port}  {id}");
            }
            confirm::save(&store).map_err(|e| anyhow!(e))?;
            Ok(0)
        }
    }
}

fn read_report(p: &std::path::Path) -> Result<JobReport> {
    let text = std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not a ContraScan report.json", p.display()))
}

fn print_lan(nets: &[lan::LocalNet]) {
    if nets.is_empty() {
        println!("No private network found on this PC.");
        return;
    }
    for (i, n) in nets.iter().enumerate() {
        let mut tags: Vec<&str> = Vec::new();
        if n.primary {
            tags.push("used for the internet");
        }
        if n.virtual_adapter {
            tags.push("looks like a VPN or virtual adapter");
        }
        let tags = if tags.is_empty() {
            String::new()
        } else {
            format!("  ({})", tags.join(", "))
        };
        println!(
            "{} {}  {} addresses  this PC is {} on {}{}",
            if i == 0 { "Local network:   " } else { "Also on:         " },
            n.range,
            n.range.len(),
            n.ip,
            n.interface,
            tags
        );
    }
    match lan::offer(nets) {
        lan::LanOffer::Offer(n) => println!(
            "Scan it:          contrascan-cli scan --my-lan --i-am-authorized   ({}, only if this network is yours)",
            n.range
        ),
        lan::LanOffer::TooLarge(n) => println!(
            "Too large for --my-lan ({} addresses): name the part you want with --target.",
            n.range.len()
        ),
        lan::LanOffer::None => {}
    }
}

fn print_wan(w: &wan::WanInfo) {
    // Detected (this connection) or looked up (`wan --ip`, someone else's address).
    let own = !w.sources.is_empty();
    if own {
        println!("Public address:   {}  (confirmed by {})", w.ip, w.sources.join(", "));
        match w.local_ip {
            Some(l) if w.direct() => println!("Local address:    {l}  (this machine holds the public address)"),
            Some(l) => println!("Local address:    {l}  (behind NAT)"),
            None => {}
        }
    } else {
        println!("Address:          {}", w.ip);
    }
    let label = w.network_label();
    if !label.is_empty() {
        println!("Network:          {label}");
    }
    if let Some(p) = &w.bgp_prefix {
        println!("Announced prefix: {p}");
    }
    match wan::offer_range(w) {
        wan::RangeOffer::Offer { range, addresses, name } => {
            println!("Registered block: {range}  ({addresses} addresses, {name})");
            if own {
                println!("                  if this block is yours: scan --my-range --i-am-authorized");
            }
        }
        wan::RangeOffer::TooLarge { addresses, name } => {
            println!("Registered block: {addresses} addresses registered to {name}");
            if own {
                println!("                  larger than a /22, so treated as a provider block: --my-range will refuse it");
            }
        }
        wan::RangeOffer::Unknown => println!("Registered block: unknown"),
    }
    for n in &w.notes {
        println!("note: {n}");
    }
    if own {
        println!(
            "A scan of {} from this connection is an inside view. See the caveat in the report.",
            w.ip
        );
    }
}

fn scan(a: ScanArgs) -> Result<i32> {
    let mut target_text = a.target.join(",");
    let mut detected: Option<wan::WanInfo> = None;
    if a.my_ip || a.my_range {
        let w = wan::detect().map_err(|e| anyhow!("could not detect the public address: {e}"))?;
        if !a.output.json {
            print_wan(&w);
        }
        let add = if a.my_range {
            match wan::offer_range(&w) {
                wan::RangeOffer::Offer { range, .. } => range.to_string(),
                wan::RangeOffer::TooLarge { addresses, name } => {
                    return Err(anyhow!(ScopeError::NotAuthorized(format!(
                        "{} sits in a block of {addresses} addresses registered to {name}. That is a provider \
                         block, not yours. Use --my-ip, or name your own range with --target",
                        w.ip
                    ))))
                }
                wan::RangeOffer::Unknown => {
                    return Err(anyhow!(
                        "no registry record for {}: use --my-ip or name the range with --target",
                        w.ip
                    ))
                }
            }
        } else {
            w.ip.to_string()
        };
        if !target_text.is_empty() {
            target_text.push(',');
        }
        target_text.push_str(&add);
        detected = Some(w);
    }
    if a.my_lan {
        let nets = lan::detect();
        let net = match lan::offer(&nets) {
            lan::LanOffer::Offer(n) => n,
            lan::LanOffer::TooLarge(n) => {
                return Err(anyhow!(ScopeError::NotAuthorized(format!(
                    "this PC is on {} ({} addresses, adapter {}). That is too large to scan as one block: \
                     name the part you want with --target",
                    n.range,
                    n.range.len(),
                    n.interface
                ))))
            }
            lan::LanOffer::None => return Err(anyhow!("this PC has no private network address: name the range with --target")),
        };
        if !a.output.json {
            print_lan(&nets);
        }
        if !target_text.is_empty() {
            target_text.push(',');
        }
        target_text.push_str(&net.range.to_string());
    }
    if let Some(f) = &a.targets_file {
        let t = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
        target_text.push('\n');
        target_text.push_str(&t);
    }
    let org = contrascan_core::org::load().map_err(|e| anyhow!(e))?;
    let max_addresses = a.max_addresses.unwrap_or_else(|| match &org {
        Some((p, _)) => p.max_addresses.unwrap_or(DEFAULT_MAX_ADDRESSES),
        None => PUBLIC_MAX_ADDRESSES,
    });
    let targets = TargetSet::parse(&target_text, &a.exclude.join(","), max_addresses)?;
    let profile_id = a
        .profile
        .clone()
        .unwrap_or_else(|| if a.my_lan { "local-network" } else { "rapid-edge" }.to_string());
    let (port_label, ports) = resolve_ports(Some(&profile_id), a.ports.as_deref())?;

    // Private addresses are normally allowed without listing them (labs, your own bench).
    // --my-lan is different: the network this PC happens to be on has to be claimed.
    let mut auth = Authorization::new(!a.strict_scope && !a.my_lan);
    if let Some(f) = &a.scope_file {
        let t = std::fs::read_to_string(f).with_context(|| format!("read scope file {}", f.display()))?;
        auth.add_file_contents(&t, &format!("scope file {}", f.display()))?;
    }
    if !a.authorize.is_empty() {
        auth.add_spec(&a.authorize.join(","), "--authorize (command line)")?;
    }
    if a.i_am_authorized {
        let who = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "operator".into());
        let ranges: Vec<String> = targets.ranges().iter().map(|r| r.to_string()).collect();
        auth.add_spec(&ranges.join(","), &format!("attested by {who} (--i-am-authorized)"))?;
    }
    let mut caveats = Vec::new();
    if let Some(w) = &detected {
        if wan::vantage(Some(w), &targets) == wan::Vantage::Inside {
            caveats.push(wan::inside_caveat(w.ip));
        }
    }
    if lan::touches_local_network(&targets) {
        caveats.push(lan::local_view_note());
    }
    let baseline = match &a.baseline {
        Some(p) => Some(read_report(p)?),
        None => None,
    };

    let mut settings = match a.speed {
        Speed::Fast => SpeedProfile::Fast.settings(),
        Speed::Polite => SpeedProfile::Polite.settings(),
    };
    if let Some(c) = a.concurrency {
        settings.concurrency = c.max(1);
    }
    if let Some(r) = a.rate {
        settings.rate_limit_pps = r;
    }
    if let Some(t) = a.timeout_ms {
        settings.connect_timeout_ms = t.max(50);
    }
    settings.identify_services = !a.no_identify;

    let spec = JobSpec {
        label: a.label.clone(),
        targets,
        port_profile: port_label,
        ports,
        settings,
        intel: Some(active_intel(a.output.json)),
        caveats,
    };
    let confirmations = if a.no_confirmations {
        Vec::new()
    } else {
        let (store, warn) = contrascan_core::confirm::load();
        if let Some(w) = warn {
            eprintln!("warning: {w}");
        }
        store.items
    };
    let rt = runtime()?;
    rt.block_on(async {
        let h = start_job(spec, &auth)?;
        drive(h, &a.output, baseline.as_ref(), confirmations).await
    })
}

async fn drive(mut h: JobHandle, out: &OutputArgs, baseline: Option<&JobReport>, confirmations: Vec<Confirmation>) -> Result<i32> {
    let control = h.control.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\nstopping: no new probes; cancelling in-flight work...");
            control.stop();
        }
    });

    let mut rb = ReportBuilder {
        confirmations,
        ..Default::default()
    };
    let mut jsonl = String::new();
    let stdout = std::io::stdout();
    let live = std::io::stderr().is_terminal();
    if !out.json {
        eprintln!(
            "job {}: {} addresses x {} ports = {} probes [{}]",
            h.job.job_id,
            h.job.address_count,
            h.job.ports.len(),
            h.job.total_probes,
            h.job.settings.profile.label()
        );
        eprintln!("authorization: {}", h.job.authorization.join("; "));
    }
    while let Some(ev) = h.events.recv().await {
        rb.apply(&ev);
        let line = serde_json::to_string(&ev)?;
        if out.out.is_some() {
            jsonl.push_str(&line);
            jsonl.push('\n');
        }
        if out.json {
            let mut l = stdout.lock();
            writeln!(l, "{line}")?;
            l.flush()?;
            continue;
        }
        match &ev.event {
            Event::Progress { progress: p, .. } if live => {
                eprint!(
                    "\r{:5.1}%  {}/{}  open {}  closed {}  no-reply {}  {:.0} conn/s   ",
                    p.percent(),
                    p.completed,
                    p.total,
                    p.open,
                    p.closed,
                    p.filtered,
                    p.rate_pps
                );
            }
            Event::Service { observation: o, .. } => {
                if live {
                    eprint!("\r{:100}\r", "");
                }
                println!(
                    "OPEN  {:<21} {:<12} {}{}",
                    o.target(),
                    o.service.as_deref().unwrap_or("?"),
                    o.product.as_deref().unwrap_or(""),
                    o.version.as_deref().map(|v| format!(" {v}")).unwrap_or_default()
                );
            }
            Event::Assessment { assessment: a, .. } if a.outcome != Outcome::NoFindingForCompletedChecks => {
                if live {
                    eprint!("\r{:100}\r", "");
                }
                println!(
                    "  [{:<8}] {:<22} {} ({:?} confidence)",
                    a.severity.label(),
                    a.outcome.label(),
                    a.title,
                    a.confidence
                );
            }
            Event::Log { message, .. } => eprintln!("\n{message}"),
            _ => {}
        }
    }
    let summary = h.join.await.context("engine task")?;
    let report = rb.report().ok_or_else(|| anyhow!("no job events received"))?;

    if !out.json {
        eprintln!();
        println!("\n{}", summary_text(&report).replace("\r\n", "\n"));
    }
    if let Some(old) = baseline {
        let d = diff::diff_reports(old, &report);
        if !out.json {
            println!("\n{}", diff::diff_text(&d).replace("\r\n", "\n"));
        }
    }
    if let Some(dir) = &out.out {
        let d = dir.join(export_basename(&report));
        let files = write_dir_with(&d, &report, Some(&jsonl), baseline)?;
        eprintln!("wrote {} files to {} (fix-plan.md is the short version)", files.len(), d.display());
    }

    // A row the operator confirmed fixed on the host is not left to do while that applies.
    let serious = report.serious_open_findings() > 0;
    Ok(match summary.state {
        JobState::Stopped => 4,
        JobState::Failed => 1,
        _ if serious => 2,
        _ => 0,
    })
}

// ------------------------------------------------------------------ intel --

use contrascan_core::intel::{self, IntelPack, Signature, UpdateConfig, UpdatePolicy};
use contrascan_core::paths;
use std::sync::Arc;

fn update_config_path() -> PathBuf {
    paths::intel_cache_dir().join("update.json")
}

/// The command line never phones home unasked: until `intel config --policy`
/// is used, the feed is only contacted by `intel update`.
fn load_update_config() -> UpdateConfig {
    std::fs::read_to_string(update_config_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| UpdateConfig {
            policy: UpdatePolicy::Manual,
            ..Default::default()
        })
}

fn save_update_config(c: &UpdateConfig) -> Result<()> {
    std::fs::create_dir_all(paths::intel_cache_dir())?;
    std::fs::write(update_config_path(), serde_json::to_string_pretty(c)?)?;
    Ok(())
}

/// Active pack; runs a due auto-update first (policy on-launch / daily).
fn active_intel(quiet: bool) -> Arc<IntelPack> {
    let mut cfg = load_update_config();
    let keys = cfg.trusted_keys();
    let (pack, status) = intel::load_active(&paths::intel_cache_dir(), &keys);
    if cfg.due(chrono::Utc::now(), true) {
        cfg.last_check = Some(chrono::Utc::now().to_rfc3339());
        let _ = save_update_config(&cfg);
        match intel::update(&cfg, &paths::intel_cache_dir(), status.sequence, status.mitigations.sequence) {
            Ok(report) => {
                if !quiet && (report.changed() || report.problem()) {
                    eprintln!("intel: {}", report.summary());
                }
                if report.changed() {
                    return intel::load_active(&paths::intel_cache_dir(), &keys).0;
                }
            }
            Err(e) if !quiet => eprintln!("intel: update skipped: {e}"),
            Err(_) => {}
        }
    }
    pack
}

fn intel_cmd(c: IntelCmd) -> Result<i32> {
    match c {
        IntelCmd::Status => {
            let cfg = load_update_config();
            let (pack, st) = intel::load_active(&paths::intel_cache_dir(), &cfg.trusted_keys());
            let (cur, prev) = pack.kev_counts(chrono::Utc::now().date_naive());
            println!("Definitions  {} (sequence {})", st.pack_version, st.sequence);
            println!("Source       {}", st.source);
            println!(
                "Mitigations  {} (sequence {}, {} entries, {})",
                st.mitigations.pack_version, st.mitigations.sequence, st.mitigations.entries, st.mitigations.source
            );
            println!(
                "CISA KEV     catalog {} - {} entries ({} in the last {} days)",
                st.kev_catalog_version.as_deref().unwrap_or("none"),
                st.kev_entries,
                cur,
                pack.hot_window_days
            );
            let _ = prev;
            println!(
                "Rules        {} hot, {} risky",
                pack.rules_in(contrascan_core::Tier::Hot).len(),
                pack.rules_in(contrascan_core::Tier::Risky).len()
            );
            println!("Feed         {}", cfg.feed());
            println!(
                "Policy       {:?}   last check {}",
                cfg.policy,
                cfg.last_check.as_deref().unwrap_or("never")
            );
            let keys = cfg.trusted_keys();
            println!(
                "Trusted keys {}",
                if keys.is_empty() {
                    "none (downloaded packs are refused; the bundled packs are used)".to_string()
                } else {
                    keys.iter().map(|k| k.key_id.clone()).collect::<Vec<_>>().join(", ")
                }
            );
            Ok(0)
        }
        IntelCmd::Show { tier, json } => {
            let cfg = load_update_config();
            let (pack, _) = intel::load_active(&paths::intel_cache_dir(), &cfg.trusted_keys());
            let today = chrono::Utc::now().date_naive();
            let start = (today - chrono::Duration::days(pack.hot_window_days))
                .format("%Y-%m-%d")
                .to_string();
            let want = tier.as_deref().map(|t| t.replace('-', "_").to_ascii_lowercase());
            if json {
                println!("{}", serde_json::to_string_pretty(&*pack)?);
                return Ok(0);
            }
            let show = |t: &str| want.as_deref().map(|w| w == t).unwrap_or(true);
            for (t, tier) in [("hot", contrascan_core::Tier::Hot), ("risky", contrascan_core::Tier::Risky)] {
                if !show(t) {
                    continue;
                }
                println!("== {} ==", tier.label());
                for r in pack.rules_in(tier) {
                    println!("  {}  {}", r.cves.join(","), r.name);
                    println!(
                        "      KEV {}  exploited {}  ransomware {}",
                        r.kev_date_added.as_deref().unwrap_or("-"),
                        r.exploited_in_wild,
                        r.ransomware_use
                    );
                }
            }
            if show("exploited") {
                println!("== EXPLOITED (CISA KEV since {start}) ==");
                for k in pack.kev.iter().filter(|k| k.date_added >= start) {
                    println!(
                        "  {}  {}  {} {}{}",
                        k.date_added,
                        k.cve,
                        k.vendor,
                        k.product,
                        if k.ransomware { "  [ransomware]" } else { "" }
                    );
                }
            }
            if show("previously_exploited") {
                let n = pack.kev.iter().filter(|k| k.date_added < start).count();
                println!("== PREVIOUSLY EXPLOITED: {n} older KEV entries (use --json for all) ==");
            }
            Ok(0)
        }
        IntelCmd::Update { feed } => {
            let mut cfg = load_update_config();
            if let Some(f) = feed {
                cfg.feed_url = f;
            }
            let (_, st) = intel::load_active(&paths::intel_cache_dir(), &cfg.trusted_keys());
            cfg.last_check = Some(chrono::Utc::now().to_rfc3339());
            let r = intel::update(&cfg, &paths::intel_cache_dir(), st.sequence, st.mitigations.sequence);
            save_update_config(&cfg)?;
            let report = r.map_err(|e| anyhow!(e))?;
            println!("Feed {}", cfg.feed());
            println!("{}", report.summary());
            Ok(if report.problem() { 1 } else { 0 })
        }
        IntelCmd::Config { feed, policy, add_key } => {
            let mut cfg = load_update_config();
            if let Some(f) = feed {
                if !f.is_empty() && !f.starts_with("https://") {
                    return Err(anyhow!("feed must be an https:// URL"));
                }
                cfg.feed_url = f;
            }
            if let Some(p) = policy {
                cfg.policy = match p.as_str() {
                    "manual" => UpdatePolicy::Manual,
                    "on-launch" | "on_launch" => UpdatePolicy::OnLaunch,
                    "daily" => UpdatePolicy::Daily,
                    _ => return Err(anyhow!("policy must be manual, on-launch or daily")),
                };
            }
            if let Some(k) = add_key {
                intel::parse_trusted_keys(&k).map_err(|e| anyhow!(e))?;
                cfg.extra_trusted_keys.push_str(&format!("{k}\n"));
            }
            save_update_config(&cfg)?;
            println!("saved {}", update_config_path().display());
            Ok(0)
        }
        IntelCmd::Build {
            kev,
            curated,
            out,
            sequence,
            mitigations_curated,
            mitigations_out,
        } => {
            let kev: serde_json::Value = serde_json::from_slice(&std::fs::read(&kev)?)?;
            let curated = IntelPack::parse(&std::fs::read(&curated)?).map_err(|e| anyhow!(e))?;
            let now = chrono::Utc::now();
            let seq = sequence.unwrap_or_else(|| now.format("%Y%m%d%H%M").to_string().parse().unwrap_or(0));
            let pack = intel::build_pack(&curated, &kev, seq, now).map_err(|e| anyhow!(e))?;
            std::fs::write(&out, serde_json::to_string_pretty(&pack)? + "\n")?;
            let (cur, prev) = pack.kev_counts(now.date_naive());
            println!(
                "wrote {} - pack {} seq {} - {} rules, KEV {} ({} current, {} previous)",
                out.display(),
                pack.pack_version,
                pack.sequence,
                pack.rules.len(),
                pack.kev_catalog_version.as_deref().unwrap_or("?"),
                cur,
                prev
            );
            if mitigations_curated.is_file() {
                let cur =
                    contrascan_core::mitigations::MitigationPack::parse(&std::fs::read(&mitigations_curated)?).map_err(|e| anyhow!(e))?;
                // Guidance for a check the definitions do not have is a typo, not a feature.
                let known: std::collections::HashSet<String> = pack
                    .rules
                    .iter()
                    .map(|r| format!("UBX-INTEL-{}", r.id.to_ascii_uppercase()))
                    .chain(pack.families.iter().map(|f| format!("UBX-KEV-{}", f.id.to_ascii_uppercase())))
                    .collect();
                for m in &cur.mitigations {
                    if !known.contains(&m.check_id) && !m.check_id.starts_with("UBX-EXP-") && !m.check_id.starts_with("UBX-VER-") {
                        return Err(anyhow!("mitigation {} matches no rule or family in the definitions", m.check_id));
                    }
                }
                let m = contrascan_core::mitigations::build_pack(&cur, seq, now);
                std::fs::write(&mitigations_out, serde_json::to_string_pretty(&m)? + "\n")?;
                println!(
                    "wrote {} - mitigations {} seq {} - {} entries",
                    mitigations_out.display(),
                    m.pack_version,
                    m.sequence,
                    m.mitigations.len()
                );
            }
            Ok(0)
        }
        IntelCmd::Feed {
            definitions,
            mitigations,
            out,
            allow_unsigned,
        } => {
            let (d, m) = (std::fs::read(&definitions)?, std::fs::read(&mitigations)?);
            let manifest = intel::feed_manifest(&d, &m, chrono::Utc::now()).map_err(|e| anyhow!(e))?;
            std::fs::create_dir_all(&out)?;
            let keys = load_update_config().trusted_keys();
            for (src, bytes, name) in [
                (&definitions, &d, intel::FEED_DEFINITIONS),
                (&mitigations, &m, intel::FEED_MITIGATIONS),
            ] {
                std::fs::write(out.join(name), bytes)?;
                let sig_path = PathBuf::from(format!("{}.sig", src.display()));
                let dest = out.join(format!("{name}.sig"));
                match std::fs::read(&sig_path) {
                    Ok(sig_bytes) => {
                        let sig: Signature = serde_json::from_slice(&sig_bytes)?;
                        // A signature that does not match its pack must never be published.
                        let pinned: Vec<intel::TrustedKey> = keys.iter().filter(|k| k.key_id == sig.key_id).cloned().collect();
                        if pinned.is_empty() {
                            eprintln!("note: {name} is signed by '{}', which this build does not trust yet", sig.key_id);
                        } else {
                            intel::verify(bytes, &sig, &pinned).map_err(|e| anyhow!("{name}: {e}"))?;
                        }
                        std::fs::write(&dest, sig_bytes)?;
                    }
                    Err(_) if allow_unsigned => {
                        let _ = std::fs::remove_file(&dest);
                        eprintln!("note: {name} has no signature: clients will ignore it");
                    }
                    Err(_) => {
                        return Err(anyhow!(
                            "{} not found: sign the pack first, or pass --allow-unsigned",
                            sig_path.display()
                        ))
                    }
                }
            }
            std::fs::write(out.join(intel::FEED_MANIFEST), serde_json::to_string_pretty(&manifest)? + "\n")?;
            println!(
                "wrote feed to {} - definitions {} (seq {}), mitigations {} (seq {})",
                out.display(),
                manifest.definitions.pack_version,
                manifest.definitions.sequence,
                manifest.mitigations.pack_version,
                manifest.mitigations.sequence
            );
            Ok(0)
        }
        IntelCmd::Keygen { key_id, out_dir } => {
            let (secret, public) = intel::keygen();
            std::fs::create_dir_all(&out_dir)?;
            let sp = out_dir.join(format!("{key_id}.secret"));
            std::fs::write(&sp, &secret)?;
            std::fs::write(out_dir.join(format!("{key_id}.public")), format!("{key_id} {public}\n"))?;
            println!(
                "secret key: {} (keep it offline; its content is the INTEL_SIGNING_KEY secret of the feed workflow)",
                sp.display()
            );
            println!("add this line to data/intel/trusted-keys.txt:\n{key_id} {public}");
            Ok(0)
        }
        IntelCmd::Sign { pack, key, key_id } => {
            let secret = match key {
                Some(p) => std::fs::read_to_string(p)?,
                None => {
                    std::env::var("CONTRASCAN_INTEL_SIGNING_KEY").map_err(|_| anyhow!("pass --key or set CONTRASCAN_INTEL_SIGNING_KEY"))?
                }
            };
            let bytes = std::fs::read(&pack)?;
            // Only sign something a client would accept: a definitions or a mitigations pack.
            if let Err(e) = IntelPack::parse(&bytes) {
                contrascan_core::mitigations::MitigationPack::parse(&bytes).map_err(|m| {
                    anyhow!(
                        "{} is neither a definitions pack ({e}) nor a mitigations pack ({m})",
                        pack.display()
                    )
                })?;
            }
            let sig = intel::sign(&bytes, &secret, &key_id).map_err(|e| anyhow!(e))?;
            let sp = PathBuf::from(format!("{}.sig", pack.display()));
            std::fs::write(&sp, serde_json::to_string_pretty(&sig)?)?;
            println!("wrote {}", sp.display());
            Ok(0)
        }
        IntelCmd::Verify { pack } => {
            let bytes = std::fs::read(&pack)?;
            let sig: Signature = serde_json::from_slice(&std::fs::read(format!("{}.sig", pack.display()))?)?;
            let key = intel::verify(&bytes, &sig, &load_update_config().trusted_keys()).map_err(|e| anyhow!(e))?;
            println!("OK: signed by trusted key {key}");
            Ok(0)
        }
    }
}
