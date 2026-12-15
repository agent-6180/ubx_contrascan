//! Operator confirmations ("checked on the host, fixed"): which rows take one,
//! what it changes in reports, and when it stops applying. No network.

use chrono::{TimeZone, Utc};
use contrascan_core::confirm::{self, confirmable, ConfirmStore};
use contrascan_core::contracts::*;
use contrascan_core::export::{assessments_csv, summary_text, ReportBuilder};
use contrascan_core::fixplan::{fix_plan, fix_plan_markdown};

const NEMESIIS: &str = "UBX-INTEL-NEMESIIS";

fn base() -> JobReport {
    serde_json::from_str(include_str!("fixtures/report_min.json")).unwrap()
}

/// The fixture's HOT NemesIIS row: IIS 10.0 with classic ASP.NET, patch level unknown.
fn hot_row(r: &JobReport) -> Assessment {
    r.assessments
        .iter()
        .find(|a| a.check_id == NEMESIIS && a.outcome == Outcome::PotentiallyAffected)
        .cloned()
        .expect("fixture has the NemesIIS row")
}

fn row(r: &JobReport, check: &str) -> Assessment {
    r.assessments.iter().find(|a| a.check_id == check).cloned().expect(check)
}

fn confirmed(r: &JobReport) -> Confirmation {
    confirm::confirm(
        &hot_row(r),
        &r.services,
        "sam",
        "KB5099001 installed, checked in Windows Update history",
        Utc.with_ymd_and_hms(2026, 12, 15, 17, 0, 0).unwrap(),
    )
    .unwrap()
}

/// A report as the front ends build it, with the operator's confirmations considered.
fn rebuilt(r: JobReport, stored: Vec<Confirmation>) -> JobReport {
    let mut rb = ReportBuilder::from_report(r);
    rb.confirmations = stored;
    rb.report().unwrap()
}

fn hot_count(text: &str) -> Option<String> {
    text.lines().find(|l| l.contains("HOT RIGHT NOW")).map(str::to_string)
}

#[test]
fn only_patch_questions_can_be_confirmed() {
    let r = base();
    assert!(confirmable(&hot_row(&r)), "a named flaw whose patch state was not seen");
    assert!(
        confirmable(&row(&r, "UBX-KEV-EXCHANGE")),
        "a product family with known exploited CVEs"
    );

    let verified = row(&r, "UBX-VER-TLS-EXPIRED");
    assert!(!confirmable(&verified));
    let e = confirm::confirm(&verified, &r.services, "sam", "looked", Utc::now()).unwrap_err();
    assert!(e.contains("shows this directly"), "{e}");

    let exposure = row(&r, "UBX-EXP-TELNET");
    assert!(!confirmable(&exposure));
    let e = confirm::confirm(&exposure, &r.services, "sam", "looked", Utc::now()).unwrap_err();
    assert!(e.contains("exposure"), "{e}");

    let inconclusive = r
        .assessments
        .iter()
        .find(|a| a.check_id == NEMESIIS && a.outcome == Outcome::Inconclusive)
        .unwrap();
    assert!(!confirmable(inconclusive), "not a finding, nothing to confirm");
}

#[test]
fn a_note_saying_how_it_was_checked_is_required_and_kept_inert() {
    let r = base();
    let a = hot_row(&r);
    let e = confirm::confirm(&a, &r.services, "sam", "  \r\n ", Utc::now()).unwrap_err();
    assert!(e.contains("how it was checked"), "{e}");

    let c = confirm::confirm(&a, &r.services, "sam", "KB5099001\r\ninstalled\t today\u{7}", Utc::now()).unwrap();
    assert_eq!(c.note, "KB5099001 installed today", "one line, no control characters");
    let long = "x".repeat(5000);
    let c = confirm::confirm(&a, &r.services, "sam", &long, Utc::now()).unwrap();
    assert_eq!(c.note.chars().count(), confirm::NOTE_MAX);
    assert_eq!(c.observed, "Microsoft-IIS 10.0", "what the endpoint reported is recorded");
    assert_eq!(c.cves, vec!["CVE-2026-142748".to_string()]);
}

#[test]
fn a_confirmed_row_leaves_hot_and_stays_in_every_export() {
    let before = base();
    assert!(hot_count(&summary_text(&before)).unwrap().contains("3 item(s)"));
    assert!(before.confirmations.is_empty(), "a schema 1.1 report still reads");

    let r = rebuilt(base(), vec![confirmed(&before)]);
    assert_eq!(r.schema_version, "1.2");
    let a = hot_row(&r);
    assert!(r.confirmed_fixed(&a));
    // The scan result itself is untouched.
    assert_eq!(a, hot_row(&before));
    assert_eq!(a.intel.as_ref().unwrap().tier, Tier::Hot);

    let text = summary_text(&r);
    assert!(hot_count(&text).unwrap().contains("2 item(s)"), "{text}");
    assert!(text.contains("--- Confirmed fixed on the host (1) ---"));
    assert!(text.contains("Operator statements, not scan results."));
    assert!(text.contains("sam on 2026-12-15: KB5099001 installed"));
    assert!(text.contains("[HOT] [CRITICAL] NemesIIS"), "the row is still listed with its tier");
    assert!(text.contains("Operator: confirmed fixed on the host by sam on 2026-12-15"));

    let csv = assessments_csv(&r);
    assert!(csv
        .lines()
        .next()
        .unwrap()
        .ends_with("operator_confirmed_fixed,operator_confirmation_lapsed"));
    let line = csv
        .lines()
        .find(|l| l.contains(NEMESIIS) && l.contains("PotentiallyAffected"))
        .unwrap();
    assert!(line.starts_with("HOT,"), "{line}");
    assert!(line.contains("confirmed fixed on the host by sam on 2026-12-15"), "{line}");
    let unconfirmed = csv.lines().find(|l| l.contains("UBX-INTEL-EXCHANGE-OWA-XSS")).unwrap();
    assert!(unconfirmed.ends_with(",,"), "other rows carry no statement: {unconfirmed}");

    assert!(
        fix_plan(&r).iter().all(|g| g.check_id != NEMESIIS),
        "nothing left to do for the confirmed row"
    );
    assert!(fix_plan(&before).iter().any(|g| g.check_id == NEMESIIS));
    let md = fix_plan_markdown(&r);
    assert!(md.contains("## Confirmed fixed on the host"));
    assert!(md.contains("Operator statements, not scan results."));
    assert!(md.contains("KB5099001 installed"));

    let again: JobReport = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
    assert_eq!(again, r, "the statement travels inside report.json");
    // Opening that report elsewhere shows the same thing.
    let opened = ReportBuilder::from_report(again).report().unwrap();
    assert!(opened.confirmed_fixed(&hot_row(&opened)));
}

#[test]
fn it_lapses_when_the_check_lists_a_new_cve() {
    let c = confirmed(&base());
    let mut r = base();
    for a in r.assessments.iter_mut().filter(|a| a.check_id == NEMESIIS) {
        a.cves.push("CVE-2027-000001".into());
    }
    let r = rebuilt(r, vec![c]);
    let a = hot_row(&r);
    assert!(!r.confirmed_fixed(&a));
    let why = r.confirmation(&a).unwrap().lapsed.clone().unwrap();
    assert_eq!(why, "CVE-2027-000001 listed since it was confirmed");

    let text = summary_text(&r);
    assert!(hot_count(&text).unwrap().contains("3 item(s)"), "it is HOT again: {text}");
    assert!(text.contains("--- Confirmations that no longer apply (1) ---"));
    assert!(!text.contains("--- Confirmed fixed on the host"));
    assert!(fix_plan(&r).iter().any(|g| g.check_id == NEMESIIS), "back in the plan");
    assert!(fix_plan_markdown(&r).contains("**Confirm again:**"));
    assert!(assessments_csv(&r).contains("no longer applies: CVE-2027-000001 listed since it was confirmed"));
}

#[test]
fn it_lapses_when_the_service_reports_something_else() {
    let c = confirmed(&base());
    let a = hot_row(&base());

    let mut r = base();
    let svc = r.services.iter_mut().find(|s| s.port == a.port).unwrap();
    svc.version = Some("8.5".into());
    let r1 = rebuilt(r, vec![c.clone()]);
    assert_eq!(
        r1.confirmation(&a).unwrap().lapsed.as_deref(),
        Some("the service now reports Microsoft-IIS 8.5 (it reported Microsoft-IIS 10.0 when confirmed)")
    );

    let mut r = base();
    r.services.retain(|s| s.port != a.port);
    let r2 = rebuilt(r, vec![c.clone()]);
    assert_eq!(
        r2.confirmation(&a).unwrap().lapsed.as_deref(),
        Some("the service was not identified this time (it reported Microsoft-IIS 10.0 when confirmed)")
    );

    // Same product and version on the next scan: it still applies.
    let r3 = rebuilt(base(), vec![c]);
    assert!(r3.confirmed_fixed(&a));
}

#[test]
fn it_lapses_when_the_scan_shows_the_flaw_directly_and_drops_out_when_there_is_no_finding() {
    let c = confirmed(&base());
    let key = hot_row(&base());

    let mut r = base();
    for a in r.assessments.iter_mut().filter(|a| c.is_about(a)) {
        a.outcome = Outcome::VerifiedFinding;
    }
    let r = rebuilt(r, vec![c.clone()]);
    assert_eq!(
        r.confirmation(&key).unwrap().lapsed.as_deref(),
        Some("the scan now shows this directly")
    );

    let mut r = base();
    for a in r.assessments.iter_mut().filter(|a| c.is_about(a)) {
        a.outcome = Outcome::NotApplicable;
    }
    let r = rebuilt(r, vec![c.clone()]);
    assert!(r.confirmations.is_empty(), "nothing to say about a row that is not a finding");

    // A confirmation about an endpoint this scan did not cover is not carried either.
    let mut r = base();
    r.assessments.retain(|a| !c.is_about(a));
    assert!(rebuilt(r, vec![c]).confirmations.is_empty());
}

#[test]
fn a_new_job_keeps_the_confirmations_it_was_given() {
    let c = confirmed(&base());
    let mut rb = ReportBuilder {
        confirmations: vec![c.clone()],
        ..Default::default()
    };
    rb.apply(&EventEnvelope {
        schema_version: SCHEMA_VERSION.into(),
        seq: 1,
        at: Utc::now(),
        event: Event::JobStarted { job: base().job },
    });
    assert_eq!(rb.confirmations, vec![c.clone()]);
    assert!(rb.assessments.is_empty());
    // Live view, before the report is built: the same answer row by row.
    let a = hot_row(&base());
    rb.services = base().services;
    rb.assessments = base().assessments;
    assert!(rb.confirmed_fixed(&a));
    assert!(!rb.confirmed_fixed(&row(&base(), "UBX-INTEL-EXCHANGE-OWA-XSS")));
}

#[test]
fn the_store_round_trips_and_an_unreadable_file_is_set_aside_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested").join(confirm::CONFIRM_FILE);
    let (empty, warn) = confirm::load_from(&path);
    assert!(empty.items.is_empty() && warn.is_none(), "no file is an empty store");

    let r = base();
    let c = confirmed(&r);
    let mut store = ConfirmStore::default();
    store.put(c.clone());
    // Confirming the same row again replaces the statement.
    let mut newer = c.clone();
    newer.note = "rechecked after reboot".into();
    newer.lapsed = Some("never stored".into());
    store.put(newer);
    assert_eq!(store.items.len(), 1);
    assert_eq!(store.get(NEMESIIS, c.ip, c.port).unwrap().note, "rechecked after reboot");
    confirm::save_to(&path, &store).unwrap();

    let (back, warn) = confirm::load_from(&path);
    assert!(warn.is_none());
    assert_eq!(back.schema, confirm::CONFIRM_SCHEMA);
    assert_eq!(back.items.len(), 1);
    assert!(back.items[0].lapsed.is_none(), "why it lapsed is worked out per scan, never stored");

    assert_eq!(store.remove(NEMESIIS, c.ip, c.port), 1);
    assert_eq!(store.remove(NEMESIIS, c.ip, c.port), 0);

    std::fs::write(&path, "{ not json").unwrap();
    let (empty, warn) = confirm::load_from(&path);
    assert!(empty.items.is_empty());
    let warn = warn.expect("the operator is told");
    assert!(warn.contains("set aside"), "{warn}");
    assert!(!path.exists());
    let aside = path.with_extension("unreadable.json");
    assert_eq!(std::fs::read_to_string(aside).unwrap(), "{ not json");
}
