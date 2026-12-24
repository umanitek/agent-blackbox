//! The v1 routes (engine-sdk §14): the path table, the fallback to the old shield routes on a 404 or an older
//! engine's 403 (never another refusal),
//! the signed plan request and the token-free v1 report — each against a local stand-in server.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::stand_in::{Answer, Seen, StandIn};
use super::*;

const KEY: [u8; 32] = [7u8; 32];
const TIMEOUT: Duration = Duration::from_secs(5);
const NETWORK_PLAN: &str = "/api/shields/network-shield/api/enforcement";
const NETWORK_PLAN_V1: &str = "/api/v1/helper/plans/network";
const NETWORK_REPORT: &str = "/api/shields/network-shield/api/enforcer-report";
const NETWORK_REPORT_V1: &str = "/api/v1/helper/reports/network";
const PLAN: &[u8] = br#"{"version":"v1"}"#;

/// A link holding [`KEY`], in a folder of its own named *name*.
fn keyed_link(name: &str) -> Link {
    let dir = std::env::temp_dir().join(format!("bb-link-v1-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    crate::private_files::write(&dir.join(KEY_FILE), &KEY).unwrap();
    let link = Link::new(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    link
}

/// A link that may report now (as after a verified plan exchange).
fn reporting_link(name: &str) -> Link {
    let mut link = keyed_link(name);
    link.verified_at = Some(Instant::now());
    link
}

/// The plan for *seen* when its path is *v1_status*'s v1 route: that status (200 = a signed plan);
/// every other path gets a signed plan.
fn plans(v1_status: u16) -> impl Fn(&Seen) -> Answer {
    move |seen: &Seen| match (seen.path.starts_with("/api/v1/"), v1_status) {
        (true, 200) | (false, _) => Answer::signed_plan(&KEY, seen, PLAN),
        (true, status) => Answer::status(status),
    }
}

/// The vector the plugin checks too (helper_link.py, the v1 plan request, engine-sdk §14.2.5).
#[test]
fn a_shared_vector_matches_the_plugin_for_a_plan_request() {
    assert_eq!(sign_plan_request(&KEY, "GET", NETWORK_PLAN_V1, 1_700_000_000, "00112233445566778899aabbccddeeff"),
               "9a739fd2716d989234f6e7d618168b59b2052b74eb389426480c20c384d34fa7");
    assert_ne!(sign_plan_request(&KEY, "GET", "/api/v1/helper/plans/files", 1_700_000_000, "00112233445566778899aabbccddeeff"),
               sign_plan_request(&KEY, "GET", NETWORK_PLAN_V1, 1_700_000_000, "00112233445566778899aabbccddeeff"));
}

/// Every old route appears once with a v1 route of the helper's own tag; plans are plans, reports reports.
#[test]
fn the_table_pairs_each_old_route_with_one_v1_route() {
    let olds: std::collections::HashSet<_> = V1_ROUTES.iter().map(|(old, _)| old).collect();
    let news: std::collections::HashSet<_> = V1_ROUTES.iter().map(|(_, new)| new).collect();
    assert_eq!((olds.len(), news.len()), (V1_ROUTES.len(), V1_ROUTES.len()));
    for (old, new) in V1_ROUTES {
        assert!(old.starts_with("/api/shields/") && new.starts_with("/api/v1/helper/"), "{old} → {new}");
        let report = ["report", "collection"].iter().any(|word| old.contains(word));
        assert_eq!(new.starts_with("/api/v1/helper/reports/"), report, "{old} → {new}");
    }
}

/// v1 answers: its signed plan is taken, the old route is never asked, and the request is signed
/// over GET, the v1 path without its query, its time and the SAME nonce its query carries.
#[test]
fn a_v1_plan_is_taken_from_v1_with_a_signed_request_and_the_old_route_is_never_asked() {
    let server = StandIn::start(plans(200));
    let mut link = keyed_link("v1-plan");
    let fetched: Fetched<Value> = link.plan_from(&server.base, NETWORK_PLAN, "have=abc", TIMEOUT);
    assert!(matches!(fetched, Fetched::Plan(_)), "{fetched:?}");
    assert!(link.may_report(), "a verified v1 plan proves the key");
    assert_eq!(server.paths(), [NETWORK_PLAN_V1]);
    let seen = &server.seen()[0];
    assert_eq!(seen.method, "GET");
    assert!(seen.query.starts_with("have=abc&nonce="), "{}", seen.query);
    let nonce = seen.param("nonce").unwrap();
    assert_eq!(seen.header(HELPER_NONCE_HEADER), Some(nonce.as_str()), "the header's nonce is the query's");
    let ts: u64 = seen.header(HELPER_TIMESTAMP_HEADER).unwrap().parse().unwrap();
    assert!(ts.abs_diff(crate::state::now()) <= 5);
    assert_eq!(seen.header(HELPER_SIGNATURE_HEADER), Some(sign_plan_request(&KEY, "GET", NETWORK_PLAN_V1, ts, &nonce).as_str()));
}

/// An older engine (no v1 route, 404): the old route answers, its signed plan is taken, its request
/// carries no request signature (as today), and later plans go straight to it until the window passes.
#[test]
fn a_v1_404_falls_back_to_the_old_route_once_and_remembers_for_a_while() {
    let server = StandIn::start(plans(404));
    let mut link = keyed_link("v1-404");
    let fetched: Fetched<Value> = link.plan_from(&server.base, NETWORK_PLAN, "", TIMEOUT);
    assert!(matches!(fetched, Fetched::Plan(_)), "{fetched:?}");
    assert_eq!(server.paths(), [NETWORK_PLAN_V1, NETWORK_PLAN]);
    assert_eq!(server.seen()[1].header(HELPER_SIGNATURE_HEADER), None, "the old route's request is as today");
    let _: Fetched<Value> = link.plan_from(&server.base, NETWORK_PLAN, "", TIMEOUT);
    assert_eq!(server.paths().len(), 3);
    assert_eq!(server.paths()[2], NETWORK_PLAN, "v1 is remembered missing");
    link.routes.forget_after(V1_RETRY_AFTER + Duration::from_secs(1));
    let _: Fetched<Value> = link.plan_from(&server.base, NETWORK_PLAN, "", TIMEOUT);
    assert_eq!(server.paths()[3], NETWORK_PLAN_V1, "after the window v1 is asked again");
}

/// A refusal of the request itself is final: a fallback on a 401 (the engine's helper_link refusing
/// the signature) or a 5xx would let a squatter answering v1 send the helper to a route of its choosing.
#[test]
fn a_v1_refusal_other_than_no_v1_is_refused_and_the_old_route_is_never_asked() {
    for status in [401, 500] {
        let server = StandIn::start(plans(status));
        let mut link = keyed_link(&format!("v1-{status}"));
        let fetched: Fetched<Value> = link.plan_from(&server.base, NETWORK_PLAN, "", TIMEOUT);
        assert!(matches!(fetched, Fetched::Refused(ref why) if why.contains(&status.to_string())), "{status}: {fetched:?}");
        assert_eq!(server.paths(), [NETWORK_PLAN_V1], "{status}");
        assert!(!link.may_report());
    }
}

/// A v1 report is signed and carries no session token (§14.2.1: the helper is proven by its
/// signature, never the person's bearer), so no session is asked for; the old route is never sent it.
#[test]
fn a_v1_report_is_signed_sent_without_a_token_and_never_to_the_old_route() {
    let server = StandIn::start(|_: &Seen| Answer::json("{}"));
    let mut link = reporting_link("v1-report");
    assert!(link.post_to(&server.base, NETWORK_REPORT, &json!({"running": true}), TIMEOUT));
    assert_eq!(server.paths(), [NETWORK_REPORT_V1]);
    let seen = &server.seen()[0];
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.header("X-Blackbox-Token"), None);
    let (ts, nonce) = (seen.header(HELPER_TIMESTAMP_HEADER).unwrap().parse().unwrap(), seen.header(HELPER_NONCE_HEADER).unwrap());
    assert_eq!(seen.header(HELPER_SIGNATURE_HEADER), Some(sign_report(&KEY, ts, nonce, &seen.body).as_str()));
}

/// An older engine: a v1 404 sends the report to the old route, as today (session, token, signature).
#[test]
fn a_v1_report_404_goes_to_the_old_route_as_today() {
    let server = StandIn::start(|seen: &Seen| match seen.path.as_str() {
        NETWORK_REPORT_V1 => Answer::status(404),
        "/api/session" => Answer::json(r#"{"token":"t0"}"#),
        _ => Answer::json("{}"),
    });
    let mut link = reporting_link("v1-report-404");
    assert!(link.post_to(&server.base, NETWORK_REPORT, &json!({"running": true}), TIMEOUT));
    assert_eq!(server.paths(), [NETWORK_REPORT_V1, "/api/session", NETWORK_REPORT]);
    let old = &server.seen()[2];
    assert_eq!(old.header("X-Blackbox-Token"), Some("t0"));
    assert!(old.header(HELPER_SIGNATURE_HEADER).is_some());
    assert!(link.post_to(&server.base, NETWORK_REPORT, &json!({"running": true}), TIMEOUT));
    assert_eq!(server.paths().last().map(String::as_str), Some(NETWORK_REPORT), "v1 is remembered missing");
}

/// A v1 401 is tried once more (a fresh time and nonce), then not delivered; a 5xx counts as today;
/// neither ever reaches the old route.
#[test]
fn a_v1_report_refusal_other_than_no_v1_never_reaches_the_old_route() {
    for (status, delivered, tries) in [(401, false, 2), (500, true, 1)] {
        let server = StandIn::start(move |seen: &Seen| if seen.path == NETWORK_REPORT_V1 { Answer::status(status) } else { Answer::json("{}") });
        let mut link = reporting_link(&format!("v1-report-{status}"));
        assert_eq!(link.post_to(&server.base, NETWORK_REPORT, &json!({}), TIMEOUT), delivered, "{status}");
        assert_eq!(server.paths(), vec![NETWORK_REPORT_V1; tries], "{status}");
    }
}

/// An engine from before v1 whose session gate refuses an unknown /api/v1/ path with a 403 (it asks
/// a token of every read and change it does not know) has no v1 either: seen on the Linux test
/// droplet, where the new helper got no plan at all from a 1.9.2 candidate. A plan read goes to the
/// old route, and a report too, as on a 404.
#[test]
fn a_v1_403_from_an_engine_without_v1_falls_back_like_a_404() {
    let server = StandIn::start(plans(403));
    let mut link = keyed_link("v1-403");
    let fetched: Fetched<Value> = link.plan_from(&server.base, NETWORK_PLAN, "", TIMEOUT);
    assert!(matches!(fetched, Fetched::Plan(_)), "{fetched:?}");
    assert_eq!(server.paths(), [NETWORK_PLAN_V1, NETWORK_PLAN]);

    let reports = StandIn::start(|seen: &Seen| match seen.path.as_str() {
        NETWORK_REPORT_V1 => Answer::status(403),
        "/api/session" => Answer::json(r#"{"token":"t0"}"#),
        _ => Answer::json("{}"),
    });
    let mut link = reporting_link("v1-report-403");
    assert!(link.post_to(&reports.base, NETWORK_REPORT, &json!({"running": true}), TIMEOUT));
    assert_eq!(reports.paths(), [NETWORK_REPORT_V1, "/api/session", NETWORK_REPORT]);
}
