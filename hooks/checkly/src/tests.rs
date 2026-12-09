// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "checkly-secret";

// The fixtures are [`TEMPLATE`] rendered by Handlebars 4 as the docs say
// Checkly fills it in (values escaped for JSON, `CHECK_ERROR_MESSAGE`
// HTML-escaped too). Their values are the docs' examples where the docs
// give one: the alert title `Check "My API check" has failed`, the check id
// and link of the SSL alert example, the `$UUID` helper's UUID as a result
// id, `GET https://api.example.com/users?page=2`, `N. California`,
// `us-east-1`, the tags `team:payments` and `env=prod`, the heartbeat
// `Nightly backup` (`HEARTBEAT`, `FAILING`, `2026-11-09 00:30:21`), and the
// SSL alert for `api.checklyhq.com` in 14 days. The docs give no example of
// the others (start time, status 503, the browser check, its error, group,
// AI analysis, the heartbeat's ids and title): those are written for the
// test.
const API: &str = include_str!("../fixtures/api-failure.json");
const BROWSER: &str = include_str!("../fixtures/browser-failure.json");
const HEARTBEAT: &str = include_str!("../fixtures/heartbeat-failure.json");
const SSL: &str = include_str!("../fixtures/ssl.json");
/// The docs' own example of a rendered heartbeat alert, whose template
/// writes `check`, `type`, `alertType`, `state` and `startedAt` as
/// [`TEMPLATE`] does.
const DOCS_HEARTBEAT: &str = include_str!("../fixtures/docs-heartbeat.json");

/// A request with `signature` to a registration with `inputs` (and the
/// secret [`SECRET`]).
fn delivery(signature: Option<&str>, body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("secret".into(), json!(SECRET));
    all.extend(inputs.as_object().cloned().unwrap_or_default());
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: signature
                .map(|sig| ("x-checkly-signature".to_owned(), vec![sig.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: String::new(),
    }
}

/// `body`, signed with [`SECRET`], to a registration with `inputs`.
fn send(body: &str, inputs: &Value) -> Output {
    let signature = hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes());
    handle(&delivery(Some(&signature), body, inputs))
}

/// `fixture` with `change` made to it.
fn changed(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(fixture).unwrap();
    change(&mut body);
    body.to_string()
}

/// `fixture` with the alert type `alert_type`.
fn of_type(fixture: &str, alert_type: &str) -> String {
    changed(fixture, |body| body["alertType"] = json!(alert_type))
}

/// The single event of an accepted request, which the manifest must declare.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{} is not in the manifest",
        event.name
    );
    event
}

fn none(output: &Output) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, "");
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

const BAD_SIGNATURE: &str = "x-checkly-signature does not match the webhook secret";
const NOT_JSON: &str = "the body is not JSON: give the alert channel the hook's body template";

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).to_owned(),
            a: (*a).to_owned(),
        })
        .collect()
}

#[test]
fn declares_its_inputs_and_events() {
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert_eq!(icon, json!(svg_icon(include_str!("../icon.svg"))));
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "checkly", "version": "1.0.2", "icon": null,
            "description": "Checks: failed, degraded, recovered; SSL certificates about to expire. Checks the x-checkly-signature of a webhook alert channel.",
            "inputs": [
                {"name": "secret", "label": "Webhook secret: the same value as the alert channel's Webhook secret", "type": "string", "secret": true, "required": true},
                {"name": "checks", "label": "Check names (empty is every check)", "placeholder": "My API check, Checkout flow", "type": "array", "items": "string"},
                {"name": "groups", "label": "Group names (empty is every check; heartbeat monitors have none)", "placeholder": "Production", "type": "array", "items": "string"},
                {"name": "tags", "label": "Tags, as written on the check or its group (empty is every check; one is enough)", "placeholder": "team:payments, env=prod", "type": "array", "items": "string"},
                {"name": "reminders", "label": "Write reminders too (a failing check alerts again)", "type": "boolean"},
            ],
            "events": [
                {"name": "check.failed", "description": "A check failed"},
                {"name": "check.degraded", "description": "A check degraded"},
                {"name": "check.recovered", "description": "A check recovered"},
                {"name": "certificate.expiring", "description": "A check's SSL certificate is about to expire"},
            ],
        })
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

/// Checkly sends a recovery from degraded (`ALERT_DEGRADED_RECOVERY`, which
/// writes `check.recovered`) only to a channel that has **a check degrades**
/// selected too: "Degraded recoveries (`ALERT_DEGRADED_RECOVERY`) also need
/// **Degradation** selected"
/// (<https://www.checklyhq.com/docs/communicate/alerts/overview/>). So that
/// box sends `check.recovered` as well, and a host keeps it ticked for a
/// route of `check.recovered`.
#[test]
fn the_degrades_box_also_sends_a_recovery_from_degraded() {
    let file: Value = serde_json::from_str(include_str!("../hook.json")).unwrap();
    let sends = |name: &str| {
        file["setup"]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|step| step["events"].as_array())
            .flatten()
            .find(|tick| tick["name"] == name)
            .map(|tick| tick["sends"].clone())
    };
    assert_eq!(
        sends("a check degrades"),
        Some(json!(["check.degraded", "check.recovered"]))
    );
    assert_eq!(sends("a check recovers"), Some(json!(["check.recovered"])));
    let recovered = one(send(&of_type(API, "ALERT_DEGRADED_RECOVERY"), &json!({})));
    assert_eq!(recovered.name, "check.recovered");
}

#[test]
fn hook_json_setup_shows_exactly_the_payload_template() {
    assert_eq!(
        hook_file::setup_templates(env!("CARGO_MANIFEST_DIR")),
        [TEMPLATE]
    );
}

#[test]
fn the_icon_is_a_plain_svg() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    // No script, event handler, link or external reference.
    for unsafe_part in ["<script", " on", "href", "url(", "http:", "https:"] {
        assert!(
            !svg.replace("http://www.w3.org/2000/svg", "")
                .contains(unsafe_part),
            "{unsafe_part}"
        );
    }
}

#[test]
fn the_readme_gives_the_template() {
    let lines = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
    let readme = lines(include_str!("../README.md"));
    assert!(readme.contains(&lines(TEMPLATE)));
    assert!(readme.contains("**Webhook secret**"));
}

// The docs give no signature to test against; this one is from
// `openssl dgst -sha256 -hmac checkly-secret < fixtures/api-failure.json`.
#[test]
fn checks_the_signature_of_the_raw_body() {
    let signature = "9d5e3944c8a1fe47a9819fbdd1a8df6ce9890839bb61d9e514ef11fdf373277d";
    let event = one(handle(&delivery(Some(signature), API, &json!({}))));
    assert_eq!(event.name, "check.failed");
    // In any case, with spaces around it.
    let upper = format!(" {} ", signature.to_ascii_uppercase());
    one(handle(&delivery(Some(&upper), API, &json!({}))));
    // The same body parsed and written again is other bytes.
    let reserialized = serde_json::from_str::<Value>(API).unwrap().to_string();
    rejected(
        &handle(&delivery(Some(signature), reserialized, &json!({}))),
        BAD_SIGNATURE,
    );
}

#[test]
fn a_request_without_the_signature_is_rejected() {
    rejected(&handle(&delivery(None, API, &json!({}))), BAD_SIGNATURE);
    rejected(&handle(&delivery(Some(""), API, &json!({}))), BAD_SIGNATURE);
    rejected(
        &handle(&delivery(Some("not hex"), API, &json!({}))),
        BAD_SIGNATURE,
    );
}

#[test]
fn the_secret_is_needed() {
    // An empty secret signs nothing: Checkly sends no signature without one.
    let signature = hmac_sha256_hex(b"", API.as_bytes());
    for secret in [json!(""), json!(null)] {
        let input = delivery(Some(&signature), API, &json!({"secret": secret}));
        rejected(&handle(&input), BAD_SIGNATURE);
    }
}

#[test]
fn a_body_that_is_not_json_is_rejected() {
    // Checkly sends a template that does not render JSON as form data.
    let body = "check=My API check&type=ALERT_FAILURE";
    rejected(&send(body, &json!({})), NOT_JSON);
}

#[test]
fn a_body_the_template_did_not_write_writes_nothing() {
    for body in ["{}", "[]", "\"Check failed\"", r#"{"alertType": 1}"#] {
        none(&send(body, &json!({})));
    }
}

#[test]
fn other_alert_types_write_nothing() {
    for alert_type in ["", "ALERT_REMINDER", "alert_failure", "FAILURE"] {
        none(&send(&of_type(API, alert_type), &json!({})));
    }
}

#[test]
fn an_api_check_failed() {
    let event = one(send(API, &json!({})));
    assert_eq!(event.name, "check.failed");
    assert_eq!(event.subject, "Checkly failed: My API check");
    assert_eq!(
        event.dedup_key,
        "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d/ALERT_FAILURE/0"
    );
    assert_eq!(
        text(&event),
        "Check \"My API check\" has failed\n\
         Check: My API check (API)\n\
         Tags: team:payments, env=prod\n\
         Started: 2026-07-24T10:15:00.000Z\n\
         Location: N. California (us-east-1)\n\
         Request: GET https://api.example.com/users?page=2\n\
         Response: 503 Service Unavailable\n\
         Result: http://app-test.checklyhq.com/checks/08437f9c-df8c-45ed-975a-a3f9e24d626d"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which check?", "My API check"),
            (
                "What is the check's id?",
                "08437f9c-df8c-45ed-975a-a3f9e24d626d"
            ),
            ("What kind of check?", "API"),
            ("Which tags?", "team:payments, env=prod"),
            ("What did it answer?", "503 Service Unavailable"),
            ("Where did it run?", "N. California (us-east-1)"),
            ("When did the run start?", "2026-07-24T10:15:00.000Z"),
            (
                "Where is the result?",
                "http://app-test.checklyhq.com/checks/08437f9c-df8c-45ed-975a-a3f9e24d626d"
            ),
        ])
    );
}

#[test]
fn a_browser_check_failed_with_its_error_unescaped() {
    let event = one(send(BROWSER, &json!({})));
    assert_eq!(event.name, "check.failed");
    assert_eq!(event.subject, "Checkly failed: Checkout flow");
    assert_eq!(
        text(&event),
        "Check \"Checkout flow\" has failed\n\
         Check: Checkout flow (BROWSER)\n\
         Group: Shop\n\
         Tags: team:payments\n\
         Started: 2026-07-24T10:15:00.000Z\n\
         Location: N. California (us-west-1)\n\
         Response time: 8412 ms\n\
         Error: Error: expect(locator).toHaveText(expected) Expected: \"Order placed\" Received: \"Cart & checkout\"\n\
         Root cause: The checkout page renders the cart again after the order request returns a 500.\n\
         Analysis: https://app.checklyhq.com/accounts/a/rca/r1\n\
         Result: https://app.checklyhq.com/checks/5e3d9a2c-1f4b-4c8e-9a7d-2b6f0c1e8d34/results/c1a7f3e2-8b4d-4f6a-9e2c-7d5b3a1f0e98"
    );
    let answers: Vec<_> = event.faq.iter().map(|f| f.q.as_str()).collect();
    assert_eq!(
        answers,
        [
            "Which check?",
            "What is the check's id?",
            "What kind of check?",
            "Which group?",
            "Which tags?",
            "What went wrong?",
            "Where did it run?",
            "When did the run start?",
            "What is the likely cause?",
            "Where is the result?",
        ]
    );
}

#[test]
fn a_heartbeat_failed() {
    let event = one(send(HEARTBEAT, &json!({})));
    assert_eq!(event.name, "check.failed");
    assert_eq!(event.subject, "Checkly failed: Nightly backup");
    assert_eq!(
        event.dedup_key,
        "2d4f6a8c-0e1b-4c3d-9f5a-7b8c9d0e1f2a/ALERT_FAILURE/0"
    );
    assert_eq!(
        text(&event),
        "Heartbeat \"Nightly backup\" has failed\n\
         Check: Nightly backup (HEARTBEAT)\n\
         State: FAILING\n\
         Started: 2026-11-09 00:30:21"
    );
}

#[test]
fn the_docs_heartbeat_example_fails_without_a_dedup_key() {
    // It writes no result id, title or check id.
    let event = one(send(DOCS_HEARTBEAT, &json!({})));
    assert_eq!(event.name, "check.failed");
    assert_eq!(event.subject, "Checkly failed: Nightly backup");
    assert_eq!(event.dedup_key, "");
    assert_eq!(
        text(&event),
        "Checkly failed: Nightly backup\n\
         Check: Nightly backup (HEARTBEAT)\n\
         State: FAILING\n\
         Started: 2026-11-09 00:30:21"
    );
}

#[test]
fn a_check_degraded() {
    let body = changed(API, |body| {
        body["alertType"] = json!("ALERT_DEGRADED");
        body["title"] = json!("Check \"My API check\" has degraded");
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(event.name, "check.degraded");
    assert_eq!(event.subject, "Checkly degraded: My API check");
    assert_eq!(
        event.dedup_key,
        "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d/ALERT_DEGRADED/0"
    );
    assert!(text(&event).starts_with("Check \"My API check\" has degraded\n"));
}

#[test]
fn a_check_recovered_from_failing_or_degraded() {
    for (alert_type, from) in [
        ("ALERT_RECOVERY", "failing"),
        ("ALERT_DEGRADED_RECOVERY", "degraded"),
    ] {
        let body = changed(API, |body| {
            body["alertType"] = json!(alert_type);
            body["title"] = json!("Check \"My API check\" has recovered");
            body["statusCode"] = json!("200");
            body["statusText"] = json!("OK");
        });
        let event = one(send(&body, &json!({})));
        assert_eq!(event.name, "check.recovered");
        assert_eq!(event.subject, "Checkly recovered: My API check");
        assert_eq!(
            event.dedup_key,
            format!("9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d/{alert_type}/0")
        );
        assert!(
            text(&event).contains(&format!(
                "Tags: team:payments, env=prod\nRecovered from: {from}\n"
            )),
            "{}",
            text(&event)
        );
        assert!(text(&event).contains("Response: 200 OK\n"));
    }
}

#[test]
fn an_ssl_certificate_expiring() {
    let event = one(send(SSL, &json!({})));
    assert_eq!(event.name, "certificate.expiring");
    assert_eq!(
        event.subject,
        "Checkly: certificate for api.checklyhq.com expires in 14 days"
    );
    assert_eq!(
        event.dedup_key,
        "3e5a7c9e-1f2b-4d6a-8c0e-2f4a6c8e0b1d/ALERT_SSL/0"
    );
    assert_eq!(
        text(&event),
        "The SSL certificate for api.checklyhq.com will expire in 14 days\n\
         Check: My API check (API)\n\
         Tags: team:payments, env=prod\n\
         Started: 2026-07-24T10:15:00.000Z\n\
         Certificate: api.checklyhq.com, expires in 14 days\n\
         Result: http://app-test.checklyhq.com/checks/08437f9c-df8c-45ed-975a-a3f9e24d626d"
    );
    assert!(event.faq.contains(
        &faq(&[(
            "Which certificate?",
            "api.checklyhq.com, expires in 14 days"
        )])[0]
    ));
}

#[test]
fn an_ssl_alert_says_what_it_has() {
    let no_days = changed(SSL, |body| body["sslDaysRemaining"] = json!(""));
    let event = one(send(&no_days, &json!({})));
    assert_eq!(
        event.subject,
        "Checkly: certificate for api.checklyhq.com expires"
    );
    assert!(text(&event).contains("\nCertificate: api.checklyhq.com\n"));
    let no_domain = changed(SSL, |body| {
        body["sslDomain"] = json!("");
        body["check"] = json!("");
        body["title"] = json!("");
    });
    let event = one(send(&no_domain, &json!({})));
    assert_eq!(event.subject, "Checkly certificate expiring: a check");
    assert!(
        text(&event).starts_with("Checkly certificate expiring: a check\nCheck: API\n"),
        "{}",
        text(&event)
    );
}

#[test]
fn reads_numbers_and_booleans_as_text() {
    let body = changed(API, |body| {
        body["statusCode"] = json!(503);
        body["reminderSequence"] = json!(0);
        body["isReminder"] = json!(false);
        body["check"] = json!(["not", "text"]);
        body["type"] = json!("");
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(
        event.dedup_key,
        "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d/ALERT_FAILURE/0"
    );
    assert_eq!(event.subject, "Checkly failed: a check");
    assert!(text(&event).contains("\nResponse: 503 Service Unavailable\n"));
    assert!(!text(&event).contains("Check:"));
}

#[test]
fn a_check_without_a_type_or_parts_of_a_line() {
    let body = changed(API, |body| {
        body["type"] = json!("");
        body["region"] = json!("");
        body["requestMethod"] = json!("");
        body["statusText"] = json!("");
        body["responseTime"] = json!("120");
    });
    let event = one(send(&body, &json!({})));
    assert!(
        text(&event).contains(
            "Check: My API check\n\
             Tags: team:payments, env=prod\n\
             Started: 2026-07-24T10:15:00.000Z\n\
             Location: N. California\n\
             Request: https://api.example.com/users?page=2\n\
             Response: 503\n\
             Response time: 120 ms\n"
        ),
        "{}",
        text(&event)
    );
    let body = changed(API, |body| {
        body["location"] = json!("");
        body["statusCode"] = json!("");
    });
    let event = one(send(&body, &json!({})));
    assert!(
        text(&event).contains("Location: us-east-1\nRequest: GET https://api.example.com/users?page=2\nResponse: Service Unavailable\n"),
        "{}",
        text(&event)
    );
}

#[test]
fn reminders_are_written_only_when_asked_for() {
    let reminder = changed(API, |body| {
        body["isReminder"] = json!("true");
        body["reminderSequence"] = json!("2");
        body["resultId"] = json!("1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f");
    });
    none(&send(&reminder, &json!({})));
    none(&send(&reminder, &json!({"reminders": false})));
    none(&send(&reminder, &json!({"reminders": "true"})));
    let event = one(send(&reminder, &json!({"reminders": true})));
    assert_eq!(event.name, "check.failed");
    assert_eq!(
        event.dedup_key,
        "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f/ALERT_FAILURE/2"
    );
    assert!(text(&event).contains("\nReminder: number 2\n"));
    // An initial alert is written either way.
    one(send(API, &json!({"reminders": true})));
}

#[test]
fn some_checks_only() {
    for checks in [json!(["My API check"]), json!(["Other", " My API check "])] {
        one(send(API, &json!({ "checks": checks })));
    }
    for checks in [json!(["my api check"]), json!(["My API"]), json!(["Other"])] {
        none(&send(API, &json!({ "checks": checks })));
    }
    one(send(API, &json!({ "checks": [] })));
}

#[test]
fn some_groups_only() {
    one(send(BROWSER, &json!({"groups": ["Shop"]})));
    none(&send(BROWSER, &json!({"groups": ["Production"]})));
    // A check in no group is not in one of them.
    none(&send(API, &json!({"groups": ["Shop"]})));
}

#[test]
fn some_tags_only() {
    one(send(API, &json!({"tags": ["env=prod"]})));
    one(send(
        API,
        &json!({"tags": ["team:search", "team:payments"]}),
    ));
    none(&send(API, &json!({"tags": ["team"]})));
    none(&send(HEARTBEAT, &json!({"tags": ["env=prod"]})));
    // `"{{{TAGS}}}"` writes them comma-separated.
    let text_tags = changed(API, |body| body["tags"] = json!("team:payments,env=prod"));
    one(send(&text_tags, &json!({"tags": ["env=prod"]})));
    // Tags that are not text are empty, and empty tags are dropped.
    let odd = changed(API, |body| body["tags"] = json!([{"a": 1}, "", "env=prod"]));
    let event = one(send(&odd, &json!({"tags": ["env=prod"]})));
    assert!(text(&event).contains("\nTags: env=prod\n"));
    let neither = changed(API, |body| body["tags"] = json!(7));
    none(&send(&neither, &json!({"tags": ["env=prod"]})));
}

#[test]
fn unescapes_what_handlebars_escapes_once() {
    assert_eq!(
        unescape("&amp;&lt;&gt;&quot;&#x27;&#x60;&#x3D;"),
        "&<>\"'`="
    );
    assert_eq!(unescape("&amp;quot; & &nbsp; &"), "&quot; & &nbsp; &");
    assert_eq!(unescape("plain"), "plain");
}
