// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

/// What Better Stack fills [`TEMPLATE`] in with for a started incident.
/// The docs give no rendered example of these variables, so the values are
/// those of the incident in the example of the Incidents API ("List
/// incidents"): its id, name, cause, status, URL, start, monitor, team. The
/// incident's link, the resource type and id and the people are written
/// here for the test; the comment id is empty, as for a status change.
const EXAMPLES: [(&str, &str); 16] = [
    ("$INCIDENT_ID", "123456789"),
    (
        "$INCIDENT_URL",
        "https://uptime.betterstack.com/team/0/incidents/123456789",
    ),
    ("$NAME", "uptime homepage"),
    ("$STATUS", "Started"),
    ("$CAUSE", "Status 404"),
    ("$URL", "https://uptime.betterstack.com/"),
    ("$MONITOR_ID", "2"),
    ("$RESOURCE_TYPE", "Monitor"),
    ("$RESOURCE_ID", "2"),
    ("$TEAM_NAME", "Testing team"),
    ("$STARTED_AT_ISO8601", "2020-03-09T17:37:56.662Z"),
    ("$ACKNOWLEDGED_AT_ISO8601", ""),
    ("$ACKNOWLEDGED_BY", ""),
    ("$RESOLVED_AT_ISO8601", ""),
    ("$RESOLVED_BY", ""),
    ("$COMMENT_ID", ""),
];

/// [`TEMPLATE`] as Better Stack fills it in: [`EXAMPLES`], with `changes`
/// over them.
fn filled(changes: &[(&str, &str)]) -> String {
    let mut body = TEMPLATE.to_owned();
    for (variable, example) in EXAMPLES {
        let value = changes
            .iter()
            .find(|(name, _)| *name == variable)
            .map_or(example, |(_, value)| value);
        body = body.replace(&format!("\"{variable}\""), &format!("\"{value}\""));
    }
    assert!(!body.contains('$'), "{body}");
    body
}

/// A request with the token `sent` to a registration with `inputs` (and
/// the token [`TOKEN`]).
fn delivery(sent: Option<&str>, body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("token".into(), json!(TOKEN));
    all.extend(inputs.as_object().cloned().unwrap_or_default());
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: sent
                .map(|token| ("x-hook-token".to_owned(), vec![token.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: String::new(),
    }
}

fn send(changes: &[(&str, &str)], inputs: &Value) -> Output {
    handle(&delivery(Some(TOKEN), filled(changes), inputs))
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

const NO_TOKEN: &str = "X-Hook-Token does not match the token";
const NOT_JSON: &str = "the body is not JSON: give the webhook the hook's body template";

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).to_owned(),
            a: (*a).to_owned(),
        })
        .collect()
}

/// The acknowledged incident of [`EXAMPLES`].
const ACKNOWLEDGED: [(&str, &str); 3] = [
    ("$STATUS", "Acknowledged"),
    ("$ACKNOWLEDGED_AT_ISO8601", "2020-03-09T17:40:00Z"),
    ("$ACKNOWLEDGED_BY", "Jane Doe"),
];

/// The resolved incident of [`EXAMPLES`].
const RESOLVED: [(&str, &str); 5] = [
    ("$STATUS", "Resolved"),
    ("$ACKNOWLEDGED_AT_ISO8601", "2020-03-09T17:40:00Z"),
    ("$ACKNOWLEDGED_BY", "Jane Doe"),
    ("$RESOLVED_AT_ISO8601", "2020-03-09T17:55:00Z"),
    ("$RESOLVED_BY", "Jane Doe"),
];

#[test]
fn declares_its_inputs_and_events() {
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert!(
        icon.as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "betterstack", "version": "1.0.0", "icon": null,
            "description": "Incidents: started, acknowledged, resolved (a monitor or heartbeat down or up). Checks the X-Hook-Token custom header.",
            "inputs": [
                {"name": "token", "label": "Token: the webhook's custom header X-Hook-Token, with the token as its value", "type": "string", "secret": true, "required": true},
                {"name": "monitors", "label": "Monitor ids (empty is every incident)", "placeholder": "123456, 234567", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "incident.started", "description": "An incident started"},
                {"name": "incident.acknowledged", "description": "An incident was acknowledged"},
                {"name": "incident.resolved", "description": "An incident was resolved"},
            ],
        })
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn hook_json_setup_shows_exactly_the_payload_template() {
    assert_eq!(
        hook_file::setup_templates(env!("CARGO_MANIFEST_DIR")),
        [TEMPLATE]
    );
}

#[test]
fn the_readme_gives_the_template() {
    let lines = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
    let readme = lines(include_str!("../README.md"));
    assert!(readme.contains(&lines(TEMPLATE)));
    assert!(readme.contains(&format!("**Name** `{TOKEN_HEADER}`")));
}

#[test]
fn the_template_is_json_of_strings() {
    let template: Value = serde_json::from_str(TEMPLATE).unwrap();
    let fields = template.as_object().unwrap();
    assert_eq!(fields.len(), EXAMPLES.len());
    assert!(fields.values().all(Value::is_string));
    let body: Value = serde_json::from_str(&filled(&[])).unwrap();
    assert_eq!(body["incident_id"], "123456789");
}

#[test]
fn the_icon_is_safe() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    for bad in ["<script", "href", "url(", "on"] {
        assert!(!svg.contains(&format!(" {bad}")), "{bad}");
    }
    assert!(!svg.contains("<script"));
}

#[test]
fn the_token_is_checked() {
    let body = filled(&[]);
    rejected(&handle(&delivery(None, &body, &json!({}))), NO_TOKEN);
    rejected(&handle(&delivery(Some(""), &body, &json!({}))), NO_TOKEN);
    rejected(
        &handle(&delivery(Some("t0ken "), &body, &json!({}))),
        NO_TOKEN,
    );
    rejected(
        &handle(&delivery(Some("T0KEN"), &body, &json!({}))),
        NO_TOKEN,
    );
    // An empty token never matches, not even an empty header.
    let mut input = delivery(Some(""), &body, &json!({}));
    input.inputs.insert("token".into(), json!(""));
    rejected(&handle(&input), NO_TOKEN);
    input.inputs.remove("token");
    rejected(&handle(&input), NO_TOKEN);
    // The token is checked before the body is read.
    rejected(&handle(&delivery(None, "nope", &json!({}))), NO_TOKEN);
}

#[test]
fn the_body_must_be_json() {
    rejected(&handle(&delivery(Some(TOKEN), "", &json!({}))), NOT_JSON);
    // A GET request is sent without a body.
    rejected(
        &handle(&delivery(Some(TOKEN), "incident=1", &json!({}))),
        NOT_JSON,
    );
}

#[test]
fn a_started_incident() {
    let event = one(send(&[], &json!({})));
    assert_eq!(event.name, "incident.started");
    assert_eq!(
        event.dedup_key,
        "123456789/started/2020-03-09T17:37:56.662Z"
    );
    assert_eq!(event.subject, "Better Stack started: uptime homepage");
    assert_eq!(
        event.payload,
        json!(
            "Better Stack incident 123456789 started: uptime homepage\n\
             Cause: Status 404\n\
             URL: https://uptime.betterstack.com/\n\
             Started: 2020-03-09T17:37:56.662Z\n\
             Team: Testing team\n\
             Link: https://uptime.betterstack.com/team/0/incidents/123456789"
        )
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which incident?", "123456789"),
            ("What is the cause?", "Status 404"),
            ("Which monitor?", "2"),
            ("What raised it?", "Monitor"),
            ("Which resource?", "2"),
            ("Which URL is checked?", "https://uptime.betterstack.com/"),
            ("Which team?", "Testing team"),
            (
                "Where is the incident?",
                "https://uptime.betterstack.com/team/0/incidents/123456789"
            ),
        ])
    );
}

#[test]
fn an_acknowledged_incident() {
    let event = one(send(&ACKNOWLEDGED, &json!({})));
    assert_eq!(event.name, "incident.acknowledged");
    assert_eq!(
        event.dedup_key,
        "123456789/acknowledged/2020-03-09T17:40:00Z"
    );
    assert_eq!(event.subject, "Better Stack acknowledged: uptime homepage");
    assert_eq!(
        event.payload,
        json!(
            "Better Stack incident 123456789 acknowledged: uptime homepage (by Jane Doe)\n\
             Cause: Status 404\n\
             URL: https://uptime.betterstack.com/\n\
             Started: 2020-03-09T17:37:56.662Z\n\
             Acknowledged: 2020-03-09T17:40:00Z\n\
             Team: Testing team\n\
             Link: https://uptime.betterstack.com/team/0/incidents/123456789"
        )
    );
}

#[test]
fn a_resolved_incident() {
    let event = one(send(&RESOLVED, &json!({})));
    assert_eq!(event.name, "incident.resolved");
    assert_eq!(event.dedup_key, "123456789/resolved/2020-03-09T17:55:00Z");
    assert_eq!(event.subject, "Better Stack resolved: uptime homepage");
    assert_eq!(
        event.payload,
        json!(
            "Better Stack incident 123456789 resolved: uptime homepage (by Jane Doe)\n\
             Cause: Status 404\n\
             URL: https://uptime.betterstack.com/\n\
             Started: 2020-03-09T17:37:56.662Z\n\
             Acknowledged: 2020-03-09T17:40:00Z\n\
             Resolved: 2020-03-09T17:55:00Z\n\
             Team: Testing team\n\
             Link: https://uptime.betterstack.com/team/0/incidents/123456789"
        )
    );
}

#[test]
fn the_status_is_read_in_any_case() {
    assert_eq!(
        one(send(&[("$STATUS", "resolved")], &json!({}))).name,
        "incident.resolved"
    );
    assert_eq!(
        one(send(&[("$STATUS", "STARTED")], &json!({}))).name,
        "incident.started"
    );
}

#[test]
fn a_comment_writes_nothing() {
    none(&send(&[("$COMMENT_ID", "42")], &json!({})));
    none(&send(
        &[("$COMMENT_ID", "42"), ("$STATUS", "Resolved")],
        &json!({}),
    ));
}

#[test]
fn other_statuses_write_nothing() {
    for status in ["Validating", "Unconfirmed", "", "reopened"] {
        none(&send(&[("$STATUS", status)], &json!({})));
    }
    // A body that is JSON but not the template's.
    none(&handle(&delivery(Some(TOKEN), "[]", &json!({}))));
    none(&handle(&delivery(
        Some(TOKEN),
        r#"{"data": {"id": "1"}, "event": "started"}"#,
        &json!({}),
    )));
}

#[test]
fn monitors_narrow_the_incidents() {
    let only = |monitors: Value| json!({ "monitors": monitors });
    one(send(&[], &only(json!(["2"]))));
    one(send(&[], &only(json!(["7", " 2 "]))));
    one(send(&[], &only(json!([]))));
    none(&send(&[], &only(json!(["7"]))));
    // An incident no monitor raised (a heartbeat's, say) has no monitor id.
    none(&send(&[("$MONITOR_ID", "")], &only(json!(["2"]))));
    one(send(&[("$MONITOR_ID", "")], &json!({})));
}

#[test]
fn numbers_are_read_as_text() {
    let body = r#"{"incident_id": 123456789, "status": "Started", "monitor_id": 2,
        "started_at": "2020-03-09T17:37:56.662Z", "comment_id": null}"#;
    let event = one(handle(&delivery(
        Some(TOKEN),
        body,
        &json!({ "monitors": ["2"] }),
    )));
    assert_eq!(
        event.dedup_key,
        "123456789/started/2020-03-09T17:37:56.662Z"
    );
}

#[test]
fn what_the_template_leaves_empty_is_left_out() {
    let event = one(handle(&delivery(
        Some(TOKEN),
        r#"{"status": "Acknowledged"}"#,
        &json!({}),
    )));
    assert_eq!(event.name, "incident.acknowledged");
    assert_eq!(event.subject, "A Better Stack incident acknowledged");
    assert_eq!(event.payload, json!("A Better Stack incident acknowledged"));
    assert_eq!(event.dedup_key, "");
    assert_eq!(event.faq, []);
}

#[test]
fn a_long_name_is_cut_in_the_subject() {
    let name = "a".repeat(100);
    let event = one(send(&[("$NAME", &name)], &json!({})));
    let full = format!("Better Stack started: {name}");
    assert_eq!(event.subject, mesher_hook_sdk::subject(&full));
}
