// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

/// Values for the template's variables. The display name, state message
/// and message type are the glossary's own example ("Anatomy of an
/// incident"); the docs give no example of the others, so these are made
/// up in their documented shape.
const EXAMPLES: [(&str, &str); 10] = [
    ("${{ALERT.entity_id}}", "tune-squad/deploy"),
    ("${{ALERT.entity_display_name}}", "Tune Squad Deployed"),
    ("${{ALERT.message_type}}", "CRITICAL"),
    ("${{ALERT.state_message}}", "Someone hit the red button"),
    ("${{ALERT.routing_key}}", "web"),
    ("${{ALERT.monitoring_tool}}", "REST"),
    ("${{ALERT.host_name}}", "web-1"),
    ("${{ALERT.ack_author}}", ""),
    ("${{STATE.ALERT_COUNT}}", "1"),
    ("${{ALERT.VO_ALERT_RCV_TIME}}", "1765312200000"),
];

/// [`TEMPLATE`] filled in with [`EXAMPLES`], `changes` over them (each a
/// JSON string's contents).
fn filled(changes: &[(&str, &str)]) -> String {
    let mut body = TEMPLATE.to_owned();
    for (variable, example) in EXAMPLES {
        let value = changes
            .iter()
            .find(|(name, _)| *name == variable)
            .map_or(example, |(_, value)| value);
        body = body.replace(variable, value);
    }
    body
}

/// A delivery of `body` for the query `event`, with the token `sent`, to a
/// registration with `keys` (none: every routing key).
fn delivery(sent: Option<&str>, event: Option<&str>, body: &str, keys: &[&str]) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("token".into(), json!(TOKEN));
    if !keys.is_empty() {
        inputs.insert("routingKeys".into(), json!(keys));
    }
    let mut query = std::collections::BTreeMap::new();
    if let Some(event) = event {
        query.insert("event".to_owned(), vec![event.to_owned()]);
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query,
            headers: sent
                .map(|token| ("x-hook-token".to_owned(), vec![token.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_bytes().to_vec(),
        },
        inputs,
        now: String::new(),
    }
}

/// `body` for `event`, with the right token, to a registration watching all.
fn delivered(event: &str, body: &str) -> Output {
    handle(&delivery(Some(TOKEN), Some(event), body, &[]))
}

/// The single event of an accepted request, which the manifest declares.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    assert!(manifest().events.iter().any(|e| e.name == event.name));
    event
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).into(),
            a: (*a).into(),
        })
        .collect()
}

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "splunk-oncall");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(
        inputs,
        [("token", true, true), ("routingKeys", false, false)]
    );
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "incident.triggered",
            "incident.acknowledged",
            "incident.resolved"
        ]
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
fn the_readme_gives_the_template_header_and_each_url() {
    let lines = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
    let readme = lines(include_str!("../README.md"));
    assert!(readme.contains(&lines(TEMPLATE)));
    assert!(readme.contains(TOKEN_HEADER));
    for (name, subscription, _) in EVENTS {
        assert!(readme.contains(&format!("&event={name}")), "{name}");
        assert!(readme.contains(subscription), "{subscription}");
    }
}

#[test]
fn the_template_filled_in_is_json() {
    let body: Value = serde_json::from_str(&filled(&[])).unwrap();
    assert_eq!(body["entity_display_name"], "Tune Squad Deployed");
}

#[test]
fn a_triggered_incident() {
    let event = one(delivered("incident.triggered", &filled(&[])));
    assert_eq!(event.name, "incident.triggered");
    assert_eq!(
        event.payload,
        "Splunk On-Call incident triggered: Tune Squad Deployed\n\
         Entity: tune-squad/deploy\n\
         Message type: CRITICAL\n\
         Message: Someone hit the red button\n\
         Routing key: web\n\
         Monitoring tool: REST\n\
         Host: web-1\n\
         Alerts: 1"
    );
    assert_eq!(
        event.subject,
        "Splunk On-Call incident triggered: Tune Squad Deployed"
    );
    assert_eq!(
        event.dedup_key,
        "incident.triggered/tune-squad/deploy/1765312200000"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("What is the incident about?", "Tune Squad Deployed"),
            ("What is the entity id?", "tune-squad/deploy"),
            ("What does the alert say?", "Someone hit the red button"),
            ("Which routing key (team)?", "web"),
            ("Which monitoring tool?", "REST"),
            ("Which host?", "web-1"),
            ("How many alerts does it have?", "1"),
        ])
    );
}

#[test]
fn acknowledged_and_resolved_incidents() {
    let event = one(delivered(
        "incident.acknowledged",
        &filled(&[("${{ALERT.ack_author}}", "bugs")]),
    ));
    assert_eq!(
        event.subject,
        "Splunk On-Call incident acknowledged by bugs: Tune Squad Deployed"
    );
    assert!(
        event
            .faq
            .contains(&faq(&[("Who acknowledged it?", "bugs")])[0])
    );
    let event = one(delivered("incident.acknowledged", &filled(&[])));
    assert_eq!(
        event.subject,
        "Splunk On-Call incident acknowledged: Tune Squad Deployed"
    );
    let event = one(delivered(
        "incident.resolved",
        &filled(&[("${{ALERT.message_type}}", "RECOVERY")]),
    ));
    assert_eq!(event.name, "incident.resolved");
    assert_eq!(
        event.subject,
        "Splunk On-Call incident resolved: Tune Squad Deployed"
    );
    assert_eq!(
        event.dedup_key,
        "incident.resolved/tune-squad/deploy/1765312200000"
    );
}

#[test]
fn unfilled_variables_and_missing_fields_are_left_out() {
    // A variable Splunk On-Call does not fill stays as written.
    let body = TEMPLATE.replace("${{ALERT.entity_id}}", "db-1");
    let event = one(delivered("incident.triggered", &body));
    // No display name: the entity id stands in.
    assert_eq!(
        event.payload,
        "Splunk On-Call incident triggered: db-1\nEntity: db-1"
    );
    // No receive time: no key, so a later incident is not taken for it.
    assert_eq!(event.dedup_key, "");
    // A key over the host's 255 bytes is left out: an entity id can be up
    // to 512 characters.
    let long = |entity: &str| {
        TEMPLATE
            .replace("${{ALERT.entity_id}}", entity)
            .replace("${{ALERT.VO_ALERT_RCV_TIME}}", "1700000000")
    };
    // `incident.triggered/<entity>/1700000000` is 30 bytes more.
    let fits = "e".repeat(255 - 30);
    assert_eq!(
        one(delivered("incident.triggered", &long(&fits)))
            .dedup_key
            .len(),
        255
    );
    let over = format!("{fits}e");
    assert_eq!(
        one(delivered("incident.triggered", &long(&over))).dedup_key,
        ""
    );
    // No entity: not the hook's payload.
    for body in ["{\"entity_id\": 7}", "{}", TEMPLATE] {
        let output = delivered("incident.triggered", body);
        assert!(!output.accept);
        assert_eq!(output.reason, NO_ENTITY);
    }
}

#[test]
fn quotes_a_long_state_message_in_part() {
    let long = "é".repeat(MAX_MESSAGE + 5);
    let event = one(delivered(
        "incident.triggered",
        &filled(&[("${{ALERT.state_message}}", &long)]),
    ));
    let text = event.payload.as_str().unwrap();
    assert!(text.contains(&format!("Message: {}…\n", "é".repeat(MAX_MESSAGE))));
    assert_eq!(quote("short"), "short");
}

#[test]
fn watches_some_routing_keys_only() {
    let body = filled(&[]);
    let watching = |keys: &[&str]| {
        handle(&delivery(
            Some(TOKEN),
            Some("incident.triggered"),
            &body,
            keys,
        ))
    };
    one(watching(&["database", "web"]));
    // Routing keys are case insensitive.
    one(watching(&[" Web "]));
    let output = watching(&["database"]);
    assert!(output.accept && output.events.is_empty(), "{output:?}");
}

#[test]
fn needs_the_event_in_its_url() {
    let body = filled(&[]);
    for event in [None, Some("incident.escalated"), Some("")] {
        rejected(&handle(&delivery(Some(TOKEN), event, &body, &[])), NO_EVENT);
    }
}

#[test]
fn refuses_a_body_that_is_not_json() {
    // A value with a quote, if Splunk On-Call does not escape it.
    let body = filled(&[("${{ALERT.state_message}}", "say \"hi")]);
    rejected(
        &delivered("incident.triggered", &body),
        "the body is not JSON: give the webhook the hook's payload, content type application/json",
    );
}

#[test]
fn refuses_another_token_or_none() {
    let body = filled(&[]);
    for sent in [Some("t0ke"), Some(""), None] {
        rejected(
            &handle(&delivery(sent, Some("incident.triggered"), &body, &[])),
            "X-Hook-Token does not match the token",
        );
    }
    let mut input = delivery(Some(""), Some("incident.triggered"), &body, &[]);
    input.inputs.insert("token".into(), json!(""));
    rejected(&handle(&input), "X-Hook-Token does not match the token");
}
