// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

/// [`TEMPLATE`] rendered by Handlebars 4.7 (with `json` as `JSON.stringify`)
/// from New Relic's documented variables, for an issue activated,
/// acknowledged and closed.
const ACTIVATED: &str = include_str!("../testdata/activated.json");
const ACKNOWLEDGED: &str = include_str!("../testdata/acknowledged.json");
const CLOSED: &str = include_str!("../testdata/closed.json");

const URL: &str = "https://one.newrelic.com/alerts-ai/issues/9c0a8e74-3b1f-4f7e-9f0e-6d1f2b5c8a31";

/// A request with the `Authorization` header `sent` to a registration with
/// `inputs` (and the token [`TOKEN`]).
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
                .map(|value| ("authorization".to_owned(), vec![value.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: String::new(),
    }
}

fn send(body: impl AsRef<[u8]>, inputs: &Value) -> Output {
    handle(&delivery(Some(&format!("Bearer {TOKEN}")), body, inputs))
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

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).to_owned(),
            a: (*a).to_owned(),
        })
        .collect()
}

/// `body` as JSON with `changes` over it.
fn changed(body: &str, changes: &Value) -> String {
    let mut value: Value = serde_json::from_str(body).unwrap();
    for (key, change) in changes.as_object().unwrap() {
        value[key] = change.clone();
    }
    value.to_string()
}

const NO_TOKEN: &str = "Authorization is not \"Bearer <token>\" with the token";

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "newrelic");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(
        inputs,
        [
            ("token", true, true),
            ("priorities", false, false),
            ("policies", false, false)
        ]
    );
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        ["issue.activated", "issue.acknowledged", "issue.closed"]
    );
}

#[test]
fn the_readme_gives_the_template() {
    let lines = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
    assert!(lines(include_str!("../README.md")).contains(&lines(TEMPLATE)));
}

#[test]
fn the_icon_is_safe() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    for bad in ["<script", " href", "url(", " on"] {
        assert!(!svg.contains(bad), "{bad}");
    }
}

#[test]
fn an_activated_issue() {
    let event = one(send(ACTIVATED, &json!({})));
    assert_eq!(event.name, "issue.activated");
    assert_eq!(
        event.subject,
        "New Relic: Error rate > 5% on checkout-service was activated"
    );
    assert_eq!(event.dedup_key, "9c0a8e74-3b1f-4f7e-9f0e-6d1f2b5c8a31/open");
    assert_eq!(
        event.payload,
        format!(
            "A CRITICAL New Relic issue was activated: Error rate > 5% on checkout-service\n\
             Policies: Production services\n\
             Conditions: High error rate\n\
             Entities: checkout-service\n\
             Runbooks: https://runbooks.example.com/checkout-errors\n\
             Updated: 2026-12-08T14:02:11Z\n\
             Issue: {URL}"
        )
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which issue?", "9c0a8e74-3b1f-4f7e-9f0e-6d1f2b5c8a31"),
            ("What is the priority?", "CRITICAL"),
            ("Which policies?", "Production services"),
            ("Which conditions?", "High error rate"),
            ("Which entities?", "checkout-service"),
            ("Where is the issue?", URL),
            ("What sent it?", "STATE_CHANGE"),
            ("Which workflow?", "Page the on-call agent"),
        ])
    );
}

#[test]
fn an_acknowledged_issue_says_who() {
    let event = one(send(ACKNOWLEDGED, &json!({})));
    assert_eq!(event.name, "issue.acknowledged");
    assert_eq!(
        event.dedup_key,
        "9c0a8e74-3b1f-4f7e-9f0e-6d1f2b5c8a31/acknowledged"
    );
    let payload = event.payload.as_str().unwrap();
    assert!(payload.starts_with(
        "A CRITICAL New Relic issue was acknowledged: Error rate > 5% on checkout-service\nBy: Alice\n"
    ));
    assert!(payload.contains("\nAcknowledged: 2026-12-08T14:05:40Z\n"));
    assert!(event.faq.contains(&faq(&[("Who did it?", "Alice")])[0]));
}

#[test]
fn a_closed_issue_says_who_and_when() {
    let event = one(send(CLOSED, &json!({})));
    assert_eq!(event.name, "issue.closed");
    assert_eq!(
        event.subject,
        "New Relic: Error rate > 5% on checkout-service was closed"
    );
    assert_eq!(
        event.dedup_key,
        "9c0a8e74-3b1f-4f7e-9f0e-6d1f2b5c8a31/closed"
    );
    let payload = event.payload.as_str().unwrap();
    assert!(payload.contains("\nBy: Alice\n"), "{payload}");
    assert!(
        payload.contains("\nClosed: 2026-12-08T14:31:02Z\n"),
        "{payload}"
    );
}

#[test]
fn a_bare_issue_still_says_what_happened() {
    let body = json!({"current_state": "open", "issue_id": 42, "acknowledged_by": "Bob"});
    let event = one(send(body.to_string(), &json!({})));
    assert_eq!(event.subject, "New Relic issue was activated");
    assert_eq!(event.payload, "A New Relic issue was activated");
    assert_eq!(event.dedup_key, "42/open");
    assert_eq!(event.faq, faq(&[("Which issue?", "42")]));
    let event = one(send(
        r#"{"current_state": "closed", "policies": ["", 1]}"#,
        &json!({}),
    ));
    assert_eq!(event.dedup_key, "");
    assert_eq!(event.faq, []);
}

#[test]
fn other_states_write_nothing() {
    none(&send(
        changed(ACTIVATED, &json!({"state": "CREATED"})),
        &json!({}),
    ));
    none(&send(
        changed(ACTIVATED, &json!({"current_state": "muted"})),
        &json!({}),
    ));
    none(&send(
        changed(ACTIVATED, &json!({"current_state": 1})),
        &json!({}),
    ));
    none(&send("{}", &json!({})));
    none(&send("[]", &json!({})));
}

#[test]
fn priorities_and_policies_narrow_the_issues() {
    let takes = |inputs: Value| !send(ACTIVATED, &inputs).events.is_empty();
    assert!(takes(json!({"priorities": [], "policies": []})));
    assert!(takes(json!({"priorities": [" critical ", "HIGH"]})));
    assert!(!takes(json!({"priorities": ["HIGH"]})));
    assert!(takes(
        json!({"policies": ["Staging", " Production services "]})
    ));
    assert!(!takes(json!({"policies": ["production services"]})));
    assert!(!takes(
        json!({"priorities": ["CRITICAL"], "policies": ["Staging"]})
    ));
}

#[test]
fn the_token_is_checked() {
    for sent in [
        None,
        Some(""),
        Some(TOKEN),
        Some("Bearer"),
        Some("Bearer "),
        Some("bearer t0ken"),
        Some("Basic t0ken"),
        Some("Bearer t0ken2"),
        Some("Bearer  t0ken"),
    ] {
        rejected(&handle(&delivery(sent, ACTIVATED, &json!({}))), NO_TOKEN);
    }
    rejected(
        &handle(&delivery(Some("Bearer "), ACTIVATED, &json!({"token": ""}))),
        NO_TOKEN,
    );
}

#[test]
fn a_body_that_is_not_json_is_refused() {
    rejected(
        &send("issue!", &json!({})),
        "the body is not JSON: give the workflow the hook's payload",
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
