// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

/// The examples Datadog's documentation gives for the template's variables
/// (the query is the one of its `$CASE_CORRELATED_ALERTS` example; the
/// hostname has none, so it is the host of the `$ALERT_STATUS` example).
const EXAMPLES: [(&str, &str); 12] = [
    ("$ID", "1234567"),
    ("$ALERT_ID", "1234"),
    ("$ALERT_TRANSITION", "Triggered"),
    ("$ALERT_PRIORITY", "P1"),
    (
        "$ALERT_TITLE",
        "[Triggered on {host:ip-012345}] Host is Down",
    ),
    (
        "$ALERT_STATUS",
        "system.load.1 over host:my-host was > 0 at least once during the last 1m",
    ),
    (
        "$ALERT_SCOPE",
        "availability-zone:us-east-1a, role:computing-node",
    ),
    (
        "$ALERT_QUERY",
        "avg(last_5m):avg:kubernetes.memory.usage_pct{kube_deployment:rails-storefront-main} by {kube_cluster_name,pod_name} > 0.9",
    ),
    ("$EVENT_TYPE", "query_alert_monitor"),
    ("$HOSTNAME", "my-host"),
    ("$TAGS", "monitor, name:myService, role:computing-node"),
    (
        "$LINK",
        "https://app.datadoghq.com/event/jump_to?event_id=123456",
    ),
];

/// [`TEMPLATE`] as Datadog fills it in: the documented examples, with
/// `changes` over them.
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

/// A delivery with the token `sent` to a registration with `inputs` (and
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
const NOT_JSON: &str = "the body is not JSON: give the webhook the hook's payload";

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
    assert!(
        icon.as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "datadog", "version": "1.0.0", "icon": null,
            "description": "Monitor alerts: triggered, warning, recovered, no data. Checks the X-Hook-Token custom header.",
            "inputs": [
                {"name": "token", "label": "Token: the webhook's custom headers are {\"X-Hook-Token\": \"<token>\"}", "type": "string", "secret": true, "required": true},
                {"name": "priorities", "label": "Monitor priorities (empty is every monitor)", "placeholder": "P1, P2", "type": "array", "items": "string"},
                {"name": "tags", "label": "Tags, one of which the event must have (empty is every event)", "placeholder": "env:prod, team:payments", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "monitor.triggered", "description": "A monitor triggered"},
                {"name": "monitor.warning", "description": "A monitor went to warning"},
                {"name": "monitor.recovered", "description": "A monitor recovered"},
                {"name": "monitor.no_data", "description": "A monitor has no data"},
            ],
        })
    );
}

#[test]
fn the_readme_gives_the_template() {
    let lines = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
    let readme = lines(include_str!("../README.md"));
    assert!(readme.contains(&lines(TEMPLATE)));
    assert!(readme.contains(&format!("{{\"{TOKEN_HEADER}\": \"$MESHER_HOOK_TOKEN\"}}")));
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
    // What "Encode as form" sends.
    rejected(
        &handle(&delivery(Some(TOKEN), "id=1&alert_id=2", &json!({}))),
        NOT_JSON,
    );
    // A value with a quote, which Datadog does not escape, breaks the JSON.
    rejected(
        &send(&[("$ALERT_TITLE", "Host \"web\" is down")], &json!({})),
        NOT_JSON,
    );
}

#[test]
fn a_triggered_monitor() {
    let event = one(send(&[], &json!({})));
    assert_eq!(event.name, "monitor.triggered");
    assert_eq!(event.dedup_key, "1234567");
    assert_eq!(
        event.subject,
        "Datadog: [Triggered on {host:ip-012345}] Host is Down"
    );
    assert_eq!(
        event.payload,
        json!(
            "Datadog monitor 1234 triggered: [Triggered on {host:ip-012345}] Host is Down\n\
             Status: system.load.1 over host:my-host was > 0 at least once during the last 1m\n\
             Priority: P1\n\
             Scope: availability-zone:us-east-1a, role:computing-node\n\
             Host: my-host\n\
             Query: avg(last_5m):avg:kubernetes.memory.usage_pct{kube_deployment:rails-storefront-main} by {kube_cluster_name,pod_name} > 0.9\n\
             Tags: monitor, name:myService, role:computing-node\n\
             Link: https://app.datadoghq.com/event/jump_to?event_id=123456"
        )
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which monitor?", "1234"),
            ("What is the priority?", "P1"),
            (
                "Which scope?",
                "availability-zone:us-east-1a, role:computing-node"
            ),
            ("Which host?", "my-host"),
            ("Which kind of monitor?", "query_alert_monitor"),
            (
                "Where is the event?",
                "https://app.datadoghq.com/event/jump_to?event_id=123456"
            ),
            ("What is the event id?", "1234567"),
        ])
    );
}

#[test]
fn each_transition_has_its_event() {
    for (transition, name, verb) in [
        ("Triggered", "monitor.triggered", "triggered"),
        ("Re-Triggered", "monitor.triggered", "triggered"),
        ("Warn", "monitor.warning", "went to warning"),
        ("Re-Warn", "monitor.warning", "went to warning"),
        ("Recovered", "monitor.recovered", "recovered"),
        ("No Data", "monitor.no_data", "has no data"),
        ("Re-No Data", "monitor.no_data", "has no data"),
    ] {
        let event = one(send(&[("$ALERT_TRANSITION", transition)], &json!({})));
        assert_eq!(event.name, name, "{transition}");
        let text = event.payload.as_str().unwrap();
        assert!(
            text.starts_with(&format!("Datadog monitor 1234 {verb}: ")),
            "{text}"
        );
    }
}

#[test]
fn other_transitions_write_nothing() {
    for transition in ["Renotify", "", "Re-", "triggered", "Re-Renotify"] {
        none(&send(&[("$ALERT_TRANSITION", transition)], &json!({})));
    }
    // A body that is JSON but not the template.
    none(&handle(&delivery(Some(TOKEN), "[]", &json!({}))));
    none(&handle(&delivery(Some(TOKEN), "{}", &json!({}))));
}

#[test]
fn empty_fields_are_left_out() {
    let body = json!({"transition": "Recovered"}).to_string();
    let event = one(handle(&delivery(Some(TOKEN), body, &json!({}))));
    assert_eq!(event.name, "monitor.recovered");
    assert_eq!(event.payload, json!("A Datadog monitor recovered"));
    assert_eq!(event.subject, "A Datadog monitor recovered");
    assert_eq!(event.dedup_key, "");
    assert_eq!(event.faq, []);

    let event = one(send(
        &[("$ALERT_TITLE", ""), ("$ALERT_STATUS", ""), ("$TAGS", "")],
        &json!({}),
    ));
    assert_eq!(event.subject, "Datadog monitor 1234 triggered");
    assert!(
        event
            .payload
            .as_str()
            .unwrap()
            .starts_with("Datadog monitor 1234 triggered\nPriority: P1\n")
    );
}

#[test]
fn numbers_are_read_as_text_and_other_values_as_empty() {
    // An id written without quotes in the template is a number.
    let body = json!({
        "id": 1_234_567, "alert_id": 1234, "transition": " Warn ",
        "priority": null, "title": ["x"], "link": {"a": 1},
    })
    .to_string();
    let event = one(handle(&delivery(Some(TOKEN), body, &json!({}))));
    assert_eq!(event.name, "monitor.warning");
    assert_eq!(event.dedup_key, "1234567");
    assert_eq!(event.payload, json!("Datadog monitor 1234 went to warning"));
}

#[test]
fn a_long_title_makes_a_short_subject() {
    let title = "word ".repeat(40);
    let event = one(send(&[("$ALERT_TITLE", &title)], &json!({})));
    assert_eq!(event.subject.chars().count(), 76);
    assert!(event.subject.ends_with('…'));
}

#[test]
fn priorities_narrow_the_monitors() {
    let p1 = json!({"priorities": ["P1", "P2"]});
    one(send(&[], &p1));
    one(send(&[("$ALERT_PRIORITY", "P2")], &p1));
    none(&send(&[("$ALERT_PRIORITY", "P3")], &p1));
    // A monitor without a priority is not one of them.
    none(&send(&[("$ALERT_PRIORITY", "")], &p1));
    // In any case, with spaces around.
    one(send(&[], &json!({"priorities": [" p1 "]})));
    // Empty is every monitor; an item that is not text is left out.
    one(send(&[("$ALERT_PRIORITY", "")], &json!({"priorities": []})));
    one(send(
        &[("$ALERT_PRIORITY", "P5")],
        &json!({"priorities": 1}),
    ));
    none(&send(
        &[("$ALERT_PRIORITY", "P5")],
        &json!({"priorities": [1, "P1"]}),
    ));
}

#[test]
fn tags_narrow_the_events() {
    let prod = json!({"tags": ["env:prod", " role:computing-node "]});
    one(send(&[], &prod));
    one(send(&[("$TAGS", "env:prod,team:web")], &prod));
    none(&send(&[("$TAGS", "env:staging, role:db")], &prod));
    none(&send(&[("$TAGS", "")], &prod));
    // A tag matches whole, in its case.
    none(&send(
        &[("$TAGS", "env:production, ROLE:computing-node")],
        &prod,
    ));
    one(send(&[("$TAGS", "")], &json!({"tags": []})));
    // Both filters must pass.
    none(&send(
        &[],
        &json!({"tags": ["env:prod", "role:computing-node"], "priorities": ["P2"]}),
    ));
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
