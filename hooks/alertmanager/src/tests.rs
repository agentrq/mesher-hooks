// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

/// A notification in the version 4 format Alertmanager's docs give, each
/// field filled in: a group with a firing and a resolved alert (the alert is
/// the `HighRequestLatency` example of Prometheus' alerting rules docs).
const NOTIFICATION: &str = include_str!("../testdata/notification.json");

const SOURCE: &str = "http://prometheus.example.com:9090/graph?g0.expr=job%3Arequest_latency_seconds%3Amean5m%7Bjob%3D%22api%22%7D+%3E+0.5&g0.tab=1";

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

fn send(body: &str, inputs: &Value) -> Output {
    handle(&delivery(Some(&format!("Bearer {TOKEN}")), body, inputs))
}

/// A notification of `alerts`.
fn notification(alerts: &Value) -> String {
    json!({"version": "4", "alerts": alerts}).to_string()
}

/// The events of an accepted request, which the manifest must declare.
fn events(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, "");
    for event in &output.events {
        assert!(
            manifest().events.iter().any(|e| e.name == event.name),
            "{} is not in the manifest",
            event.name
        );
    }
    output.events
}

fn none(output: Output) {
    assert_eq!(events(output), []);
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

const NO_TOKEN: &str = "Authorization is not \"Bearer <token>\" with the token";

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "alertmanager");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("token", true, true), ("labels", false, false)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(events, ["alert.firing", "alert.resolved"]);
}

#[test]
fn a_notification_writes_an_event_per_alert() {
    let [firing, resolved] =
        <[EventOut; 2]>::try_from(events(send(NOTIFICATION, &json!({})))).unwrap();
    assert_eq!(firing.name, "alert.firing");
    assert_eq!(firing.subject, "Alertmanager: HighRequestLatency is firing");
    assert_eq!(
        firing.dedup_key,
        "3d2e41f0a5f1c3b7/firing/2026-12-08T14:02:11.517Z"
    );
    assert_eq!(
        firing.payload,
        format!(
            "Alert HighRequestLatency is firing: High request latency on api-1:8080\n\
             Description: The 5-minute median request latency of api-1:8080 is 0.73 s.\n\
             Labels: alertname=HighRequestLatency, instance=api-1:8080, job=api, severity=page\n\
             Started: 2026-12-08T14:02:11.517Z\n\
             Source: {SOURCE}\n\
             Alertmanager: http://alertmanager.example.com:9093"
        )
    );
    assert_eq!(
        firing.faq,
        faq(&[
            ("Which alert?", "HighRequestLatency"),
            ("What happened?", "High request latency on api-1:8080"),
            (
                "Which labels?",
                "alertname=HighRequestLatency, instance=api-1:8080, job=api, severity=page"
            ),
            ("When did it start?", "2026-12-08T14:02:11.517Z"),
            ("What caused it?", SOURCE),
            ("Which receiver?", "mesher"),
            (
                "Which Alertmanager?",
                "http://alertmanager.example.com:9093"
            ),
        ])
    );
    assert_eq!(resolved.name, "alert.resolved");
    assert_eq!(
        resolved.subject,
        "Alertmanager: HighRequestLatency was resolved"
    );
    assert_eq!(
        resolved.dedup_key,
        "8b1c5f62e9d04a17/resolved/2026-12-08T13:41:56.102Z"
    );
    assert_eq!(
        resolved.payload,
        format!(
            "Alert HighRequestLatency was resolved: High request latency on api-2:8080\n\
             Labels: alertname=HighRequestLatency, instance=api-2:8080, job=api, severity=page\n\
             Started: 2026-12-08T13:41:56.102Z\n\
             Ended: 2026-12-08T14:01:56.102Z\n\
             Source: {SOURCE}\n\
             Alertmanager: http://alertmanager.example.com:9093"
        )
    );
    assert!(
        resolved
            .faq
            .contains(&faq(&[("When did it end?", "2026-12-08T14:01:56.102Z")])[0])
    );
}

#[test]
fn a_bare_alert_still_says_what_happened() {
    let body = notification(&json!([{
        "status": "firing",
        "labels": {"severity": 1},
        "annotations": {"runbook_url": "https://runbooks.example.com/disk", "description": ""},
    }]));
    let [event] = <[EventOut; 1]>::try_from(events(send(&body, &json!({})))).unwrap();
    assert_eq!(event.subject, "Alertmanager: an alert is firing");
    assert_eq!(event.dedup_key, "");
    assert_eq!(
        event.payload,
        "An alert is firing\nrunbook_url: https://runbooks.example.com/disk"
    );
    assert_eq!(event.faq, []);
}

#[test]
fn other_statuses_and_shapes_write_nothing() {
    none(send(
        &notification(&json!([{"status": "pending"}, {}, 1])),
        &json!({}),
    ));
    none(send("{}", &json!({})));
    none(send("[]", &json!({})));
    none(send(r#"{"alerts": {"status": "firing"}}"#, &json!({})));
}

#[test]
fn labels_narrow_the_alerts() {
    let names = |labels: Value| {
        events(send(NOTIFICATION, &json!({ "labels": labels })))
            .into_iter()
            .map(|event| event.name)
            .collect::<Vec<_>>()
    };
    let both = ["alert.firing", "alert.resolved"];
    assert_eq!(names(json!([])), both);
    assert_eq!(names(json!(["severity=page"])), both);
    assert_eq!(names(json!(["instance"])), both);
    assert_eq!(names(json!(["", " = x"])), both);
    assert_eq!(
        names(json!([" instance = api-2:8080 ", "job=api"])),
        ["alert.resolved"]
    );
    assert_eq!(names(json!(["severity=critical"])), Vec::<String>::new());
    assert_eq!(names(json!(["team"])), Vec::<String>::new());
}

#[test]
fn the_token_is_checked() {
    let inputs = json!({});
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
        rejected(&handle(&delivery(sent, NOTIFICATION, &inputs)), NO_TOKEN);
    }
    // An empty token takes nothing, not even an empty one.
    rejected(
        &handle(&delivery(
            Some("Bearer "),
            NOTIFICATION,
            &json!({"token": ""}),
        )),
        NO_TOKEN,
    );
}

#[test]
fn a_body_that_is_not_json_is_refused() {
    rejected(
        &send("alert!", &json!({})),
        "the body is not JSON: leave the webhook_config's payload unset",
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
