// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

// The examples of Opsgenie's "alert action data" page, as it gives them
// (its `Create` example writes the `recipients` key with typographic
// quotes, which are plain quotes here).
const CREATE: &str = include_str!("../fixtures/create.json");
const ACKNOWLEDGE: &str = include_str!("../fixtures/acknowledge.json");
const CLOSE: &str = include_str!("../fixtures/close.json");
const ESCALATE: &str = include_str!("../fixtures/escalate.json");
const ADD_NOTE: &str = include_str!("../fixtures/add_note.json");
const CUSTOM_ACTION: &str = include_str!("../fixtures/custom_action.json");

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

fn send(body: &str, inputs: &Value) -> Output {
    handle(&delivery(Some(TOKEN), body, inputs))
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

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).to_owned(),
            a: (*a).to_owned(),
        })
        .collect()
}

/// `body` with `change` applied to its JSON.
fn changed(body: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(body).unwrap();
    change(&mut value);
    value.to_string()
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
            "abiVersion": 1, "name": "opsgenie", "version": "1.0.1", "icon": null,
            "description": "Alerts: created, acknowledged, closed, escalated. Checks the X-Hook-Token custom header.",
            "inputs": [
                {"name": "token", "label": "Token: the integration's custom header X-Hook-Token, with the token as its value", "type": "string", "secret": true, "required": true},
                {"name": "tags", "label": "Alert tags, one of which the alert must have (empty is every alert; an escalation names no tags and always passes)", "placeholder": "critical, payments", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "alert.created", "description": "An alert was created"},
                {"name": "alert.acknowledged", "description": "An alert was acknowledged"},
                {"name": "alert.closed", "description": "An alert was closed"},
                {"name": "alert.escalated", "description": "An alert was escalated"},
            ],
        })
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn rejects_a_missing_or_wrong_token() {
    rejected(&handle(&delivery(None, CREATE, &json!({}))), NO_TOKEN);
    rejected(
        &handle(&delivery(Some("other"), CREATE, &json!({}))),
        NO_TOKEN,
    );
    rejected(
        &handle(&delivery(
            Some(TOKEN),
            CREATE,
            &json!({"token": "longer-token"}),
        )),
        NO_TOKEN,
    );
    // A registration without a token takes nothing, not even an empty header.
    rejected(
        &handle(&delivery(Some(""), CREATE, &json!({"token": ""}))),
        NO_TOKEN,
    );
}

#[test]
fn rejects_a_body_that_is_not_json_and_ignores_other_json() {
    rejected(&send("{not json", &json!({})), "the body is not JSON");
    let output = send(r#"{"action": 1}"#, &json!({}));
    assert!(output.accept && output.events.is_empty());
    assert_eq!(output.reason, "the body is not an Opsgenie alert action");
}

#[test]
fn writes_alert_created_from_the_docs_example() {
    let event = one(send(CREATE, &json!({})));
    assert_eq!(event.name, "alert.created");
    assert_eq!(
        event.payload,
        Value::String(
            "Opsgenie alert #23 created: test alert\n\
             Alias: aliastest\n\
             Source: fili@ifountain.com\n\
             Tags: tag1, tag2\n\
             Team ids: team1, team2\n\
             By: fili@ifountain.com\n\
             Integration: Integration1"
                .into()
        )
    );
    assert_eq!(event.subject, "Opsgenie alert #23 created: test alert");
    assert_eq!(
        event.dedup_key,
        "052652ac-5d1c-464a-812a-7dd18bbfba8c/Create/1420452193166002000"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which alert?", "052652ac-5d1c-464a-812a-7dd18bbfba8c"),
            ("What is its tiny id?", "23"),
            ("What is its alias?", "aliastest"),
            ("Which tags?", "tag1, tag2"),
            ("Who did it?", "fili@ifountain.com"),
            ("Which integration?", "Integration1"),
        ])
    );
}

#[test]
fn writes_alert_acknowledged_and_closed_from_the_docs_examples() {
    let event = one(send(ACKNOWLEDGE, &json!({})));
    assert_eq!(event.name, "alert.acknowledged");
    assert_eq!(event.subject, "Opsgenie alert #23 acknowledged: test alert");
    assert_eq!(
        event.dedup_key,
        "052652ac-5d1c-464a-812a-7dd18bbfba8c/Acknowledge/1420452224764002246"
    );

    let event = one(send(CLOSE, &json!({})));
    assert_eq!(event.name, "alert.closed");
    assert_eq!(event.subject, "Opsgenie alert #23 closed: test alert");
    assert_eq!(
        event.dedup_key,
        "052652ac-5d1c-464a-812a-7dd18bbfba8c/Close/1420452374669001603"
    );
}

#[test]
fn writes_the_priority_and_description_when_the_action_has_them() {
    let body = changed(CREATE, |v| {
        v["alert"]["priority"] = json!("P1");
        v["alert"]["description"] = json!("disk full on db-1");
        v["alert"]["entity"] = json!("db-1");
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(
        event.payload,
        Value::String(
            "Opsgenie alert #23 created: test alert\n\
             Priority: P1\n\
             Alias: aliastest\n\
             Entity: db-1\n\
             Source: fili@ifountain.com\n\
             Tags: tag1, tag2\n\
             Team ids: team1, team2\n\
             By: fili@ifountain.com\n\
             Integration: Integration1\n\
             Description: disk full on db-1"
                .into()
        )
    );
}

#[test]
fn names_the_alert_by_its_id_or_not_at_all_when_fields_are_missing() {
    let body = changed(CLOSE, |v| {
        v["alert"]["tinyId"] = json!("");
        v["alert"]["message"] = json!("  ");
        v["alert"]["updatedAt"] = json!("later");
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(
        event.subject,
        "Opsgenie alert 052652ac-5d1c-464a-812a-7dd18bbfba8c closed"
    );
    assert_eq!(
        event.dedup_key,
        "052652ac-5d1c-464a-812a-7dd18bbfba8c/Close/later"
    );

    let event = one(send(r#"{"action": "Close"}"#, &json!({})));
    assert_eq!(
        event.payload,
        Value::String("An Opsgenie alert closed".into())
    );
    assert_eq!(event.subject, "An Opsgenie alert closed");
    assert_eq!(event.dedup_key, "/Close");
    assert_eq!(event.faq, []);
}

#[test]
fn cuts_a_long_subject() {
    let message = "disk ".repeat(40);
    let body = changed(CREATE, |v| v["alert"]["message"] = json!(message));
    let event = one(send(&body, &json!({})));
    let full = format!("Opsgenie alert #23 created: {}", message.trim());
    assert_eq!(event.subject, mesher_hook_sdk::subject(&full));
}

#[test]
fn writes_alert_escalated_from_the_docs_example() {
    let event = one(send(ESCALATE, &json!({})));
    assert_eq!(event.name, "alert.escalated");
    assert_eq!(
        event.payload,
        Value::String(
            "Opsgenie alert 7ba97e3a-d328-4b5e-8f9a-39e945a3869a escalated by test_esc\n\
             Notified: test@ifountain.com (user)\n\
             Repeat: 0\n\
             Integration: Webhook_Test"
                .into()
        )
    );
    assert_eq!(
        event.subject,
        "Opsgenie alert 7ba97e3a-d328-4b5e-8f9a-39e945a3869a escalated by test_esc"
    );
    assert_eq!(
        event.dedup_key,
        "7ba97e3a-d328-4b5e-8f9a-39e945a3869a/Escalate/51859f57-7fad-467b-ad79-59acbc69cb6a/\
         64818849-71d6-40ce-87c6-ed5e588702fd/0/0"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which alert?", "7ba97e3a-d328-4b5e-8f9a-39e945a3869a"),
            ("Which escalation?", "test_esc"),
            ("Who was notified?", "test@ifountain.com (user)"),
            ("Which integration?", "Webhook_Test"),
        ])
    );
}

#[test]
fn writes_an_escalation_with_missing_fields() {
    let body = changed(ESCALATE, |v| {
        v["escalationNotify"]["entity"] = json!("");
    });
    let event = one(send(&body, &json!({})));
    assert!(
        event
            .payload
            .as_str()
            .unwrap()
            .contains("Notified: test@ifountain.com\n")
    );

    let event = one(send(r#"{"action": "Escalate"}"#, &json!({})));
    assert_eq!(
        event.payload,
        Value::String("An Opsgenie alert escalated".into())
    );
    assert_eq!(event.dedup_key, "/Escalate////");
    assert_eq!(event.faq, []);
}

#[test]
fn other_actions_write_nothing() {
    none(&send(ADD_NOTE, &json!({})));
    none(&send(CUSTOM_ACTION, &json!({})));
}

#[test]
fn narrows_by_tags() {
    one(send(CREATE, &json!({"tags": ["other", " tag2 "]})));
    none(&send(CREATE, &json!({"tags": ["other"]})));
    none(&send(CLOSE, &json!({"tags": ["other"]})));
    // An escalation names no tags: it always passes.
    one(send(ESCALATE, &json!({"tags": ["other"]})));
}
