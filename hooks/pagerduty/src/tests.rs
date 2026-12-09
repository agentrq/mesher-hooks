// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are PagerDuty's own examples, copied as they are from
//! <https://docs.pagerduty.com/developer/webhooks-overview> (the
//! `incident.priority_updated` and `service.updated` payloads, the
//! `incident` and `incident_note` data) and
//! <https://docs.pagerduty.com/integrations/webhooks> (the test event).

use mesher_hook_sdk::{Faq, MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

const PRIORITY_UPDATED: &str = include_str!("../fixtures/incident.priority_updated.json");
const SERVICE_UPDATED: &str = include_str!("../fixtures/service.updated.json");
const PING: &str = include_str!("../fixtures/pagey.ping.json");
const INCIDENT: &str = include_str!("../fixtures/incident.json");
const NOTE: &str = include_str!("../fixtures/incident_note.json");

/// The id of the event in [`PRIORITY_UPDATED`], which [`webhook`] keeps.
const EVENT_ID: &str = "5ac64822-4adc-4fda-ade0-410becf0de4f";

const NOT_SIGNED: &str = "X-PagerDuty-Signature has no v1 signature of the body under the secret";
const NOT_JSON: &str = "the body is not JSON";
const NOT_AN_EVENT: &str = "the body is not a PagerDuty V3 webhook event";

/// A delivery of `body` signed with [`SECRET`] as PagerDuty signs it, to a
/// registration that watches `services` (none: every one).
fn delivery(body: impl AsRef<[u8]>, services: &[&str]) -> HandleInput {
    let body = body.as_ref();
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(SECRET));
    if !services.is_empty() {
        inputs.insert("services".into(), json!(services));
    }
    let headers = [
        ("x-webhook-id", "w-1".to_owned()),
        ("user-agent", "PagerDuty-Webhook/V3.0".to_owned()),
        (
            "x-pagerduty-signature",
            format!("v1={}", hmac_sha256_hex(SECRET.as_bytes(), body)),
        ),
    ];
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), vec![value]))
                .collect(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

/// [`PRIORITY_UPDATED`] as an `event_type` event carrying `data`.
fn webhook(event_type: &str, data: Value) -> String {
    let mut body: Value = serde_json::from_str(PRIORITY_UPDATED).unwrap();
    body["event"]["event_type"] = json!(event_type);
    body["event"]["data"] = data;
    body.to_string()
}

fn incident_data() -> Value {
    serde_json::from_str(INCIDENT).unwrap()
}

fn note_data() -> Value {
    serde_json::from_str(NOTE).unwrap()
}

fn with_signature(mut input: HandleInput, signature: &str) -> HandleInput {
    input
        .request
        .headers
        .insert("x-pagerduty-signature".into(), vec![signature.into()]);
    input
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

fn faqs(pairs: &[(&str, &str)]) -> Vec<Faq> {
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
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert_eq!(
        icon,
        json!(svg_icon(include_str!("../icon.svg"))),
        "the icon is icon.svg"
    );
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "pagerduty", "version": "1.0.2", "icon": null,
            "description": "Incidents triggered, acknowledged, escalated, reassigned, reopened and resolved, and notes. Checks X-PagerDuty-Signature.",
            "inputs": [
                {"name": "secret", "label": "Secret of the PagerDuty webhook subscription", "type": "string", "secret": true, "fromProvider": true, "required": true},
                {"name": "services", "label": "Service IDs (empty is every service; notes name no service and are skipped when set)", "placeholder": "PF9KMXH", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "incident.triggered", "description": "An incident was triggered"},
                {"name": "incident.acknowledged", "description": "An incident was acknowledged"},
                {"name": "incident.escalated", "description": "An incident was escalated to another user"},
                {"name": "incident.reassigned", "description": "An incident was reassigned to another user"},
                {"name": "incident.reopened", "description": "A resolved incident was reopened"},
                {"name": "incident.resolved", "description": "An incident was resolved"},
                {"name": "incident.annotated", "description": "A note was added to an incident"},
            ],
        })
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

// HMAC-SHA256 test case 2 of RFC 4231, as PagerDuty's header carries it:
// the signature is right, so what fails is the body, which is not JSON.
#[test]
fn signs_the_body_as_rfc_4231_does() {
    let mut input = delivery("what do ya want for nothing?", &[]);
    input.inputs.insert("secret".into(), json!("Jefe"));
    let input = with_signature(
        input,
        "v1=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );
    rejected(&handle(&input), NOT_JSON);
}

#[test]
fn one_of_several_v1_signatures_must_match() {
    let right = hmac_sha256_hex(SECRET.as_bytes(), PING.as_bytes());
    let wrong = hmac_sha256_hex(b"old secret", PING.as_bytes());
    for header in [
        format!("v1={right}"),
        format!("v1={wrong},v1={right}"),
        format!("v1={right},v1={wrong}"),
        // Spaces or line breaks, as the docs print the header.
        format!("v1={wrong},\n v1={right}"),
        format!("v1={}", right.to_ascii_uppercase()),
    ] {
        none(&handle(&with_signature(delivery(PING, &[]), &header)));
    }
    for header in [
        String::new(),
        format!("v1={wrong}"),
        format!("v1={wrong},v1={wrong}"),
        // Another version, or no version.
        format!("v2={right}"),
        right.clone(),
        format!("v1={right}0"),
        format!("v1=,v1={}", &right[1..]),
    ] {
        rejected(
            &handle(&with_signature(delivery(PING, &[]), &header)),
            NOT_SIGNED,
        );
    }
}

#[test]
fn the_signature_is_checked() {
    // Missing.
    let mut input = delivery(PING, &[]);
    input.request.headers.remove("x-pagerduty-signature");
    rejected(&handle(&input), NOT_SIGNED);

    // The body changed.
    let mut input = delivery(PING, &[]);
    input.request.body.push(b' ');
    rejected(&handle(&input), NOT_SIGNED);

    // Another secret, an empty one (even when the body is signed with it),
    // a secret that is not text, or none.
    let mut input = delivery(PING, &[]);
    input.inputs.insert("secret".into(), json!("other"));
    rejected(&handle(&input), NOT_SIGNED);
    let input = with_signature(
        delivery(PING, &[]),
        &format!("v1={}", hmac_sha256_hex(b"", PING.as_bytes())),
    );
    let mut input = input;
    input.inputs.insert("secret".into(), json!(""));
    rejected(&handle(&input), NOT_SIGNED);
    input.inputs.insert("secret".into(), json!(5));
    rejected(&handle(&input), NOT_SIGNED);
    input.inputs.remove("secret");
    rejected(&handle(&input), NOT_SIGNED);
}

#[test]
fn a_body_that_is_no_event_writes_nothing() {
    rejected(&handle(&delivery("not json", &[])), NOT_JSON);
    rejected(&handle(&delivery(r#"{"event":"#, &[])), NOT_JSON);
    rejected(&handle(&delivery("", &[])), NOT_JSON);
    for body in [
        "5",
        r#"{"event":"x"}"#,
        r#"{"event":{"event_type":5}}"#,
        r#"{"event":{"event_type":"incident.triggered","data":{"number":"2"}}}"#,
    ] {
        let output = handle(&delivery(body, &[]));
        assert!(output.accept && output.events.is_empty(), "{body}");
        assert_eq!(output.reason, NOT_AN_EVENT, "{body}");
    }
    // serde takes a struct from an array too: an empty one is empty.
    for body in [
        "{}",
        "[]",
        r#"{"event":[]}"#,
        r#"{"event":null}"#,
        r#"{"event":{}}"#,
        r#"{"event":{"event_type":null,"data":null,"agent":null}}"#,
    ] {
        none(&handle(&delivery(body, &[])));
    }
}

#[test]
fn other_event_types_write_nothing() {
    // The docs' examples: the test event, a priority and a service updated.
    none(&handle(&delivery(PING, &[])));
    none(&handle(&delivery(PRIORITY_UPDATED, &[])));
    none(&handle(&delivery(SERVICE_UPDATED, &[])));
    for event_type in [
        "incident.delegated",
        "incident.unacknowledged",
        "incident.status_update_published",
        "incident.responder.added",
        "incident.",
        "incident",
        "service.triggered",
        "",
    ] {
        none(&handle(&delivery(
            webhook(event_type, incident_data()),
            &[],
        )));
    }
}

#[test]
fn an_incident_triggered() {
    let event = one(handle(&delivery(
        webhook("incident.triggered", incident_data()),
        &[],
    )));
    assert_eq!(event.name, "incident.triggered");
    assert_eq!(
        text(&event),
        "PagerDuty incident #2 triggered: A little bump in the road\n\
         Service: API Service\n\
         Urgency: high\n\
         Priority: P1\n\
         Assigned to: User 123\n\
         Escalation policy: Default\n\
         By: Tenex Engineer\n\
         https://acme.pagerduty.com/incidents/PGR0VU2"
    );
    assert_eq!(
        event.subject,
        "PagerDuty #2 triggered: A little bump in the road"
    );
    assert_eq!(event.dedup_key, EVENT_ID);
    assert_eq!(
        event.faq,
        faqs(&[
            (
                "Which incident?",
                "https://acme.pagerduty.com/incidents/PGR0VU2"
            ),
            ("What is the incident id?", "PGR0VU2"),
            ("Which service?", "API Service (PF9KMXH)"),
            ("What is the urgency?", "high"),
            ("Who is it assigned to?", "User 123"),
            ("Who did it?", "Tenex Engineer"),
        ])
    );
}

#[test]
fn every_incident_event_is_named_by_its_verb() {
    for verb in INCIDENT_VERBS {
        let event = one(handle(&delivery(
            webhook(&format!("incident.{verb}"), incident_data()),
            &[],
        )));
        assert_eq!(event.name, format!("incident.{verb}"));
        assert!(
            text(&event).starts_with(&format!(
                "PagerDuty incident #2 {verb}: A little bump in the road\n"
            )),
            "{verb}"
        );
        assert_eq!(
            event.subject,
            format!("PagerDuty #2 {verb}: A little bump in the road")
        );
    }
}

#[test]
fn an_incident_reassigned_to_several_by_automation() {
    let mut data = incident_data();
    data["assignees"] = json!([
        {"id": "PTUXL6G", "summary": "User 123", "type": "user_reference"},
        {"id": "PXPGF42", "summary": null, "type": "user_reference"},
    ]);
    data["priority"] = Value::Null;
    data["service"]["summary"] = Value::Null;
    let mut body: Value = serde_json::from_str(&webhook("incident.reassigned", data)).unwrap();
    body["event"]["agent"] = Value::Null;
    let event = one(handle(&delivery(body.to_string(), &[])));
    assert_eq!(
        text(&event),
        "PagerDuty incident #2 reassigned: A little bump in the road\n\
         Service: PF9KMXH\n\
         Urgency: high\n\
         Assigned to: User 123, PXPGF42\n\
         Escalation policy: Default\n\
         https://acme.pagerduty.com/incidents/PGR0VU2"
    );
    assert_eq!(event.faq[2], faqs(&[("Which service?", "PF9KMXH")])[0]);
    assert_eq!(
        event.faq.last().unwrap(),
        &faqs(&[("Who is it assigned to?", "User 123, PXPGF42")])[0]
    );
}

#[test]
fn an_incident_with_little_data() {
    let event = one(handle(&delivery(
        r#"{"event":{"event_type":"incident.resolved","data":{"id":"PGR0VU2","service":{"summary":"API Service"}}}}"#,
        &[],
    )));
    assert_eq!(
        text(&event),
        "PagerDuty incident PGR0VU2 resolved\nService: API Service"
    );
    assert_eq!(event.subject, "PagerDuty PGR0VU2 resolved");
    assert_eq!(
        event.faq,
        faqs(&[
            ("What is the incident id?", "PGR0VU2"),
            ("Which service?", "API Service"),
        ])
    );
    // No event id: the delivery's.
    assert_eq!(event.dedup_key, "w-1");

    let mut input = delivery(
        r#"{"event":{"id":"","event_type":"incident.resolved","data":null}}"#,
        &[],
    );
    input.request.headers.remove("x-webhook-id");
    let event = one(handle(&input));
    assert_eq!(text(&event), "PagerDuty incident resolved");
    assert_eq!(event.subject, "PagerDuty resolved");
    assert_eq!(event.faq, []);
    assert_eq!(event.dedup_key, "");
}

#[test]
fn a_long_title_makes_a_short_subject() {
    let mut data = incident_data();
    data["title"] = json!("disk\nfull ".repeat(30));
    let event = one(handle(&delivery(webhook("incident.triggered", data), &[])));
    assert_eq!(event.subject.chars().count(), MAX_SUBJECT_LENGTH);
    assert!(
        event
            .subject
            .starts_with("PagerDuty #2 triggered: disk full disk")
    );
    assert!(event.subject.ends_with('…'));
}

#[test]
fn a_note_added() {
    let event = one(handle(&delivery(
        webhook("incident.annotated", note_data()),
        &[],
    )));
    assert_eq!(event.name, "incident.annotated");
    assert_eq!(
        text(&event),
        "Tenex Engineer added a note to PagerDuty incident A little bump in the road:\n\
         I sure am glad we are using PagerDuty!\n\
         https://acme.pagerduty.com/incidents/PGR0VU2"
    );
    assert_eq!(event.subject, "PagerDuty note on A little bump in the road");
    assert_eq!(event.dedup_key, EVENT_ID);
    assert_eq!(
        event.faq,
        faqs(&[
            (
                "Which incident?",
                "https://acme.pagerduty.com/incidents/PGR0VU2"
            ),
            ("What is the incident id?", "PGR0VU2"),
            ("What is the note id?", "P2LA89X"),
            ("Who wrote it?", "Tenex Engineer"),
        ])
    );
}

#[test]
fn a_trimmed_note_by_automation() {
    let mut data = note_data();
    data["trimmed"] = json!(true);
    data["incident"]["summary"] = Value::Null;
    let mut body: Value = serde_json::from_str(&webhook("incident.annotated", data)).unwrap();
    body["event"]["agent"] = Value::Null;
    let event = one(handle(&delivery(body.to_string(), &[])));
    assert_eq!(
        text(&event),
        "Someone added a note to PagerDuty incident PGR0VU2:\n\
         I sure am glad we are using PagerDuty!\n\
         (The note was trimmed: PagerDuty has all of it.)\n\
         https://acme.pagerduty.com/incidents/PGR0VU2"
    );
    assert_eq!(event.subject, "PagerDuty note on PGR0VU2");
    assert_eq!(event.faq.len(), 3, "nobody wrote it");

    let event = one(handle(&delivery(
        r#"{"event":{"event_type":"incident.annotated"}}"#,
        &[],
    )));
    assert_eq!(text(&event), "Someone added a note to PagerDuty incident");
    assert_eq!(event.subject, "PagerDuty note on");
    assert_eq!(event.faq, []);
}

#[test]
fn only_watched_services() {
    let body = webhook("incident.triggered", incident_data());
    one(handle(&delivery(&body, &["PF9KMXH"])));
    one(handle(&delivery(&body, &["P393ZNQ", "PF9KMXH"])));
    none(&handle(&delivery(&body, &["P393ZNQ"])));
    // By id, not by name.
    none(&handle(&delivery(&body, &["API Service"])));

    // An item that is not text is no service.
    let mut input = delivery(&body, &[]);
    input
        .inputs
        .insert("services".into(), json!([5, "PF9KMXH"]));
    one(handle(&input));
    input.inputs.insert("services".into(), json!([5]));
    one(handle(&input));

    // A note names no service: only a registration of every service takes it.
    let note = webhook("incident.annotated", note_data());
    none(&handle(&delivery(&note, &["PF9KMXH"])));
    one(handle(&delivery(&note, &[])));
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
