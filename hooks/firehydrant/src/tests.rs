// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are FireHydrant's own example payloads, copied as they are
//! from <https://docs.firehydrant.com/docs/webhooks> ("Incident Event
//! Payload", "Change Event Payload", "Signals Activity Payload"). The
//! docs give no signature to check against: the one of
//! [`ALERT_SIGNATURE`] is `openssl dgst -sha256 -hmac s3cret` of the alert
//! fixture.

use mesher_hook_sdk::{Faq, MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

const INCIDENT: &str = include_str!("../fixtures/incident.json");
const CHANGE_EVENT: &str = include_str!("../fixtures/change_event.json");
const ALERT: &str = include_str!("../fixtures/signals_alert.json");

/// The signature of [`ALERT`] under [`SECRET`], made by `openssl`.
const ALERT_SIGNATURE: &str = "11295dfcfabc6848552126e4b83467ce4d99e8d3bfa246b2875eda646ee07073";

const INCIDENT_ID: &str = "04d9fd1a-ba9c-417d-b396-58a6e2c374de";
const ALERT_ID: &str = "6f767579-0015-400e-8c6e-cb481d5760c2";

const NOT_SIGNED: &str = "fh-signature is not the HMAC-SHA256 of the body under the secret";
const NOT_JSON: &str = "the body is not JSON";
const NOT_A_WEBHOOK: &str = "the body is not a FireHydrant webhook";

/// A delivery of `body` with the `fh-signature` `signature`, to a
/// registration with the secret `secret` that watches `severities` (none:
/// every one).
fn signed_as(body: &[u8], signature: &str, secret: &str, severities: &[&str]) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(secret));
    if !severities.is_empty() {
        inputs.insert("severities".into(), json!(severities));
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: [("fh-signature".to_owned(), vec![signature.to_owned()])]
                .into_iter()
                .collect(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

/// A delivery of `body` signed with [`SECRET`] as FireHydrant signs it, to
/// a registration that watches `severities` (none: every one).
fn delivery(body: impl AsRef<[u8]>, severities: &[&str]) -> HandleInput {
    let body = body.as_ref();
    let signature = hmac_sha256_hex(SECRET.as_bytes(), body);
    signed_as(body, &signature, SECRET, severities)
}

/// [`INCIDENT`] with `change` made to its incident.
fn incident_with(change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(INCIDENT).unwrap();
    change(&mut body["data"]["incident"]);
    body.to_string()
}

/// [`INCIDENT`] at the milestone `milestone`.
fn incident_at(milestone: &str) -> String {
    incident_with(|incident| incident["current_milestone"] = json!(milestone))
}

/// [`ALERT`] with the status `status`.
fn alert_with(status: &str) -> String {
    let mut body: Value = serde_json::from_str(ALERT).unwrap();
    body["data"]["alert"]["status"] = json!(status);
    body.to_string()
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
            "abiVersion": 1, "name": "firehydrant", "version": "1.0.1", "icon": null,
            "description": "Incidents opened, moved to another milestone and resolved, and Signals alerts opened and resolved. Checks fh-signature.",
            "inputs": [
                {
                    "name": "secret", "label": "Secret of the FireHydrant webhook",
                    "type": "string", "secret": true, "fromProvider": true, "required": true
                },
                {
                    "name": "severities",
                    "label": "Incident severities (empty is every one; Signals alerts carry none and are always written)",
                    "placeholder": "SEV1", "type": "array", "items": "string"
                }
            ],
            "events": [
                { "name": "incident.opened", "description": "An incident was opened" },
                {
                    "name": "incident.milestone_changed",
                    "description": "An incident moved to another milestone (mitigated, a retrospective, closed, ...)"
                },
                { "name": "incident.resolved", "description": "An incident was resolved" },
                { "name": "alert.opened", "description": "A Signals alert was opened" },
                { "name": "alert.resolved", "description": "A Signals alert was resolved" }
            ]
        })
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_fixtures_are_the_docs_examples_as_json() {
    for fixture in [INCIDENT, CHANGE_EVENT, ALERT] {
        serde_json::from_str::<Value>(fixture).unwrap();
    }
}

#[test]
fn takes_a_signature_made_elsewhere() {
    let out = one(handle(&signed_as(
        ALERT.as_bytes(),
        ALERT_SIGNATURE,
        SECRET,
        &[],
    )));
    assert_eq!(out.name, "alert.opened");
    // In capitals, too.
    let upper = ALERT_SIGNATURE.to_ascii_uppercase();
    let out = one(handle(&signed_as(ALERT.as_bytes(), &upper, SECRET, &[])));
    assert_eq!(out.name, "alert.opened");
}

#[test]
fn rejects_a_request_not_signed_with_the_secret() {
    let body = ALERT.as_bytes();
    // Signed with another secret.
    rejected(
        &handle(&signed_as(body, ALERT_SIGNATURE, "other", &[])),
        NOT_SIGNED,
    );
    // No signature.
    rejected(&handle(&signed_as(body, "", SECRET, &[])), NOT_SIGNED);
    // A body changed after it was signed.
    let changed = alert_with("resolved");
    rejected(
        &handle(&signed_as(changed.as_bytes(), ALERT_SIGNATURE, SECRET, &[])),
        NOT_SIGNED,
    );
    // A registration with no secret takes nothing, even signed with none.
    let empty = hmac_sha256_hex(b"", body);
    rejected(&handle(&signed_as(body, &empty, "", &[])), NOT_SIGNED);
    let mut no_secret = signed_as(body, &empty, "", &[]);
    no_secret.inputs.clear();
    rejected(&handle(&no_secret), NOT_SIGNED);
}

#[test]
fn rejects_a_body_that_is_not_json_and_ignores_one_that_is_no_webhook() {
    rejected(&handle(&delivery("{", &[])), NOT_JSON);
    let output = handle(&delivery("[1]", &[]));
    assert!(output.accept && output.events.is_empty());
    assert_eq!(output.reason, NOT_A_WEBHOOK);
    let output = handle(&delivery(r#"{"event": {"resource_type": 1}}"#, &[]));
    assert_eq!(output.reason, NOT_A_WEBHOOK);
}

#[test]
fn writes_a_resolved_incident_from_the_docs_example() {
    let out = one(handle(&delivery(INCIDENT, &[])));
    assert_eq!(out.name, "incident.resolved");
    assert_eq!(
        out.subject,
        "FireHydrant #602 resolved: Hark I hear an incident subscription webhook"
    );
    assert!(out.subject.chars().count() <= MAX_SUBJECT_LENGTH);
    assert_eq!(out.dedup_key, format!("incident/{INCIDENT_ID}/resolved"));
    assert_eq!(
        text(&out),
        "FireHydrant incident #602 resolved: Hark I hear an incident subscription webhook\n\
         Milestone: resolved\n\
         Severity: SEV2\n\
         Priority: P3\n\
         Started: 2023-07-25 13:34:49 UTC\n\
         Channel: inc-602-hark-i-hear-an-incident-subscription-webhook https://app.slack.com/client/TABC123/CABC123\n\
         Bridge: Webex Bridge https://meet123.webex.com/meet191/j.php\n\
         Internal status page: https://app.firehydrant.io/incidents/internal/status_page/OBSCURE_SLUG_HERE"
    );
    assert_eq!(
        out.faq,
        faqs(&[
            (
                "Which incident?",
                "#602: Hark I hear an incident subscription webhook"
            ),
            ("What is the incident id?", INCIDENT_ID),
            ("Which milestone is it at?", "resolved"),
            ("What is the severity?", "SEV2"),
            ("What is the priority?", "P3"),
            (
                "Where do responders talk?",
                "https://app.slack.com/client/TABC123/CABC123"
            ),
            (
                "Where is the call?",
                "https://meet123.webex.com/meet191/j.php"
            ),
        ])
    );
}

#[test]
fn writes_an_incident_opened_once_at_either_starting_milestone() {
    for milestone in ["started", "acknowledged"] {
        let out = one(handle(&delivery(incident_at(milestone), &[])));
        assert_eq!(out.name, "incident.opened");
        assert_eq!(
            out.subject,
            "FireHydrant #602 opened: Hark I hear an incident subscription webhook"
        );
        // One key for both, so an incident opened from an alert and then
        // acknowledged is opened once.
        assert_eq!(out.dedup_key, format!("incident/{INCIDENT_ID}/opened"));
        assert!(text(&out).contains(&format!("\nMilestone: {milestone}\n")));
    }
}

#[test]
fn writes_any_other_milestone_once_per_milestone() {
    for milestone in ["mitigated", "closed", "my_custom_milestone"] {
        let out = one(handle(&delivery(incident_at(milestone), &[])));
        assert_eq!(out.name, "incident.milestone_changed");
        // Cut to the subject's length.
        assert_eq!(
            out.subject,
            mesher_hook_sdk::subject(&format!(
                "FireHydrant #602 moved to {milestone}: Hark I hear an incident subscription webhook"
            ))
        );
        assert!(
            out.subject
                .starts_with(&format!("FireHydrant #602 moved to {milestone}: Hark"))
        );
        assert_eq!(out.dedup_key, format!("incident/{INCIDENT_ID}/{milestone}"));
        assert!(
            text(&out).starts_with(&format!("FireHydrant incident #602 moved to {milestone}: "))
        );
    }
}

#[test]
fn writes_what_an_incident_has_and_skips_what_it_lacks() {
    let body = incident_with(|incident| {
        incident["number"] = Value::Null;
        incident["name"] = Value::Null;
        incident["summary"] = json!("Checkout is down");
        incident["customer_impact_summary"] = json!("No one can pay");
        incident["description"] = json!("Since the deploy");
        incident["severity"] = Value::Null;
        incident["priority"] = json!({ "slug": "" });
        incident["started_at"] = Value::Null;
        incident["incident_channels"] = json!([{ "name": "", "url": "" }]);
        incident["conference_bridges"] = Value::Null;
        incident["private_status_page_url"] = json!("");
    });
    let out = one(handle(&delivery(body, &[])));
    assert_eq!(out.subject, format!("FireHydrant {INCIDENT_ID} resolved"));
    assert_eq!(
        text(&out),
        format!(
            "FireHydrant incident {INCIDENT_ID} resolved\n\
             Milestone: resolved\n\
             Summary: Checkout is down\n\
             Customer impact: No one can pay\n\
             Description: Since the deploy"
        )
    );
    assert_eq!(
        out.faq,
        faqs(&[
            ("Which incident?", INCIDENT_ID),
            ("What is the incident id?", INCIDENT_ID),
            ("Which milestone is it at?", "resolved"),
        ])
    );
}

#[test]
fn answers_where_responders_talk_from_the_first_channel_with_a_url() {
    let body = incident_with(|incident| {
        incident["incident_channels"] = json!([
            { "name": "inc-602", "url": "" },
            { "name": "inc-602-teams", "url": "https://teams.example/602" }
        ]);
    });
    let out = one(handle(&delivery(body, &[])));
    assert!(
        text(&out)
            .contains("\nChannel: inc-602\nChannel: inc-602-teams https://teams.example/602\n")
    );
    assert!(
        out.faq
            .iter()
            .any(|f| f.q == "Where do responders talk?" && f.a == "https://teams.example/602")
    );
}

#[test]
fn writes_nothing_for_an_incident_with_no_id_or_milestone() {
    none(&handle(&delivery(incident_at(""), &[])));
    let body = incident_with(|incident| incident["id"] = Value::Null);
    none(&handle(&delivery(body, &[])));
    none(&handle(&delivery(
        r#"{"event": {"operation": "UPDATED", "resource_type": "incident"}, "data": null}"#,
        &[],
    )));
}

#[test]
fn watches_some_severities_only_when_asked() {
    // In any case.
    let out = one(handle(&delivery(INCIDENT, &["SEV1", "sev2"])));
    assert_eq!(out.name, "incident.resolved");
    none(&handle(&delivery(INCIDENT, &["SEV1"])));
    let no_severity = incident_with(|incident| incident["severity"] = Value::Null);
    none(&handle(&delivery(no_severity, &["SEV1"])));
    // Signals alerts carry no severity: they are written all the same.
    let out = one(handle(&delivery(ALERT, &["SEV1"])));
    assert_eq!(out.name, "alert.opened");
}

#[test]
fn writes_an_alert_opened_from_the_docs_example() {
    let out = one(handle(&delivery(ALERT, &[])));
    assert_eq!(out.name, "alert.opened");
    assert_eq!(
        out.subject,
        "FireHydrant alert opened: This is the Summary/Title of the Alert"
    );
    assert_eq!(out.dedup_key, format!("alert/{ALERT_ID}/opened"));
    assert_eq!(
        text(&out),
        "FireHydrant alert opened: This is the Summary/Title of the Alert\n\
         This is the description of the Alert, if there is one\n\
         Started: 2024-03-29 22:50:07 UTC"
    );
    assert_eq!(
        out.faq,
        faqs(&[
            ("Which alert?", "This is the Summary/Title of the Alert"),
            ("What is the alert id?", ALERT_ID),
            ("What is its status?", "opened"),
        ])
    );
}

#[test]
fn writes_an_alert_resolved_with_its_decision() {
    let mut body: Value = serde_json::from_str(ALERT).unwrap();
    body["event"]["operation"] = json!("UPDATED");
    body["data"]["alert"]["status"] = json!("resolved");
    body["data"]["alert"]["decision"] = json!("RESOLVE");
    body["data"]["alert"]["summary"] = Value::Null;
    body["data"]["alert"]["body"] = json!("");
    let out = one(handle(&delivery(body.to_string(), &[])));
    assert_eq!(out.name, "alert.resolved");
    assert_eq!(out.subject, "FireHydrant alert resolved");
    assert_eq!(out.dedup_key, format!("alert/{ALERT_ID}/resolved"));
    assert_eq!(
        text(&out),
        "FireHydrant alert resolved\nStarted: 2024-03-29 22:50:07 UTC\nDecision: RESOLVE"
    );
    assert_eq!(
        out.faq,
        faqs(&[
            ("What is the alert id?", ALERT_ID),
            ("What is its status?", "resolved"),
            ("What was decided?", "RESOLVE"),
        ])
    );
}

#[test]
fn writes_nothing_for_other_alert_statuses_or_an_alert_with_no_id() {
    for status in ["acknowledged", "ignored", ""] {
        none(&handle(&delivery(alert_with(status), &[])));
    }
    let mut body: Value = serde_json::from_str(ALERT).unwrap();
    body["data"]["alert"]["id"] = Value::Null;
    none(&handle(&delivery(body.to_string(), &[])));
}

#[test]
fn writes_nothing_for_a_change_event_or_another_resource() {
    none(&handle(&delivery(CHANGE_EVENT, &[])));
    none(&handle(&delivery("{}", &[])));
    none(&handle(&delivery(
        r#"{"event": {"operation": "CREATED", "resource_type": "something_new"}, "data": {}}"#,
        &[],
    )));
}
