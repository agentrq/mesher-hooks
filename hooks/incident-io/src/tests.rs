// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are incident.io's own examples, copied as they are from
//! <https://docs.incident.io/openapi/webhooks.json> (each webhook's
//! `example`), and the signature is Svix's example from
//! <https://docs.svix.com/receiving/verifying-payloads/how-manual>.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use mesher_hook_sdk::{Faq, MAX_SUBJECT_LENGTH, Request};
use serde_json::{Map, json};
use sha2::Sha256;

use super::*;

const CREATED: &str = include_str!("../fixtures/public_incident.incident_created_v2.json");
const STATUS_UPDATED: &str =
    include_str!("../fixtures/public_incident.incident_status_updated_v2.json");
const FOLLOW_UP: &str = include_str!("../fixtures/public_incident.follow_up_created_v2.json");
const PRIVATE_CREATED: &str = include_str!("../fixtures/private_incident.incident_created_v2.json");
const PRIVATE_FOLLOW_UP: &str =
    include_str!("../fixtures/private_incident.follow_up_created_v2.json");

/// Svix's example: its secret, message id, timestamp, body and signature.
const SVIX_SECRET: &str = "whsec_plJ3nmyCDGBKInavdOK15jsl";
const SVIX_ID: &str = "msg_loFOjxBNrRLzqYUf";
const SVIX_TIMESTAMP: &str = "1731705121";
const SVIX_BODY: &str = r#"{"event_type":"ping","data":{"success":true}}"#;
const SVIX_SIGNATURE: &str = "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=";

/// The host's time at [`SVIX_TIMESTAMP`].
const NOW: &str = "2024-11-15T21:12:01Z";

/// The incident in the examples: its permalink and id.
const PERMALINK: &str = "https://app.incident.io/incidents/123";
const INCIDENT_ID: &str = "01FDAG4SAP5TYPT98WGR2N7W91";

/// `webhook-signature` for `body` sent as message `id` at `timestamp`,
/// under [`SVIX_SECRET`].
fn sign(id: &str, timestamp: &str, body: &[u8]) -> String {
    let key = STANDARD.decode(&SVIX_SECRET["whsec_".len()..]).unwrap();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(body);
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

/// A delivery of `body` signed with [`SVIX_SECRET`] as message `msg_1` at
/// [`NOW`], to a registration with `inputs` besides the secret.
fn delivery_with(body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let body = body.as_ref();
    let mut all = Map::new();
    all.insert("signingSecret".into(), json!(SVIX_SECRET));
    all.extend(inputs.as_object().unwrap().clone());
    let headers = [
        ("webhook-id", "msg_1".to_owned()),
        ("webhook-timestamp", SVIX_TIMESTAMP.to_owned()),
        ("webhook-signature", sign("msg_1", SVIX_TIMESTAMP, body)),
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
        inputs: all,
        now: NOW.into(),
    }
}

/// [`delivery_with`] no filter.
fn delivery(body: impl AsRef<[u8]>) -> HandleInput {
    delivery_with(body, &json!({}))
}

/// `input` with the header `name` set to `value`, or taken away.
fn with_header(mut input: HandleInput, name: &str, value: Option<&str>) -> HandleInput {
    match value {
        Some(value) => {
            input
                .request
                .headers
                .insert(name.into(), vec![value.into()]);
        }
        None => {
            input.request.headers.remove(name);
        }
    }
    input
}

/// The example `fixture`, its data changed by `change`.
fn changed(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(fixture).unwrap();
    let kind = body["event_type"].as_str().unwrap().to_owned();
    change(&mut body[kind]);
    body.to_string()
}

/// The single event of an accepted request, which the manifest must
/// declare, with `msg_1` as its dedup key.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, "");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{} is not in the manifest",
        event.name
    );
    assert_eq!(event.dedup_key, "msg_1");
    assert!(event.subject.chars().count() <= MAX_SUBJECT_LENGTH);
    event
}

fn none(output: &Output) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, "");
}

fn ignored(output: &Output, reason: &str) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, reason);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

fn faq(event: &EventOut) -> Vec<(&str, &str)> {
    event
        .faq
        .iter()
        .map(|Faq { q, a }| (q.as_str(), a.as_str()))
        .collect()
}

#[test]
fn the_manifest_says_what_it_takes_and_writes() {
    let m = manifest();
    assert_eq!(m.name, "incident-io");
    assert!(m.icon.starts_with("data:image/svg+xml;base64,"));
    let secret = &m.inputs[0];
    assert_eq!(secret.name, "signingSecret");
    assert!(secret.secret && secret.required && secret.from_provider);
    let names: Vec<_> = m.inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["signingSecret", "severities", "incidentTypes"]);
    let events: Vec<_> = m.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "incident.created",
            "incident.status_changed",
            "incident.resolved",
            "follow_up.created"
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn svix_example_is_signed_and_writes_nothing() {
    assert_eq!(
        sign(SVIX_ID, SVIX_TIMESTAMP, SVIX_BODY.as_bytes()),
        SVIX_SIGNATURE
    );
    let input = delivery(SVIX_BODY);
    let input = with_header(input, "webhook-id", Some(SVIX_ID));
    let input = with_header(input, "webhook-signature", Some(SVIX_SIGNATURE));
    none(&handle(&input));
    // The secret without its prefix is the same key.
    let mut bare = input.clone();
    bare.inputs.insert(
        "signingSecret".into(),
        json!(&SVIX_SECRET["whsec_".len()..]),
    );
    none(&handle(&bare));
    // While a secret rotates, Svix sends a signature for each: one is enough.
    let several = format!("v1,bm9ldHUjKzFob2VudXRob2VodWUzMjRvdWVvdW9ldQo= {SVIX_SIGNATURE}");
    none(&handle(&with_header(
        input.clone(),
        "webhook-signature",
        Some(&several),
    )));
    // Another version's signature does not count.
    let v2 = SVIX_SIGNATURE.replace("v1,", "v2,");
    rejected(
        &handle(&with_header(input, "webhook-signature", Some(&v2))),
        "webhook-signature does not match the signing secret",
    );
}

#[test]
fn a_request_not_signed_with_the_secret_is_refused() {
    let input = delivery(CREATED);
    for (secret, reason) in [
        ("", "the signing secret is not whsec_ and base64"),
        ("whsec_", "the signing secret is not whsec_ and base64"),
        (
            "whsec_not base64!",
            "the signing secret is not whsec_ and base64",
        ),
        (
            "whsec_c2VjcmV0",
            "webhook-signature does not match the signing secret",
        ),
    ] {
        let mut input = input.clone();
        input.inputs.insert("signingSecret".into(), json!(secret));
        rejected(&handle(&input), reason);
    }
    let mut no_secret = input.clone();
    no_secret.inputs.remove("signingSecret");
    rejected(
        &handle(&no_secret),
        "the signing secret is not whsec_ and base64",
    );
    for (name, reason) in [
        ("webhook-signature", "webhook-signature is missing"),
        ("webhook-id", "webhook-id is missing"),
        ("webhook-timestamp", "webhook-timestamp is missing"),
    ] {
        rejected(&handle(&with_header(input.clone(), name, None)), reason);
    }
    // The id and the timestamp are signed with the body.
    rejected(
        &handle(&with_header(input.clone(), "webhook-id", Some("msg_2"))),
        "webhook-signature does not match the signing secret",
    );
    let mut tampered = input.clone();
    tampered.request.body.push(b' ');
    rejected(
        &handle(&tampered),
        "webhook-signature does not match the signing secret",
    );
    rejected(
        &handle(&with_header(input, "webhook-timestamp", Some("-1"))),
        "webhook-timestamp is not a Unix time",
    );
}

#[test]
fn a_timestamp_more_than_five_minutes_away_is_refused() {
    let at = |now: &str| {
        let mut input = delivery(CREATED);
        input.now = now.into();
        handle(&input)
    };
    // Exactly five minutes either way is in time.
    assert!(at("2024-11-15T21:17:01Z").accept);
    assert!(at("2024-11-15T21:07:01Z").accept);
    for now in ["2024-11-15T21:17:02Z", "2024-11-15T21:07:00Z"] {
        rejected(
            &at(now),
            "webhook-timestamp is more than 5 minutes from now",
        );
    }
    rejected(&at(""), "the host gave no time to check webhook-timestamp");
}

#[test]
fn a_body_that_is_not_a_webhook_writes_nothing() {
    rejected(&handle(&delivery("{")), "the body is not JSON");
    for body in ["[]", "\"x\"", "null"] {
        ignored(
            &handle(&delivery(body)),
            "the body is not an incident.io webhook",
        );
    }
    for body in ["{}", r#"{"event_type":1}"#, r#"{"event_type":null}"#] {
        ignored(&handle(&delivery(body)), "the body has no event_type");
    }
    for kind in [
        "public_incident.incident_created_v2",
        "public_incident.incident_status_updated_v2",
        "public_incident.follow_up_created_v2",
        "private_incident.incident_created_v2",
        "private_incident.follow_up_created_v2",
    ] {
        let reason = format!("the body is not an incident.io {kind} webhook");
        // Its data missing, or not an object.
        ignored(
            &handle(&delivery(json!({ "event_type": kind }).to_string())),
            &reason,
        );
        ignored(
            &handle(&delivery(
                json!({ "event_type": kind, kind: "x" }).to_string(),
            )),
            &reason,
        );
    }
    // A field of the wrong type.
    ignored(
        &handle(&delivery(changed(CREATED, |d| d["name"] = json!(1)))),
        "the body is not an incident.io public_incident.incident_created_v2 webhook",
    );
}

#[test]
fn other_event_types_write_nothing() {
    for kind in [
        "public_incident.incident_updated_v2",
        "private_incident.incident_updated_v2",
        "public_incident.follow_up_updated_v2",
        "public_alert.alert_created_v1",
        "schedule.shift_change_v1",
    ] {
        let body = json!({ "event_type": kind, kind: { "id": "abc123" } });
        none(&handle(&delivery(body.to_string())));
    }
}

#[test]
fn an_incident_created_says_what_it_is() {
    let event = one(handle(&delivery(CREATED)));
    assert_eq!(event.name, "incident.created");
    assert_eq!(
        event.subject,
        "incident.io INC-123 created: Our database is sad"
    );
    assert_eq!(
        text(&event),
        "incident.io incident INC-123 created: Our database is sad\n\
         Status: Closed\n\
         Severity: Minor\n\
         Type: Production Outage\n\
         Our database is really really sad, and we don't know why yet.\n\
         https://app.incident.io/incidents/123"
    );
    assert_eq!(
        faq(&event),
        [
            ("Which incident?", PERMALINK),
            ("What is the incident id?", INCIDENT_ID),
            ("What is the reference?", "INC-123"),
            ("What is the severity?", "Minor"),
            ("What is the status?", "Closed"),
            ("What type of incident?", "Production Outage"),
        ]
    );
}

#[test]
fn an_incident_with_little_to_say_says_little() {
    let body = json!({
        "event_type": "public_incident.incident_created_v2",
        "public_incident.incident_created_v2": {
            "id": "01X", "reference": null, "name": "", "mode": "test",
            "severity": null, "incident_status": {"name": null},
        },
    });
    let event = one(handle(&delivery(body.to_string())));
    assert_eq!(event.subject, "incident.io 01X created");
    assert_eq!(text(&event), "incident.io incident 01X created\nMode: test");
    assert_eq!(faq(&event), [("What is the incident id?", "01X")]);
}

#[test]
fn a_status_change_says_from_what_to_what() {
    let body = changed(STATUS_UPDATED, |d| {
        d["previous_status"]["name"] = json!("Investigating");
        d["previous_status"]["category"] = json!("live");
        d["new_status"]["name"] = json!("Monitoring");
        d["new_status"]["category"] = json!("live");
    });
    let event = one(handle(&delivery(body)));
    assert_eq!(event.name, "incident.status_changed");
    assert_eq!(
        event.subject,
        "incident.io INC-123 status changed: Our database is sad"
    );
    assert_eq!(
        text(&event),
        "incident.io incident INC-123 status changed: Our database is sad\n\
         Status: Investigating → Monitoring\n\
         Update: We're working on a fix, hoping to ship in the next 30 minutes\n\
         Severity: Minor\n\
         Type: Production Outage\n\
         Our database is really really sad, and we don't know why yet.\n\
         https://app.incident.io/incidents/123"
    );
    let faq = faq(&event);
    assert_eq!(
        faq.last(),
        Some(&("What was the status before?", "Investigating"))
    );
    // The example, as it is: from Closed to Closed, both triage.
    let event = one(handle(&delivery(STATUS_UPDATED)));
    assert_eq!(event.name, "incident.status_changed");
    assert!(text(&event).contains("\nStatus: Closed → Closed\n"));
}

#[test]
fn an_incident_moved_into_post_incident_or_closed_is_resolved() {
    for (from, to, name) in [
        ("live", "learning", "incident.resolved"),
        ("live", "closed", "incident.resolved"),
        ("triage", "closed", "incident.resolved"),
        ("paused", "learning", "incident.resolved"),
        ("learning", "closed", "incident.status_changed"),
        ("closed", "learning", "incident.status_changed"),
        ("learning", "live", "incident.status_changed"),
        ("triage", "declined", "incident.status_changed"),
    ] {
        let body = changed(STATUS_UPDATED, |d| {
            d["previous_status"]["category"] = json!(from);
            d["new_status"]["category"] = json!(to);
        });
        let event = one(handle(&delivery(body)));
        assert_eq!(event.name, name, "{from} → {to}");
    }
    let body = changed(STATUS_UPDATED, |d| {
        d["previous_status"] = json!({"name": "Fixing", "category": "live"});
        d["new_status"] = json!({"name": "", "category": "closed"});
        d["message"] = json!(null);
    });
    let event = one(handle(&delivery(body)));
    assert_eq!(
        event.subject,
        "incident.io INC-123 resolved: Our database is sad"
    );
    assert!(text(&event).starts_with(
        "incident.io incident INC-123 resolved: Our database is sad\nStatus: Fixing\nSeverity:"
    ));
    let body = changed(STATUS_UPDATED, |d| {
        d["previous_status"] = json!(null);
        d["new_status"] = json!({"name": "Closed", "category": "closed"});
    });
    let event = one(handle(&delivery(body)));
    assert_eq!(event.name, "incident.resolved");
    assert!(text(&event).contains("\nStatus: Closed\n"));
    assert!(
        !faq(&event)
            .iter()
            .any(|(q, _)| *q == "What was the status before?")
    );
}

#[test]
fn a_follow_up_says_what_to_do() {
    let event = one(handle(&delivery(FOLLOW_UP)));
    assert_eq!(event.name, "follow_up.created");
    assert_eq!(
        event.subject,
        "incident.io follow-up: Cat is stuck in the tree"
    );
    assert_eq!(
        text(&event),
        "incident.io follow-up created on incident 01FCNDV6P870EA6S7TK1DSYDG0: Cat is stuck in the tree\n\
         Call the fire brigade\n\
         Status: outstanding\n\
         Priority: Urgent\n\
         Assigned to: Lisa Karlin Curtis"
    );
    assert_eq!(
        faq(&event),
        [
            ("What is the follow-up id?", "01FCNDV6P870EA6S7TK1DSYDG0"),
            ("What is the incident id?", "01FCNDV6P870EA6S7TK1DSYDG0"),
            ("Who is it assigned to?", "Lisa Karlin Curtis"),
            ("What is the priority?", "Urgent"),
        ]
    );
    let bare = json!({
        "event_type": "public_incident.follow_up_created_v2",
        "public_incident.follow_up_created_v2": {"title": null},
    });
    let event = one(handle(&delivery(bare.to_string())));
    assert_eq!(event.subject, "incident.io follow-up");
    assert_eq!(text(&event), "incident.io follow-up created on incident");
    assert_eq!(faq(&event), []);
}

#[test]
fn private_resources_come_with_their_id_only() {
    let event = one(handle(&delivery(PRIVATE_CREATED)));
    assert_eq!(event.name, "incident.created");
    assert_eq!(event.subject, "incident.io private incident created");
    assert_eq!(
        text(&event),
        "A private incident was created in incident.io\nId: abc123\n\
         The webhook carries its id only: read it with an API key that can see private incidents."
    );
    assert_eq!(faq(&event), [("What is the incident id?", "abc123")]);
    let event = one(handle(&delivery(PRIVATE_FOLLOW_UP)));
    assert_eq!(event.name, "follow_up.created");
    assert_eq!(event.subject, "incident.io follow-up on a private incident");
    assert!(
        text(&event).starts_with(
            "A follow-up was created on a private incident in incident.io\nId: abc123\n"
        )
    );
    assert_eq!(faq(&event), [("What is the follow-up id?", "abc123")]);
}

#[test]
fn a_registration_may_watch_some_severities_and_types() {
    let watch = |inputs: Value, body: &str| handle(&delivery_with(body, &inputs));
    for inputs in [
        json!({"severities": ["Minor"]}),
        json!({"severities": ["Critical", "Minor"]}),
        json!({"incidentTypes": ["Production Outage"]}),
        json!({"severities": ["Minor"], "incidentTypes": ["Production Outage"]}),
        json!({"severities": [], "incidentTypes": []}),
    ] {
        assert_eq!(one(watch(inputs.clone(), CREATED)).name, "incident.created");
        assert_eq!(
            one(watch(inputs, STATUS_UPDATED)).name,
            "incident.status_changed"
        );
    }
    for inputs in [
        json!({"severities": ["Critical"]}),
        json!({"severities": ["minor"]}),
        json!({"incidentTypes": ["Security"]}),
        json!({"severities": ["Minor"], "incidentTypes": ["Security"]}),
    ] {
        none(&watch(inputs.clone(), CREATED));
        none(&watch(inputs, STATUS_UPDATED));
    }
    // What names no severity or type passes only a registration that
    // watches every one.
    for body in [FOLLOW_UP, PRIVATE_CREATED, PRIVATE_FOLLOW_UP] {
        assert_eq!(watch(json!({}), body).events.len(), 1);
        none(&watch(json!({"severities": ["Minor"]}), body));
        none(&watch(
            json!({"incidentTypes": ["Production Outage"]}),
            body,
        ));
    }
}
