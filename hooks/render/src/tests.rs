// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are Render's own examples from
//! <https://render.com/docs/webhooks.md>: the `deploy_ended` body under
//! "Request body" (its `// Only present for certain notification types`
//! comment, which is not JSON, dropped) and the `deploy_started` body under
//! "Fetching full event details". The other event types share that shape,
//! with the `type` and `status` the docs name for them. The signature test
//! vector is the Standard Webhooks libraries' own (`test_sign_function` in
//! `libraries/python/tests/test_webhooks.py` of
//! <https://github.com/standard-webhooks/standard-webhooks>).

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use mesher_hook_sdk::{Request, hmac_sha256_hex};
use serde_json::{Map, json};
use sha2::Sha256;

use super::*;

const DEPLOY_ENDED: &str = include_str!("../fixtures/deploy_ended.json");
const DEPLOY_STARTED: &str = include_str!("../fixtures/deploy_started.json");

/// The Standard Webhooks test vector: secret, message id, timestamp, body
/// and the signature they make.
const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const VECTOR_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
const TIMESTAMP: &str = "1614265330";
const VECTOR_BODY: &str = r#"{"test": 2432232314}"#;
const VECTOR_SIGNATURE: &str = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

/// [`TIMESTAMP`] as the host's time.
const NOW: &str = "2021-02-25T15:02:10Z";

/// The event and service in [`DEPLOY_ENDED`].
const EVENT_ID: &str = "evt-cuuuses015js70180jk0";
const SERVICE_ID: &str = "srv-cukouhrtq21c73e9scng";

const NOT_SIGNED: &str = "webhook-signature does not match the signing secret";

/// `webhook-signature` for `body` sent as message `id` at `timestamp`,
/// under [`SECRET`].
fn sign(id: &str, timestamp: &str, body: &[u8]) -> String {
    let key = STANDARD.decode(&SECRET["whsec_".len()..]).unwrap();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(body);
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

/// A delivery of `body` signed with [`SECRET`] as message [`EVENT_ID`] at
/// [`NOW`], to a registration watching `services` (none: every one).
fn delivery(body: impl AsRef<[u8]>, services: &[&str]) -> HandleInput {
    let body = body.as_ref();
    let mut inputs = Map::new();
    inputs.insert("signingSecret".into(), json!(SECRET));
    if !services.is_empty() {
        inputs.insert("services".into(), json!(services));
    }
    let headers = [
        ("webhook-id", EVENT_ID.to_owned()),
        ("webhook-timestamp", TIMESTAMP.to_owned()),
        ("webhook-signature", sign(EVENT_ID, TIMESTAMP, body)),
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
        now: NOW.into(),
    }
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

/// [`DEPLOY_ENDED`] as a `kind` notification with `status` (`None`: none).
fn notification(kind: &str, status: Option<&str>) -> String {
    let mut body: Value = serde_json::from_str(DEPLOY_ENDED).unwrap();
    body["type"] = json!(kind);
    match status {
        Some(status) => body["data"]["status"] = json!(status),
        None => {
            body["data"].as_object_mut().unwrap().remove("status");
        }
    }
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
        .map(|faq| (faq.q.as_str(), faq.a.as_str()))
        .collect()
}

#[test]
fn the_manifest_says_what_it_takes_and_writes() {
    let manifest = manifest();
    assert_eq!(manifest.name, "render");
    let secret = &manifest.inputs[0];
    assert_eq!(secret.name, "signingSecret");
    assert!(secret.secret && secret.required && secret.from_provider);
    assert_eq!(manifest.inputs[1].name, "services");
    let events = manifest
        .events
        .iter()
        .map(|event| event.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            "deploy.failed",
            "deploy.succeeded",
            "build.failed",
            "server.failed",
            "server.hardware_failed",
            "service.suspended",
            "cron_job.failed"
        ]
    );
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_standard_webhooks_vector_is_signed_and_writes_nothing() {
    assert_eq!(
        sign(VECTOR_ID, TIMESTAMP, VECTOR_BODY.as_bytes()),
        VECTOR_SIGNATURE
    );
    let input = delivery(VECTOR_BODY, &[]);
    let input = with_header(input, "webhook-id", Some(VECTOR_ID));
    let input = with_header(input, "webhook-signature", Some(VECTOR_SIGNATURE));
    none(&handle(&input));
    // The secret without its prefix is the same key.
    let mut bare = input.clone();
    bare.inputs
        .insert("signingSecret".into(), json!(&SECRET["whsec_".len()..]));
    none(&handle(&bare));
    // Several signatures, space-separated: one is enough.
    let several = format!("v1,bm9ldHUjKzFob2VudXRob2VodWUzMjRvdWVvdW9ldQo= {VECTOR_SIGNATURE}");
    none(&handle(&with_header(
        input.clone(),
        "webhook-signature",
        Some(&several),
    )));
    // Another version's signature does not count.
    let v2 = VECTOR_SIGNATURE.replace("v1,", "v2,");
    rejected(
        &handle(&with_header(input, "webhook-signature", Some(&v2))),
        NOT_SIGNED,
    );
}

#[test]
fn a_request_not_signed_with_the_secret_is_refused() {
    let input = delivery(DEPLOY_ENDED, &[]);
    for (secret, reason) in [
        ("", "the signing secret is not whsec_ and base64"),
        ("whsec_", "the signing secret is not whsec_ and base64"),
        (
            "whsec_not base64!",
            "the signing secret is not whsec_ and base64",
        ),
        ("whsec_c2VjcmV0", NOT_SIGNED),
    ] {
        let mut input = input.clone();
        input.inputs.insert("signingSecret".into(), json!(secret));
        rejected(&handle(&input), reason);
    }
    for (name, reason) in [
        ("webhook-signature", "webhook-signature is missing"),
        ("webhook-id", "webhook-id is missing"),
        ("webhook-timestamp", "webhook-timestamp is missing"),
    ] {
        rejected(&handle(&with_header(input.clone(), name, None)), reason);
    }
    // The id and the timestamp are signed with the body.
    rejected(
        &handle(&with_header(input.clone(), "webhook-id", Some("evt-2"))),
        NOT_SIGNED,
    );
    let mut tampered = input.clone();
    tampered.request.body.push(b' ');
    rejected(&handle(&tampered), NOT_SIGNED);
    // A hex HMAC of the body alone is not Render's signature.
    let hex = format!(
        "v1,{}",
        hmac_sha256_hex(SECRET.as_bytes(), DEPLOY_ENDED.as_bytes())
    );
    rejected(
        &handle(&with_header(input.clone(), "webhook-signature", Some(&hex))),
        NOT_SIGNED,
    );
    rejected(
        &handle(&with_header(input, "webhook-timestamp", Some("-1"))),
        "webhook-timestamp is not a Unix time",
    );
}

#[test]
fn a_timestamp_more_than_five_minutes_away_is_refused() {
    let at = |now: &str| {
        let mut input = delivery(DEPLOY_ENDED, &[]);
        input.now = now.into();
        handle(&input)
    };
    // Exactly five minutes either way is in time.
    assert!(at("2021-02-25T15:07:10Z").accept);
    assert!(at("2021-02-25T14:57:10Z").accept);
    for now in ["2021-02-25T15:07:11Z", "2021-02-25T14:57:09Z"] {
        rejected(
            &at(now),
            "webhook-timestamp is more than 5 minutes from now",
        );
    }
    rejected(&at(""), "the host gave no time to check webhook-timestamp");
}

#[test]
fn a_body_that_is_not_a_notification_writes_nothing() {
    rejected(&handle(&delivery("not json", &[])), "the body is not JSON");
    for body in ["[1]", r#"{"type": 1}"#, r#"{"data": "x"}"#] {
        ignored(
            &handle(&delivery(body, &[])),
            "the body is not a Render webhook notification",
        );
    }
}

#[test]
fn other_event_types_and_statuses_write_nothing() {
    none(&handle(&delivery(DEPLOY_STARTED, &[])));
    for (kind, status) in [
        ("deploy_ended", Some("canceled")),
        ("deploy_ended", None),
        ("build_ended", Some("succeeded")),
        ("build_ended", Some("canceled")),
        ("cron_job_run_ended", Some("succeeded")),
        ("job_run_ended", Some("failed")),
        ("server_available", None),
        ("service_resumed", None),
    ] {
        none(&handle(&delivery(notification(kind, status), &[])));
    }
}

#[test]
fn a_deploy_succeeded() {
    let event = one(handle(&delivery(DEPLOY_ENDED, &[])));
    assert_eq!(event.name, "deploy.succeeded");
    assert_eq!(event.subject, "Render deploy succeeded for my-service");
    assert_eq!(event.dedup_key, EVENT_ID);
    assert_eq!(
        text(&event),
        "Render deploy succeeded for my-service\n\
         Service: my-service (srv-cukouhrtq21c73e9scng)\n\
         Event: evt-cuuuses015js70180jk0\n\
         At: 2025-02-25T16:22:19.979294509Z\n\
         Details (Render API): https://api.render.com/v1/events/evt-cuuuses015js70180jk0"
    );
    assert_eq!(
        faq(&event),
        [
            ("Which service?", "my-service"),
            ("What is the service id?", SERVICE_ID),
            ("What is the event id?", EVENT_ID),
            ("When did it happen?", "2025-02-25T16:22:19.979294509Z"),
            (
                "Where are the event's details?",
                "https://api.render.com/v1/events/evt-cuuuses015js70180jk0"
            ),
        ]
    );
}

#[test]
fn every_event_is_named_from_its_type_and_status() {
    for (kind, status, name, subject) in [
        (
            "deploy_ended",
            Some("failed"),
            "deploy.failed",
            "Render deploy failed for my-service",
        ),
        (
            "build_ended",
            Some("failed"),
            "build.failed",
            "Render build failed for my-service",
        ),
        (
            "server_failed",
            None,
            "server.failed",
            "Render server failed for my-service",
        ),
        (
            "server_hardware_failure",
            None,
            "server.hardware_failed",
            "Render server hardware failure for my-service",
        ),
        (
            "service_suspended",
            None,
            "service.suspended",
            "Render service suspended for my-service",
        ),
        (
            "cron_job_run_ended",
            Some("failed"),
            "cron_job.failed",
            "Render cron job run failed for my-service",
        ),
    ] {
        let event = one(handle(&delivery(notification(kind, status), &[])));
        assert_eq!(event.name, name);
        assert_eq!(event.subject, subject);
        assert_eq!(event.dedup_key, EVENT_ID);
    }
}

#[test]
fn a_notification_with_little_data_says_little() {
    // No event id: keyed by webhook-id; no name: the service id.
    let body = json!({"type": "server_failed", "data": {"serviceId": SERVICE_ID}});
    let event = one(handle(&delivery(body.to_string(), &[])));
    assert_eq!(event.dedup_key, EVENT_ID);
    assert_eq!(
        event.subject,
        "Render server failed for srv-cukouhrtq21c73e9scng"
    );
    assert_eq!(
        text(&event),
        "Render server failed for srv-cukouhrtq21c73e9scng\n\
         Service: srv-cukouhrtq21c73e9scng"
    );
    // A name only.
    let body = json!({"type": "server_failed", "data": {"serviceName": "api"}});
    let event = one(handle(&delivery(body.to_string(), &[])));
    assert_eq!(text(&event), "Render server failed for api\nService: api");
    // Nothing at all, nulls included.
    let body = json!({"type": "service_suspended", "timestamp": null, "data": null});
    let event = one(handle(&delivery(body.to_string(), &[])));
    assert_eq!(event.subject, "Render service suspended");
    assert_eq!(text(&event), "Render service suspended");
    assert_eq!(event.faq, []);
}

#[test]
fn only_watched_services() {
    for watched in [SERVICE_ID, "my-service"] {
        one(handle(&delivery(DEPLOY_ENDED, &["other", watched])));
    }
    none(&handle(&delivery(DEPLOY_ENDED, &["other"])));
}
