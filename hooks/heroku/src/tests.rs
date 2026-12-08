// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are Heroku's own examples, copied as they are from
//! <https://devcenter.heroku.com/articles/webhook-events> (`api:build`
//! create and update, `api:release` create and update, `dyno` crashed and
//! down) and <https://devcenter.heroku.com/articles/app-webhooks> (the
//! `api:app` update under "Receiving webhooks").

use mesher_hook_sdk::{Faq, MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

const BUILD_CREATE: &str = include_str!("../fixtures/build.create.json");
const BUILD_UPDATE: &str = include_str!("../fixtures/build.update.json");
const RELEASE_CREATE: &str = include_str!("../fixtures/release.create.json");
const RELEASE_UPDATE: &str = include_str!("../fixtures/release.update.json");
const DYNO_CRASHED: &str = include_str!("../fixtures/dyno.crashed.json");
const DYNO_DOWN: &str = include_str!("../fixtures/dyno.down.json");
const APP_UPDATE: &str = include_str!("../fixtures/app.update.json");

/// `Heroku-Webhook-Hmac-SHA256` of [`BUILD_UPDATE`] under [`SECRET`], from
/// `openssl dgst -sha256 -hmac s3cret -binary < build.update.json | base64`.
const BUILD_UPDATE_SIGNATURE: &str = "GhhqyhZ2zYlfJrHjJLWoJJqTe9uxktiExtOhHUhnq8Y=";

const NOT_SIGNED: &str =
    "Heroku-Webhook-Hmac-SHA256 is not the signature of the body under the secret";
const NOT_JSON: &str = "the body is not JSON";

/// The base64 HMAC-SHA256 of `body` under `secret`, as Heroku signs.
fn signature(secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    STANDARD.encode(mac.finalize().into_bytes())
}

/// A delivery of `body` signed with [`SECRET`] as Heroku signs it, to a
/// registration that watches `apps` (none: every one).
fn delivery(body: impl AsRef<[u8]>, apps: &[&str]) -> HandleInput {
    let body = body.as_ref();
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(SECRET));
    if !apps.is_empty() {
        inputs.insert("apps".into(), json!(apps));
    }
    let headers = [
        ("content-type", "application/json".to_owned()),
        ("heroku-webhook-hmac-sha256", signature(SECRET, body)),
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

fn with_signature(mut input: HandleInput, signature: &str) -> HandleInput {
    input.request.headers.insert(
        "heroku-webhook-hmac-sha256".into(),
        vec![signature.to_owned()],
    );
    input
}

/// `fixture` with its `data` changed by `edit`.
fn edited(fixture: &str, edit: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(fixture).unwrap();
    edit(&mut body["data"]);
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

fn ignored(output: &Output, reason: &str) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, reason);
}

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

fn faqs(pairs: &[(&str, &str)]) -> Vec<Faq> {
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
    let manifest = manifest();
    assert_eq!(manifest.name, "heroku");
    let secret = &manifest.inputs[0];
    assert_eq!(secret.name, "secret");
    assert!(secret.secret && secret.required && secret.from_provider);
    assert_eq!(manifest.inputs[1].name, "apps");
    let events = manifest
        .events
        .iter()
        .map(|event| event.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        [
            "build.failed",
            "build.succeeded",
            "release.failed",
            "release.succeeded",
            "dyno.crashed"
        ]
    );
}

#[test]
fn the_icon_is_a_plain_svg() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    for unsafe_part in ["<script", "href", "url(", "<style", "<image"] {
        assert!(!svg.contains(unsafe_part), "{unsafe_part}");
    }
    assert!(manifest().icon.starts_with("data:image/svg+xml;base64,"));
}

#[test]
fn signs_the_body_as_openssl_does() {
    assert_eq!(
        signature(SECRET, BUILD_UPDATE.as_bytes()),
        BUILD_UPDATE_SIGNATURE
    );
    let input = with_signature(delivery(BUILD_UPDATE, &[]), BUILD_UPDATE_SIGNATURE);
    assert_eq!(one(handle(&input)).name, "build.succeeded");
}

#[test]
fn the_signature_is_checked() {
    let input = delivery(BUILD_UPDATE, &[]);
    // Missing.
    let mut missing = input.clone();
    missing.request.headers.clear();
    rejected(&handle(&missing), NOT_SIGNED);
    // Of another body, or under another secret.
    let other = signature(SECRET, b"{}");
    rejected(&handle(&with_signature(input.clone(), &other)), NOT_SIGNED);
    let other = signature("another", BUILD_UPDATE.as_bytes());
    rejected(&handle(&with_signature(input.clone(), &other)), NOT_SIGNED);
    // Hex, not base64; or base64 with its padding cut.
    let hex = hmac_sha256_hex(SECRET.as_bytes(), BUILD_UPDATE.as_bytes());
    rejected(&handle(&with_signature(input.clone(), &hex)), NOT_SIGNED);
    let unpadded = BUILD_UPDATE_SIGNATURE.trim_end_matches('=');
    rejected(
        &handle(&with_signature(input.clone(), unpadded)),
        NOT_SIGNED,
    );
    // No secret: never signed, even by an empty key.
    let mut no_secret = with_signature(input, &signature("", BUILD_UPDATE.as_bytes()));
    no_secret.inputs.insert("secret".into(), json!(""));
    rejected(&handle(&no_secret), NOT_SIGNED);
}

#[test]
fn a_body_that_is_no_notification_writes_nothing() {
    rejected(&handle(&delivery("not json", &[])), NOT_JSON);
    ignored(&handle(&delivery("[1]", &[])), NOT_A_NOTIFICATION);
    ignored(
        &handle(&delivery(r#"{"resource": 1}"#, &[])),
        NOT_A_NOTIFICATION,
    );
    for resource in ["build", "release", "dyno"] {
        let body = json!({"resource": resource, "data": "a string"}).to_string();
        ignored(&handle(&delivery(body, &[])), NOT_A_NOTIFICATION);
    }
    // Nulls read as empty: a build whose status is unknown.
    let body = json!({"id": null, "resource": "build", "actor": null, "data": {"status": null}});
    none(&handle(&delivery(body.to_string(), &[])));
    let body = json!({"resource": "dyno", "data": null});
    ignored(
        &handle(&delivery(body.to_string(), &[])),
        NOT_A_NOTIFICATION,
    );
}

#[test]
fn other_entities_and_states_write_nothing() {
    // The app updated, a build pending, a dyno down.
    for fixture in [APP_UPDATE, BUILD_CREATE, DYNO_DOWN] {
        none(&handle(&delivery(fixture, &[])));
    }
    // A release still pending, or expired.
    for status in ["pending", "expired"] {
        let body = edited(RELEASE_CREATE, |data| data["status"] = json!(status));
        none(&handle(&delivery(body, &[])));
    }
}

#[test]
fn a_build_succeeded() {
    let event = one(handle(&delivery(BUILD_UPDATE, &[])));
    assert_eq!(event.name, "build.succeeded");
    assert_eq!(event.subject, "Heroku build succeeded for example-app");
    assert_eq!(
        event.dedup_key,
        "build/d1315ea5-4885-4288-bc99-a470a005bbcc/succeeded"
    );
    assert_eq!(
        text(&event),
        "Heroku build of example-app succeeded\n\
         Build: d1315ea5-4885-4288-bc99-a470a005bbcc\n\
         Stack: heroku-16\n\
         Release: v10\n\
         By: username@example.com\n\
         Output: https://build-output.heroku.com/streams/01234567-89ab-cdef-0123-456789abcdef"
    );
    assert_eq!(
        event.faq,
        faqs(&[
            ("Which app?", "example-app"),
            (
                "What is the app id?",
                "7c9e1f74-ad2c-4daf-91e5-f07bb7cafe90"
            ),
            (
                "What is the build id?",
                "d1315ea5-4885-4288-bc99-a470a005bbcc"
            ),
            (
                "Where is the build output?",
                "https://build-output.heroku.com/streams/01234567-89ab-cdef-0123-456789abcdef"
            ),
            ("Which release did it make?", "v10"),
            ("Who started it?", "username@example.com"),
        ])
    );
}

#[test]
fn a_build_failed() {
    let body = edited(BUILD_UPDATE, |data| {
        data["status"] = json!("failed");
        data["release"] = Value::Null;
        data["user"] = Value::Null;
        data["source_blob"]["version"] = json!("8f2a3c1");
    });
    let event = one(handle(&delivery(body, &[])));
    assert_eq!(event.name, "build.failed");
    assert_eq!(event.subject, "Heroku build failed for example-app");
    assert_eq!(
        event.dedup_key,
        "build/d1315ea5-4885-4288-bc99-a470a005bbcc/failed"
    );
    // No release; the notification's actor started it.
    assert_eq!(
        text(&event),
        "Heroku build of example-app failed\n\
         Build: d1315ea5-4885-4288-bc99-a470a005bbcc\n\
         Source version: 8f2a3c1\n\
         Stack: heroku-16\n\
         By: username@example.com\n\
         Output: https://build-output.heroku.com/streams/01234567-89ab-cdef-0123-456789abcdef"
    );
    assert!(event.faq.contains(&Faq {
        q: "Which source version?".into(),
        a: "8f2a3c1".into()
    }));
}

#[test]
fn a_release_succeeded_once_for_its_create_and_update() {
    let create = one(handle(&delivery(RELEASE_CREATE, &[])));
    assert_eq!(create.name, "release.succeeded");
    let subject =
        "Heroku release v3 succeeded for sample-app-0339: Update DATABASE by heroku-postgresql";
    assert_eq!(create.subject, mesher_hook_sdk::subject(subject));
    assert_eq!(create.subject.chars().count(), MAX_SUBJECT_LENGTH);
    assert_eq!(
        text(&create),
        "Heroku release v3 of sample-app-0339 succeeded: Update DATABASE by heroku-postgresql\n\
         Release: 5f1463a4-0210-43ba-b906-52599e246482\n\
         Current: yes\n\
         By: heroku-postgresql@addons.heroku.com"
    );
    assert_eq!(
        create.faq,
        faqs(&[
            ("Which app?", "sample-app-0339"),
            (
                "What is the app id?",
                "44dc9c7a-771c-4a9e-bfe9-a8dbc1c55f4d"
            ),
            ("Which release?", "v3"),
            (
                "What is the release id?",
                "5f1463a4-0210-43ba-b906-52599e246482"
            ),
            (
                "What does it change?",
                "Update DATABASE by heroku-postgresql"
            ),
            ("Who made it?", "heroku-postgresql@addons.heroku.com"),
        ])
    );
    assert_eq!(
        create.dedup_key,
        "release/5f1463a4-0210-43ba-b906-52599e246482/succeeded"
    );
    // An update of the same release, also succeeded, has the same key.
    let update = edited(RELEASE_CREATE, |data| data["current"] = json!(false));
    let update = one(handle(&delivery(update, &[])));
    assert_eq!(update.dedup_key, create.dedup_key);
    assert!(text(&update).contains("\nCurrent: no\n"));
}

#[test]
fn a_release_failed() {
    let event = one(handle(&delivery(RELEASE_UPDATE, &[])));
    assert_eq!(event.name, "release.failed");
    assert_eq!(
        event.subject,
        "Heroku release v1 failed for sample-app-0008"
    );
    assert_eq!(
        event.dedup_key,
        "release/ddc2fba2-b2ad-41f5-bf7c-6e9b4614a53b/failed"
    );
    // No description, no `current`.
    assert_eq!(
        text(&event),
        "Heroku release v1 of sample-app-0008 failed\n\
         Release: ddc2fba2-b2ad-41f5-bf7c-6e9b4614a53b\n\
         By: user-0008@example.com"
    );
}

#[test]
fn a_dyno_crashed() {
    let event = one(handle(&delivery(DYNO_CRASHED, &[])));
    assert_eq!(event.name, "dyno.crashed");
    assert_eq!(
        event.subject,
        "Heroku dyno web.76bcb7fb4-552lh crashed on glacial-taiga-45701"
    );
    assert_eq!(event.dedup_key, "615fbe2a-5add-4658-93e6-a1b905d1c9a1");
    assert_eq!(
        text(&event),
        "Heroku dyno web.76bcb7fb4-552lh of glacial-taiga-45701 crashed\n\
         Exit status: 2\n\
         Command: /cnb/process/web\n\
         Process type: web\n\
         Size: dyno-1c-0.5gb\n\
         Release: v3"
    );
    assert_eq!(
        event.faq,
        faqs(&[
            ("Which app?", "glacial-taiga-45701"),
            (
                "What is the app id?",
                "7921ed93-b8b3-4437-9d13-509fcf32595c"
            ),
            ("Which dyno?", "web.76bcb7fb4-552lh"),
            ("What was its exit status?", "2"),
            ("What command was it running?", "/cnb/process/web"),
            ("Which release was it running?", "v3"),
        ])
    );
}

#[test]
fn resources_with_little_data() {
    // A build and a release with no id are keyed by the notification's id;
    // a crash with no id has no key.
    let build = json!({"id": "n1", "resource": "build", "data": {"status": "failed"}});
    let event = one(handle(&delivery(build.to_string(), &[])));
    assert_eq!(event.dedup_key, "n1");
    assert_eq!(event.subject, "Heroku build failed");
    assert_eq!(text(&event), "Heroku build failed");
    assert_eq!(event.faq, []);
    let release = json!({"id": "n2", "resource": "release", "data": {"status": "succeeded"}});
    let event = one(handle(&delivery(release.to_string(), &[])));
    assert_eq!(event.dedup_key, "n2");
    assert_eq!(text(&event), "Heroku release succeeded");
    let dyno = json!({"resource": "dyno", "data": {"state": "crashed", "exit_status": null}});
    let event = one(handle(&delivery(dyno.to_string(), &[])));
    assert_eq!(event.dedup_key, "");
    assert_eq!(text(&event), "Heroku dyno crashed");
    assert_eq!(event.faq, []);
}

#[test]
fn only_watched_apps() {
    let cases = [
        (BUILD_UPDATE, "example-app"),
        (RELEASE_UPDATE, "sample-app-0008"),
        (DYNO_CRASHED, "glacial-taiga-45701"),
    ];
    for (fixture, app) in cases {
        one(handle(&delivery(fixture, &["other", app])));
        none(&handle(&delivery(fixture, &["other"])));
    }
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
