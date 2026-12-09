// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::Request;
use serde_json::{Map, Value, json};

use super::*;

fn input(inputs: Value, headers: &[(&str, &str)], body: &[u8]) -> HandleInput {
    let Value::Object(inputs) = inputs else {
        panic!("inputs are an object")
    };
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), vec![(*value).to_owned()]))
                .collect(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

#[test]
fn declares_a_required_secret_token_and_one_event() {
    let manifest = manifest();
    assert_eq!(manifest.name, "generic");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let token = &manifest.inputs[0];
    assert!(token.secret && token.required);
    assert!(!manifest.inputs[1].required);
    assert_eq!(manifest.events.len(), 1);
    assert_eq!(manifest.events[0].name, RECEIVED);
}

#[test]
fn a_bearer_token_passes_the_body_on() {
    let output = handle(&input(
        json!({ "token": "s3cret" }),
        &[
            ("authorization", "Bearer s3cret"),
            ("content-type", "application/json"),
            ("idempotency-key", "abc"),
        ],
        br#"{"n": 1}"#,
    ));
    assert!(output.accept);
    let event = &output.events[0];
    assert_eq!(event.payload, json!({ "n": 1 }));
    assert_eq!(event.dedup_key, "abc");
    assert_eq!(event.faq[0].a, "application/json");

    let output = handle(&input(
        json!({ "token": "s3cret", "header": "" }),
        &[("authorization", "Bearer s3cret"), ("x-request-id", "r-9")],
        b"plain",
    ));
    let event = &output.events[0];
    assert_eq!(
        (event.payload.clone(), event.dedup_key.as_str()),
        (json!("plain"), "r-9")
    );
    assert_eq!(event.faq, []);
}

#[test]
fn a_named_header_carries_the_token_as_is() {
    let inputs = json!({ "token": "s3cret", "header": "X-Token" });
    let output = handle(&input(inputs.clone(), &[("x-token", "s3cret")], b""));
    assert!(output.accept);
    assert_eq!(output.events[0].payload, Value::Null);
    // A key that is too long, or empty, is not used.
    let long = "k".repeat(256);
    for key in [long.as_str(), ""] {
        let output = handle(&input(
            inputs.clone(),
            &[("x-token", "s3cret"), ("idempotency-key", key)],
            b"",
        ));
        assert_eq!(output.events[0].dedup_key, "");
    }
    let output = handle(&input(inputs, &[("authorization", "Bearer s3cret")], b""));
    assert!(!output.accept);
}

#[test]
fn a_missing_or_wrong_token_is_refused() {
    let token = json!({ "token": "s3cret" });
    for headers in [
        &[][..],
        &[("authorization", "Bearer nope")][..],
        &[("authorization", "s3cret")][..],
    ] {
        let output = handle(&input(token.clone(), headers, b""));
        assert_eq!(
            (output.accept, output.reason.as_str()),
            (false, "the token is missing or wrong")
        );
    }
    let output = handle(&input(
        Value::Object(Map::new()),
        &[("authorization", "Bearer ")],
        b"",
    ));
    assert_eq!(output.reason, "the registration has no token");
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
