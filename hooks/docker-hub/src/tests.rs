// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

// The example payload of Docker's "Webhooks" page, as it gives it.
const PUSH: &str = include_str!("../fixtures/push.json");

/// A delivery whose URL has the token `sent`, to a registration with the
/// token [`TOKEN`] and `inputs`.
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
            query: sent
                .map(|token| (TOKEN_PARAM.to_owned(), vec![token.to_owned()]))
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

fn ignored(output: &Output, reason: &str) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, reason);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

const NO_TOKEN: &str = "the URL's token parameter does not match the token";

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
fn the_manifest_declares_the_inputs_and_the_event() {
    let manifest = manifest();
    assert_eq!(manifest.name, "docker-hub");
    assert_eq!(manifest.version, "1.0.0");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let [token, tags] = <[Input; 2]>::try_from(manifest.inputs).unwrap();
    assert!(token.name == "token" && token.secret && token.required);
    assert!(tags.name == "tags" && !tags.secret && !tags.required);
    let names: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["image.pushed"]);
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn a_request_without_the_token_is_rejected() {
    rejected(&handle(&delivery(None, PUSH, &json!({}))), NO_TOKEN);
    rejected(
        &handle(&delivery(Some("wrong"), PUSH, &json!({}))),
        NO_TOKEN,
    );
    rejected(
        &handle(&delivery(Some(""), PUSH, &json!({ "token": "" }))),
        NO_TOKEN,
    );
}

#[test]
fn a_body_that_is_not_a_push_is_turned_away() {
    rejected(&send("not json", &json!({})), "the body is not JSON");
    ignored(
        &send(r#"{"push_data": 1}"#, &json!({})),
        "the body is not a Docker Hub push",
    );
    ignored(&send("{}", &json!({})), "the body has no push_data");
}

#[test]
fn the_docs_example_is_a_push() {
    let event = one(send(PUSH, &json!({})));
    assert_eq!(event.name, "image.pushed");
    assert_eq!(
        event.subject,
        "Docker Hub: svendowideit/testhook:latest pushed by trustedbuilder"
    );
    assert_eq!(
        event.payload,
        "Docker Hub: svendowideit/testhook:latest pushed by trustedbuilder\n\
         Repository: svendowideit/testhook\n\
         Tag: latest\n\
         Pusher: trustedbuilder\n\
         Pushed at (Unix time): 1417566161\n\
         Visibility: private"
    );
    assert_eq!(event.dedup_key, "svendowideit/testhook/latest/1417566161");
    assert_eq!(
        event.faq,
        faq(&[
            ("Which repository?", "svendowideit/testhook"),
            ("Which tag?", "latest"),
            ("Who pushed it?", "trustedbuilder"),
        ])
    );
}

#[test]
fn only_watched_tags_fire() {
    for (tags, fires) in [
        (json!(["latest"]), true),
        (json!(["v*", " lat* "]), true),
        (json!(["v*"]), false),
        (json!([]), true),
    ] {
        let output = send(PUSH, &json!({ "tags": tags }));
        if fires {
            one(output);
        } else {
            none(&output);
        }
    }
}

#[test]
fn a_bare_push_says_what_it_can() {
    let public = changed(PUSH, |v| {
        v["repository"] = json!({ "namespace": "acme", "name": "api", "is_private": false });
        v["push_data"]["pushed_at"] = json!("soon");
    });
    let event = one(send(&public, &json!({})));
    assert_eq!(
        event.subject,
        "Docker Hub: acme/api:latest pushed by trustedbuilder"
    );
    assert!(
        event
            .payload
            .as_str()
            .unwrap()
            .ends_with("Pushed at (Unix time): soon\nVisibility: public")
    );

    let bare =
        json!({ "repository": { "name": "api" }, "push_data": { "tag": "v1", "pushed_at": null } });
    let event = one(send(&bare.to_string(), &json!({})));
    assert_eq!(event.subject, "Docker Hub: api:v1 pushed");
    assert_eq!(
        event.payload,
        "Docker Hub: api:v1 pushed\nRepository: api\nTag: v1"
    );
    // No push time: no key, or two pushes of api:v1 would share one.
    assert_eq!(event.dedup_key, "");

    let event = one(send(r#"{"push_data": {"tag": "v2"}}"#, &json!({})));
    assert_eq!(event.subject, "Docker Hub: tag v2 pushed");
    assert_eq!(event.faq, faq(&[("Which tag?", "v2")]));

    let event = one(send(
        r#"{"push_data": {}, "repository": {"repo_name": "a/b"}}"#,
        &json!({}),
    ));
    assert_eq!(event.subject, "Docker Hub: a/b pushed");

    let event = one(send(r#"{"push_data": {}}"#, &json!({})));
    assert_eq!(event.subject, "Docker Hub: an image pushed");
    assert_eq!(event.dedup_key, "");
    assert_eq!(event.faq, []);
}

#[test]
fn a_key_too_long_for_the_host_is_left_out() {
    let push = |name: &str| {
        json!({
            "repository": { "repo_name": name },
            "push_data": { "tag": "v1", "pushed_at": 1_417_566_161 }
        })
        .to_string()
    };
    // `<repository>/v1/1417566161` is 14 bytes more than the repository.
    let event = one(send(&push(&"r".repeat(255 - 14)), &json!({})));
    assert_eq!(event.dedup_key.len(), 255);
    let event = one(send(&push(&"r".repeat(255 - 13)), &json!({})));
    assert_eq!(event.dedup_key, "");
}
