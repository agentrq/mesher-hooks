// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

// The example payload of LaunchDarkly's webhooks API page, as it gives it:
// an environment renamed.
const ENVIRONMENT_NAME: &str = include_str!("../fixtures/environment_name.json");
// An audit log entry built from the example of each field of
// `AuditLogEntryRep` ("Get audit log entry"): a flag turned on. Its
// `title` is the example the page gives under `target`, and its `_links`
// follow the shape of the webhooks example (the hook reads neither).
const FLAG_TURNED_ON: &str = include_str!("../fixtures/flag_turned_on.json");

/// `openssl dgst -sha256 -hmac s3cret` of `fixtures/flag_turned_on.json`.
const FLAG_TURNED_ON_SIGNATURE: &str =
    "92fb7c9634e50ead2cf21dea3b0c2fe7f252471424003d6e8af0ed73d2256291";

/// A delivery of `body` with the signature `signature`, to a registration
/// with the secret [`SECRET`].
fn delivery(signature: Option<&str>, body: impl AsRef<[u8]>) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(SECRET));
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: signature
                .map(|s| ("x-ld-signature".to_owned(), vec![s.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

/// `body`, signed with [`SECRET`].
fn send(body: &str) -> Output {
    let signature = hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes());
    handle(&delivery(Some(&signature), body))
}

/// The events of an accepted request, each of which the manifest declares.
fn events(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}");
    for event in &output.events {
        assert!(
            manifest().events.iter().any(|e| e.name == event.name),
            "{} is not in the manifest",
            event.name
        );
    }
    output.events
}

fn one(output: Output) -> EventOut {
    let [event] = <[EventOut; 1]>::try_from(events(output)).unwrap();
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

const BAD_SIGNATURE: &str = "X-LD-Signature does not match the secret";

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

/// The flag example with its one access set to `action`.
fn flag(action: &str) -> String {
    changed(FLAG_TURNED_ON, |v| {
        v["accesses"][0]["action"] = json!(action);
    })
}

const RESOURCE: &str = "proj/example-project:env/production:flag/example-flag";

#[test]
fn the_manifest_declares_the_secret_and_the_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "launchdarkly");
    assert_eq!(manifest.version, "1.0.0");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let [secret] = <[Input; 1]>::try_from(manifest.inputs).unwrap();
    assert!(secret.name == "secret" && secret.secret && secret.required);
    let names: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "flag.created",
            "flag.deleted",
            "flag.turned_on",
            "flag.turned_off",
            "flag.toggled",
            "flag.targeting_changed",
            "approval.requested",
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_signature_is_checked() {
    // An independent vector: openssl's HMAC of the fixture's bytes.
    let event = one(handle(&delivery(
        Some(FLAG_TURNED_ON_SIGNATURE),
        FLAG_TURNED_ON,
    )));
    assert_eq!(event.name, "flag.turned_on");
    let upper = FLAG_TURNED_ON_SIGNATURE.to_ascii_uppercase();
    assert!(handle(&delivery(Some(&format!(" {upper} ")), FLAG_TURNED_ON)).accept);

    rejected(&handle(&delivery(None, FLAG_TURNED_ON)), BAD_SIGNATURE);
    rejected(
        &handle(&delivery(Some("00"), FLAG_TURNED_ON)),
        BAD_SIGNATURE,
    );
    let tampered = FLAG_TURNED_ON.replace("Example feature flag", "Other flag");
    rejected(
        &handle(&delivery(Some(FLAG_TURNED_ON_SIGNATURE), tampered)),
        BAD_SIGNATURE,
    );
    let mut unset = delivery(Some(FLAG_TURNED_ON_SIGNATURE), FLAG_TURNED_ON);
    unset.inputs.insert("secret".into(), json!(""));
    rejected(&handle(&unset), BAD_SIGNATURE);
}

#[test]
fn a_body_that_is_not_an_entry_is_turned_away() {
    rejected(&send("not json"), "the body is not JSON");
    let ignored = send(r#"{"accesses": 1}"#);
    assert!(ignored.accept && ignored.events.is_empty());
    assert_eq!(
        ignored.reason,
        "the body is not a LaunchDarkly change history entry"
    );
}

#[test]
fn the_webhooks_example_is_not_a_flag_change() {
    none(&send(ENVIRONMENT_NAME));
}

#[test]
fn the_flag_example_turns_the_flag_on() {
    let event = one(send(FLAG_TURNED_ON));
    assert_eq!(event.name, "flag.turned_on");
    assert_eq!(
        event.subject,
        "LaunchDarkly flag Example feature flag turned on in production"
    );
    assert_eq!(
        event.payload,
        "LaunchDarkly flag Example feature flag turned on in production\n\
         Flag key: example-flag\n\
         Project: example-project\n\
         Environment: production\n\
         By: Ariel Flores (ariel@acme.com)\n\
         Change: Example, turning on the flag\n\
         Comment: This is an automated test"
    );
    assert_eq!(
        event.dedup_key,
        format!("1234a56b7c89d012345e678f/flag.turned_on/{RESOURCE}")
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which flag?", "example-flag"),
            ("Which project?", "example-project"),
            ("Which environment?", "production"),
            ("Who did it?", "Ariel Flores (ariel@acme.com)"),
        ])
    );
}

#[test]
fn on_or_off_comes_from_the_current_version_then_the_title_verb() {
    let off = changed(FLAG_TURNED_ON, |v| {
        v["titleVerb"] = json!("turned off the flag");
    });
    assert_eq!(one(send(&off)).name, "flag.turned_off");

    let current = |on: bool| {
        changed(&off, |v| {
            v["currentVersion"] = json!({ "environments": { "production": { "on": on } } });
        })
    };
    assert_eq!(one(send(&current(true))).name, "flag.turned_on");
    assert_eq!(one(send(&current(false))).name, "flag.turned_off");

    let unknown = changed(FLAG_TURNED_ON, |v| {
        v["titleVerb"] = json!("updated the flag");
        v["currentVersion"] = json!({ "environments": { "test": { "on": true } } });
    });
    let event = one(send(&unknown));
    assert_eq!(event.name, "flag.toggled");
    assert!(event.subject.ends_with("turned on or off in production"));
}

#[test]
fn each_flag_action_chooses_its_event() {
    for (action, name, verb) in [
        ("createFlag", "flag.created", "created"),
        ("deleteFlag", "flag.deleted", "deleted"),
        (
            "createApprovalRequest",
            "approval.requested",
            "has an approval request",
        ),
        ("updateRules", "flag.targeting_changed", "targeting changed"),
        (
            "updateTargets",
            "flag.targeting_changed",
            "targeting changed",
        ),
        (
            "updateFallthrough",
            "flag.targeting_changed",
            "targeting changed",
        ),
        (
            "updateOffVariation",
            "flag.targeting_changed",
            "targeting changed",
        ),
        (
            "updatePrerequisites",
            "flag.targeting_changed",
            "targeting changed",
        ),
    ] {
        let event = one(send(&flag(action)));
        assert_eq!(event.name, name, "{action}");
        assert_eq!(
            event.subject,
            format!("LaunchDarkly flag Example feature flag {verb} in production")
        );
    }
    for action in ["updateName", "updateTags", "reviewApprovalRequest", ""] {
        none(&send(&flag(action)));
    }
}

#[test]
fn every_flag_resource_of_an_entry_counts_once_per_event() {
    let body = changed(FLAG_TURNED_ON, |v| {
        v["accesses"] = json!([
            { "action": "updateRules", "resource": RESOURCE },
            { "action": "updateTargets", "resource": RESOURCE },
            { "action": "updateRules", "resource": "proj/example-project:env/test:flag/example-flag" },
            { "action": "updateRules", "resource": "proj/example-project:env/test" },
            { "action": "updateRules", "resource": "not a resource" },
        ]);
    });
    let events = events(send(&body));
    let keys: Vec<_> = events.iter().map(|e| e.dedup_key.as_str()).collect();
    assert_eq!(
        keys,
        [
            format!("1234a56b7c89d012345e678f/flag.targeting_changed/{RESOURCE}"),
            "1234a56b7c89d012345e678f/flag.targeting_changed/proj/example-project:env/test:flag/example-flag".to_owned(),
        ]
    );
    assert!(events[1].subject.ends_with("in test"));
}

#[test]
fn flag_resources_are_read_as_specifiers() {
    assert_eq!(
        FlagResource::parse("proj/p;tag:env/e;a,b:flag/f;x"),
        Some(FlagResource {
            project: "p",
            environment: "e",
            flag: "f"
        })
    );
    assert_eq!(
        FlagResource::parse("flag/f:other/o"),
        Some(FlagResource {
            project: "",
            environment: "",
            flag: "f"
        })
    );
    for specifier in ["", "proj/p:env/e", "proj/p:env/e:flag/", "proj/p:flag"] {
        assert_eq!(FlagResource::parse(specifier), None, "{specifier}");
    }
}

#[test]
fn a_bare_entry_is_named_by_its_resource_and_who_made_it() {
    let bare = |who: Value| {
        let mut body = json!({
            "_id": "e1",
            "accesses": [{ "action": "deleteFlag", "resource": "flag/f" }],
            "description": " Deleted it ",
        });
        body.as_object_mut()
            .unwrap()
            .extend(who.as_object().cloned().unwrap());
        one(send(&body.to_string()))
    };
    let event = bare(json!({}));
    assert_eq!(event.subject, "LaunchDarkly flag f deleted");
    assert_eq!(
        event.payload,
        "LaunchDarkly flag f deleted\nFlag key: f\nChange: Deleted it"
    );
    assert_eq!(event.dedup_key, "e1/flag.deleted/flag/f");
    assert_eq!(event.faq, faq(&[("Which flag?", "f")]));

    for (who, by) in [
        (json!({ "member": { "email": "a@b.c" } }), "a@b.c"),
        (json!({ "member": { "firstName": "Ariel" } }), "Ariel"),
        (
            json!({ "token": { "name": "DevOps token" } }),
            "token DevOps token",
        ),
        (json!({ "app": { "name": "An app" } }), "An app"),
    ] {
        let event = bare(who);
        assert!(
            event
                .payload
                .as_str()
                .unwrap()
                .contains(&format!("By: {by}")),
            "{event:?}"
        );
        assert_eq!(event.faq.last().unwrap().a, by);
    }
}
