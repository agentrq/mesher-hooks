// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "abc123seekrettttt";

/// The docs' JSON examples, byte for byte
/// (<https://docs.rollbar.com/docs/webhooks>, "Examples").
const DOCS_NEW_ITEM: &str = include_str!("../tests/fixtures/new_item.json");
const DOCS_OCCURRENCE: &str = include_str!("../tests/fixtures/occurrence.json");
const DOCS_ITEM_VELOCITY: &str = include_str!("../tests/fixtures/item_velocity.json");
const DOCS_EXP_REPEAT_ITEM: &str = include_str!("../tests/fixtures/exp_repeat_item.json");
const DOCS_DEPLOY: &str = include_str!("../tests/fixtures/deploy.json");

/// A request with `body` and the query `auth`, to a registration with
/// `token` that watches `environments` (none: every one).
fn request(body: &str, auth: Option<&str>, token: &str, environments: &[&str]) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("token".into(), json!(token));
    if !environments.is_empty() {
        inputs.insert("environments".into(), json!(environments));
    }
    let mut query = std::collections::BTreeMap::new();
    query.insert("mesher_hook_token".to_owned(), vec!["not-read".to_owned()]);
    if let Some(auth) = auth {
        query.insert("auth".to_owned(), vec![auth.to_owned()]);
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query,
            headers: [(
                "content-type".to_owned(),
                vec!["application/json".to_owned()],
            )]
            .into(),
            body: body.as_bytes().to_vec(),
        },
        inputs,
        now: "2026-12-09T20:30:00Z".into(),
    }
}

/// `body` delivered with the right token, to a registration watching every
/// environment.
fn delivered(body: &str) -> Output {
    handle(&request(body, Some(TOKEN), TOKEN, &[]))
}

/// The docs' "New item" example with another `event_name`, and `change`
/// made to its item: the docs show `resolved_item` only as XML, and
/// `reopened_item` and `reactivated_item` not at all.
fn new_item_as(event_name: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(DOCS_NEW_ITEM).unwrap();
    body["event_name"] = json!(event_name);
    change(&mut body["data"]["item"]);
    body.to_string()
}

/// The events of an accepted request, each of which the manifest declares.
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

/// The single event of an accepted request.
fn one(output: Output) -> EventOut {
    let [event] = <[EventOut; 1]>::try_from(events(output)).unwrap();
    event
}

fn none(output: Output) {
    assert_eq!(events(output), []);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

/// An event's payload text.
fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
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
    let manifest = manifest();
    assert_eq!(manifest.name, "rollbar");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(
        inputs,
        [("token", true, true), ("environments", false, false)]
    );
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "issue.created",
            "issue.unresolved",
            "issue.regressed",
            "issue.resolved",
            "issue.spiking",
            "issue.milestone",
            "deploy.reported",
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_docs_new_item_is_a_created_issue() {
    let event = one(delivered(DOCS_NEW_ITEM));
    assert_eq!(event.name, "issue.created");
    assert_eq!(
        event.payload,
        "New Rollbar item: testing aobg98wrwe\n\
         Item: #4\n\
         Environment: production\n\
         Level: error\n\
         Occurrences: 1\n\
         Message: testing aobg98wrwe\n\
         URL: https://rollbar.com/rollbar-acct/frontend-app/items/40"
    );
    assert_eq!(event.subject, "New Rollbar item: testing aobg98wrwe");
    assert_eq!(event.dedup_key, "new_item/272716944/issue.created");
    assert_eq!(
        event.faq,
        faq(&[
            ("What is the item?", "testing aobg98wrwe"),
            ("What is the item's counter (its number in Rollbar)?", "4"),
            ("What is the item id?", "272716944"),
            ("What is the project id?", "90"),
            ("Which environment?", "production"),
            ("What level?", "error"),
            ("How many times has it occurred?", "1"),
            (
                "What is the last occurrence's uuid?",
                "d2036647-e0b7-4cad-bc98-934831b9b6d1"
            ),
            (
                "Where is it?",
                "https://rollbar.com/rollbar-acct/frontend-app/items/40"
            ),
        ])
    );
}

#[test]
fn the_docs_every_occurrence_writes_nothing() {
    none(delivered(DOCS_OCCURRENCE));
}

#[test]
fn says_the_exception_of_the_last_occurrence() {
    // The docs' "Every occurrence" item, as a new item.
    let body = DOCS_OCCURRENCE.replace("\"occurrence\"", "\"new_item\"");
    let event = one(delivered(&body));
    assert_eq!(
        event.payload,
        "New Rollbar item: ValueError: Test\n\
         Item: #2\n\
         Environment: production\n\
         Level: error\n\
         Occurrences: 1\n\
         Exception: ValueError: Test\n\
         URL: https://rollbar.com/rollbar-acct/frontend-app/items/40"
    );
    assert!(
        event
            .faq
            .contains(&faq(&[("What was the exception?", "ValueError: Test")])[0])
    );
    let exception = |class: Value, message: Value| {
        exception(
            &json!({"last_occurrence": {"body": {"trace": {"exception": {
                "class": class, "message": message,
            }}}}}),
        )
    };
    assert_eq!(exception(json!("ValueError"), json!(null)), "ValueError");
    assert_eq!(exception(json!(null), json!("Test")), "Test");
    assert_eq!(exception(json!(null), json!(null)), "");
}

#[test]
fn the_docs_high_occurrence_rate_is_a_spiking_issue() {
    let event = one(delivered(DOCS_ITEM_VELOCITY));
    assert_eq!(event.name, "issue.spiking");
    assert_eq!(
        event.payload,
        "Rollbar item at a high occurrence rate: testing aobg98wrwe\n\
         Item: #4\n\
         Environment: production\n\
         Level: error\n\
         Occurrences: 10\n\
         Rate: 100 occurrences in 5 minutes\n\
         Message: testing aobg98wrwe\n\
         URL: https://rollbar.com/rollbar-acct/frontend-app/items/40"
    );
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject("Rollbar item at a high occurrence rate: testing aobg98wrwe")
    );
    assert_eq!(
        event.dedup_key,
        "item_velocity/272716944/481777744/100/300/issue.spiking"
    );
}

#[test]
fn a_rate_needs_its_threshold_and_window() {
    let mut body: Value = serde_json::from_str(DOCS_ITEM_VELOCITY).unwrap();
    body["data"]["trigger"]["window_size_description"] = json!(null);
    let event = one(delivered(&body.to_string()));
    assert!(!text(&event).contains("Rate:"), "{}", event.payload);
}

#[test]
fn the_docs_10_nth_occurrence_is_a_milestone() {
    let event = one(delivered(DOCS_EXP_REPEAT_ITEM));
    assert_eq!(event.name, "issue.milestone");
    assert_eq!(
        event.subject,
        "Rollbar item reached 10 occurrences: testing aobg98wrwe"
    );
    assert_eq!(
        event.dedup_key,
        "exp_repeat_item/272716944/10/issue.milestone"
    );
    // The 100th is another event.
    let body = DOCS_EXP_REPEAT_ITEM.replace("\"occurrences\": 10", "\"occurrences\": 100");
    assert_eq!(
        one(delivered(&body)).dedup_key,
        "exp_repeat_item/272716944/100/issue.milestone"
    );
}

#[test]
fn the_docs_deploy_is_reported() {
    let event = one(delivered(DOCS_DEPLOY));
    assert_eq!(event.name, "deploy.reported");
    assert_eq!(
        event.payload,
        "Rollbar deploy to production: e4b9b7db860b2e5ac799f8c06b9498b71ab270bb\n\
         Revision: e4b9b7db860b2e5ac799f8c06b9498b71ab270bb\n\
         Environment: production\n\
         Comment: deploying webs\n\
         Deployed by: brian"
    );
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject(
            "Rollbar deploy to production: e4b9b7db860b2e5ac799f8c06b9498b71ab270bb"
        )
    );
    assert_eq!(event.dedup_key, "deploy/187585");
    assert_eq!(
        event.faq,
        faq(&[
            (
                "Which revision?",
                "e4b9b7db860b2e5ac799f8c06b9498b71ab270bb"
            ),
            ("Which environment?", "production"),
            ("What is the deploy id?", "187585"),
            ("What is the project id?", "90"),
            ("Who deployed?", "brian"),
            ("What does its comment say?", "deploying webs"),
        ])
    );
}

#[test]
fn a_deploy_without_an_environment_is_still_reported() {
    let event = one(delivered(
        &json!({"event_name": "deploy", "data": {"deploy": {"id": 7, "revision": "abc"}}})
            .to_string(),
    ));
    assert_eq!(event.payload, "Rollbar deploy reported: abc\nRevision: abc");
    assert_eq!(event.dedup_key, "deploy/7");
    assert_eq!(
        event.faq,
        faq(&[("Which revision?", "abc"), ("What is the deploy id?", "7")])
    );
}

#[test]
fn a_reactivated_item_is_unresolved_and_regressed() {
    let body = new_item_as("reactivated_item", |item| {
        item["last_activated_timestamp"] = json!(1_382_656_000);
        item["activating_occurrence_id"] = json!(481_777_700);
    });
    let events = events(delivered(&body));
    let names: Vec<_> = events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["issue.unresolved", "issue.regressed"]);
    for event in &events {
        assert_eq!(
            event.subject,
            "Rollbar item reactivated: testing aobg98wrwe"
        );
        assert!(
            text(event).starts_with("Rollbar item reactivated: testing aobg98wrwe\nItem: #4\n")
        );
        assert_eq!(event.faq.len(), 9);
    }
    assert_eq!(
        events[0].dedup_key,
        "reactivated_item/272716944/1382656000///481777700/issue.unresolved"
    );
    assert_eq!(
        events[1].dedup_key,
        "reactivated_item/272716944/1382656000///481777700/issue.regressed"
    );
}

#[test]
fn a_reopened_item_is_unresolved() {
    let body = new_item_as("reopened_item", |item| {
        item["last_resolved_timestamp"] = json!(1_382_655_500);
    });
    let event = one(delivered(&body));
    assert_eq!(event.name, "issue.unresolved");
    assert_eq!(event.subject, "Rollbar item reopened: testing aobg98wrwe");
    assert_eq!(
        event.dedup_key,
        "reopened_item/272716944/1382655421/1382655500//481761639/issue.unresolved"
    );
}

#[test]
fn an_item_resolved_twice_is_two_events() {
    // As the docs' XML example: status 2.
    let resolved = |at: i64| {
        one(delivered(&new_item_as("resolved_item", |item| {
            item["status"] = json!(2);
            item["last_resolved_timestamp"] = json!(at);
            item["last_muted_timestamp"] = json!(null);
        })))
    };
    let first = resolved(1_382_656_142);
    assert_eq!(first.name, "issue.resolved");
    assert_eq!(first.subject, "Rollbar item resolved: testing aobg98wrwe");
    assert_eq!(
        first.dedup_key,
        "resolved_item/272716944/1382655421/1382656142//481761639/issue.resolved"
    );
    assert_ne!(first.dedup_key, resolved(1_382_657_000).dedup_key);
}

#[test]
fn reads_a_level_by_name_only() {
    // The webhook examples carry `level` as a number; the Read API as a name.
    let body = new_item_as("new_item", |item| {
        item.as_object_mut().unwrap().remove("last_occurrence");
    });
    assert!(!text(&one(delivered(&body))).contains("Level:"));
    let body = new_item_as("new_item", |item| {
        item.as_object_mut().unwrap().remove("last_occurrence");
        item["level"] = json!("critical");
    });
    assert!(text(&one(delivered(&body))).contains("\nLevel: critical\n"));
}

#[test]
fn an_item_without_a_counter_or_ids_still_writes() {
    let body = json!({"event_name": "new_item", "data": {"item": {"title": "Boom", "id": null}}});
    let event = one(delivered(&body.to_string()));
    assert_eq!(event.payload, "New Rollbar item: Boom");
    assert_eq!(event.dedup_key, "new_item//issue.created");
    assert_eq!(event.faq, faq(&[("What is the item?", "Boom")]));
}

#[test]
fn watches_some_environments_only() {
    let watching = |body: &str, environments: &[&str]| {
        handle(&request(body, Some(TOKEN), TOKEN, environments))
    };
    one(watching(DOCS_NEW_ITEM, &["staging", "production"]));
    none(watching(DOCS_NEW_ITEM, &["staging"]));
    one(watching(DOCS_DEPLOY, &["production"]));
    none(watching(DOCS_DEPLOY, &["staging"]));
}

#[test]
fn writes_nothing_for_other_bodies() {
    for body in [
        json!({"event_name": "occurrence", "data": {"item": {"id": 1}}}),
        json!({"event_name": "daily_summary"}),
        json!({"data": {"item": {"id": 1}}}),
        json!({"event_name": "new_item"}),
        json!({"event_name": "new_item", "data": {"item": "1"}}),
        json!({"event_name": "deploy", "data": {"item": {"id": 1}}}),
        json!({"event_name": "deploy", "data": {"deploy": []}}),
        json!([]),
    ] {
        none(delivered(&body.to_string()));
    }
}

#[test]
fn refuses_a_body_that_is_not_json() {
    rejected(
        &delivered("<rollbar><event_name>resolved_item</event_name></rollbar>"),
        NOT_JSON,
    );
}

#[test]
fn refuses_another_token_or_none() {
    for (auth, token) in [
        (Some("abc123"), TOKEN),
        (Some(""), TOKEN),
        (None, TOKEN),
        // An empty token never matches.
        (Some(""), ""),
        (None, ""),
    ] {
        rejected(&handle(&request(DOCS_NEW_ITEM, auth, token, &[])), NO_TOKEN);
    }
    let mut input = request(DOCS_NEW_ITEM, Some(TOKEN), TOKEN, &[]);
    input.inputs.remove("token");
    rejected(&handle(&input), NO_TOKEN);
}

#[test]
fn reads_strings_and_numbers_as_text() {
    let value = json!({"s": "x", "n": 12, "f": 1.5, "z": null, "o": {}});
    assert_eq!(scalar(&value, "/s"), "x");
    assert_eq!(scalar(&value, "/n"), "12");
    assert_eq!(scalar(&value, "/f"), "1.5");
    assert_eq!(scalar(&value, "/z"), "");
    assert_eq!(scalar(&value, "/o"), "");
    assert_eq!(scalar(&value, "/missing"), "");
}

/// A long exception or message is cut, so the event stays well under the
/// host's 64 KiB; one that fits is whole.
#[test]
fn long_texts_are_cut() {
    let mut body: Value = serde_json::from_str(DOCS_ITEM_VELOCITY).unwrap();
    let long = format!("{}é", "x".repeat(MAX_TEXT - 1));
    body["data"]["item"]["last_occurrence"]["body"] =
        json!({"trace": {"exception": {"message": long}}});
    let event = one(delivered(&body.to_string()));
    let cut = format!("{}{CUT}", "x".repeat(MAX_TEXT - 1));
    assert!(text(&event).contains(&format!("Exception: {cut}")));
    body["data"]["item"]["last_occurrence"]["body"] = json!({"message": {"body": long}});
    assert!(text(&one(delivered(&body.to_string()))).contains(&format!("Message: {cut}")));
    let fits = "y".repeat(MAX_TEXT);
    body["data"]["item"]["last_occurrence"]["body"] = json!({"message": {"body": fits}});
    assert!(text(&one(delivered(&body.to_string()))).contains(&format!("Message: {fits}\n")));
}

/// Two High occurrence rate rules passed by one occurrence are two events.
#[test]
fn each_rate_rule_has_its_own_key() {
    let mut body: Value = serde_json::from_str(DOCS_ITEM_VELOCITY).unwrap();
    body["data"]["trigger"] =
        json!({"window_size": 60, "window_size_description": "1 minute", "threshold": 10});
    assert_eq!(
        one(delivered(&body.to_string())).dedup_key,
        "item_velocity/272716944/481777744/10/60/issue.spiking"
    );
}
