// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "s3cret";

/// The docs' "JSON payload" example, made JSON (`tests/fixtures/README.md`).
const DOCS_PAYLOAD: &str = include_str!("../tests/fixtures/payload.json");

/// The docs' example with `trigger` set to `trigger` and the objects in
/// `drop` removed.
fn body(trigger: &Value, drop: &[&str]) -> String {
    let mut body: Value = serde_json::from_str(DOCS_PAYLOAD).unwrap();
    body["trigger"] = trigger.clone();
    for key in drop {
        body.as_object_mut().unwrap().remove(*key);
    }
    body.to_string()
}

/// The body of an error trigger `kind`, with `stateChange` `state`.
fn error_body(kind: &str, state: &str) -> String {
    body(
        &json!({"type": kind, "message": "1000th exception", "stateChange": state}),
        &["release"],
    )
}

/// A request with `body` and the query `token`, to a registration with
/// `token` that watches `projects` and `stages` (none: every one).
fn request(
    body: &str,
    sent: Option<&str>,
    token: &str,
    projects: &[&str],
    stages: &[&str],
) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("token".into(), json!(token));
    if !projects.is_empty() {
        inputs.insert("projects".into(), json!(projects));
    }
    if !stages.is_empty() {
        inputs.insert("releaseStages".into(), json!(stages));
    }
    let mut query = std::collections::BTreeMap::new();
    query.insert("mesher_hook_token".to_owned(), vec!["not-read".to_owned()]);
    if let Some(sent) = sent {
        query.insert("token".to_owned(), vec![sent.to_owned()]);
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query,
            headers: std::collections::BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        },
        inputs,
        now: "2026-12-09T20:30:00Z".into(),
    }
}

/// `body` delivered with the right token to a registration watching all.
fn delivered(body: &str) -> Output {
    handle(&request(body, Some(TOKEN), TOKEN, &[], &[]))
}

/// The events of an accepted request, each declared by the manifest.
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
fn text_of(event: &EventOut) -> &str {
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

/// The docs' error as a payload, under the line `what`.
fn error_payload(what: &str) -> String {
    format!(
        "{what}\n\
         Project: My Test Project\n\
         Error: NoMethodError: Unable to connect to database.\n\
         Context: auth/session#create\n\
         Severity: error\n\
         Status: open\n\
         Release stage: staging\n\
         App version: 1.1.3\n\
         Trigger: 1000th exception\n\
         By: Example User\n\
         URL: https://app.bugsnag.com/my-company/my-test-project/errors/56b9ca7f17025f8756f69054?event_id=56b9ca7f17025f8756f69054"
    )
}

const ERROR_TITLE: &str = "NoMethodError: Unable to connect to database.";

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "bugsnag");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(
        inputs,
        [
            ("token", true, true),
            ("projects", false, false),
            ("releaseStages", false, false)
        ]
    );
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "issue.created",
            "issue.unresolved",
            "issue.regressed",
            "issue.resolved",
            "issue.archived",
            "issue.spiking",
            "issue.milestone",
            "comment.created",
            "project.spiking",
            "release.created",
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_docs_example_every_time_an_error_occurs_writes_nothing() {
    none(delivered(DOCS_PAYLOAD));
}

#[test]
fn a_new_error_is_a_created_issue() {
    let event = one(delivered(&error_body("firstException", "")));
    assert_eq!(event.name, "issue.created");
    assert_eq!(
        text_of(&event),
        error_payload(&format!("New BugSnag error: {ERROR_TITLE}"))
    );
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject(&format!("New BugSnag error: {ERROR_TITLE}"))
    );
    assert_eq!(
        event.dedup_key,
        "firstException/56b9ca7f17025f8756f69054/staging/issue.created"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which project?", "My Test Project"),
            ("What was the exception?", ERROR_TITLE),
            ("What is the error id?", "56b9ca7f17025f8756f69054"),
            ("What is the event id?", "56b9ca7f17025f8756f69054"),
            ("Where in the app did it happen?", "auth/session#create"),
            (
                "Which request URL?",
                "http://localhost:3000/admin/raise_exception"
            ),
            ("Which release stage?", "staging"),
            ("Which app version?", "1.1.3"),
            ("Who is it assigned to?", "assigned.user@example.com"),
            ("Who did it?", "Example User"),
            (
                "Where is it?",
                "https://app.bugsnag.com/my-company/my-test-project/errors/56b9ca7f17025f8756f69054?event_id=56b9ca7f17025f8756f69054"
            ),
        ])
    );
}

#[test]
fn an_error_reopened_automatically_is_unresolved_and_regressed() {
    let events = events(delivered(&error_body("reopened", "")));
    let names: Vec<_> = events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["issue.unresolved", "issue.regressed"]);
    for event in &events {
        assert!(
            text_of(event).starts_with("BugSnag error reopened automatically: NoMethodError"),
            "{}",
            text_of(event)
        );
    }
    assert_eq!(
        events[0].dedup_key,
        "reopened/56b9ca7f17025f8756f69054/56b9ca7f17025f8756f69054/issue.unresolved"
    );
    assert_ne!(events[0].dedup_key, events[1].dedup_key);
}

#[test]
fn a_collaborators_state_change_is_its_event() {
    for (state, name, what) in [
        ("fixed", "issue.resolved", "BugSnag error marked fixed"),
        ("reopened", "issue.unresolved", "BugSnag error reopened"),
        ("snoozed", "issue.archived", "BugSnag error snoozed"),
        ("ignored", "issue.archived", "BugSnag error ignored"),
    ] {
        let event = one(delivered(&error_body("errorStateManualChange", state)));
        assert_eq!(event.name, name);
        assert_eq!(
            text_of(&event),
            error_payload(&format!("{what}: {ERROR_TITLE}"))
        );
        // No key: the same change may come again (fixed, reopened, fixed).
        assert_eq!(event.dedup_key, "");
    }
    // A snooze cancelled, an error unignored: the docs don't say what the
    // error is then.
    for state in ["snoozeCancelled", "unignored", ""] {
        none(delivered(&error_body("errorStateManualChange", state)));
    }
}

#[test]
fn frequent_errors_milestones_and_comments() {
    let event = one(delivered(&error_body("errorEventFrequency", "")));
    assert_eq!(event.name, "issue.spiking");
    assert!(text_of(&event).starts_with("BugSnag error occurring frequently: NoMethodError"));
    assert_eq!(
        event.dedup_key,
        "errorEventFrequency/56b9ca7f17025f8756f69054/56b9ca7f17025f8756f69054/issue.spiking"
    );
    let event = one(delivered(&error_body("powerTen", "")));
    assert_eq!(event.name, "issue.milestone");
    assert!(text_of(&event).starts_with("BugSnag error milestone: NoMethodError"));
    let event = one(delivered(&error_body("comment", "")));
    assert_eq!(event.name, "comment.created");
    assert_eq!(
        text_of(&event),
        error_payload(&format!("New BugSnag comment: {ERROR_TITLE}"))
    );
    // Its text is not documented, so two comments look alike: no key.
    assert_eq!(event.dedup_key, "");
}

#[test]
fn names_an_error_by_its_class_or_message() {
    let titled = |class: Value, message: Value| {
        let mut body: Value = serde_json::from_str(&error_body("firstException", "")).unwrap();
        body["error"]["exceptionClass"] = class;
        body["error"]["message"] = message;
        one(delivered(&body.to_string())).subject
    };
    assert_eq!(
        titled(json!("Boom"), json!(null)),
        "New BugSnag error: Boom"
    );
    assert_eq!(
        titled(json!(null), json!("It broke")),
        "New BugSnag error: It broke"
    );
}

#[test]
fn a_project_spike() {
    let event = one(delivered(&body(
        &json!({"type": "projectSpiking", "message": "Spike", "rate": 5000}),
        &["error", "release", "user", "comment"],
    )));
    assert_eq!(event.name, "project.spiking");
    assert_eq!(
        text_of(&event),
        "BugSnag project My Test Project is spiking\n\
         Events: 5000\n\
         Trigger: Spike\n\
         URL: https://app.bugsnag.com/my-company/my-test-project"
    );
    assert_eq!(event.dedup_key, "");
    assert_eq!(
        event.faq,
        faq(&[
            ("Which project?", "My Test Project"),
            ("What is the project id?", "56b9ca7f17025f8756f69054"),
            (
                "Where is it?",
                "https://app.bugsnag.com/my-company/my-test-project"
            ),
        ])
    );
    // A spike names no release stage: it passes that filter.
    one(handle(&request(
        &body(&json!({"type": "projectSpiking"}), &["error", "release"]),
        Some(TOKEN),
        TOKEN,
        &[],
        &["production"],
    )));
}

#[test]
fn a_new_release() {
    let event = one(delivered(&body(
        &json!({"type": "release", "message": "New release"}),
        &["error", "user", "comment"],
    )));
    assert_eq!(event.name, "release.created");
    assert_eq!(
        text_of(&event),
        "BugSnag release 1.2.3 to staging\n\
         Project: My Test Project\n\
         Version: 1.2.3\n\
         Release stage: staging\n\
         Released by: John Smith\n\
         Revision: 2ea8b513f049e8b9db8d3ad4f148242c422bb9e6\n\
         URL: https://app.bugsnag.com/bugsnag/website/releases/5a8ef30ed1befa487890a0fc"
    );
    assert_eq!(
        event.dedup_key,
        "release/5a8ef30ed1befa487890a0fc/release.created"
    );
    assert_eq!(event.faq.len(), 8);
    let event = one(delivered(
        &json!({"trigger": {"type": "release"}, "release": {"id": "r", "version": "2"}})
            .to_string(),
    ));
    assert_eq!(event.subject, "BugSnag release 2");
}

#[test]
fn watches_some_projects_and_release_stages_only() {
    let watching = |projects: &[&str], stages: &[&str]| {
        handle(&request(
            &error_body("firstException", ""),
            Some(TOKEN),
            TOKEN,
            projects,
            stages,
        ))
    };
    one(watching(&["My Test Project"], &[]));
    one(watching(&["56b9ca7f17025f8756f69054"], &["staging"]));
    none(watching(&["Other"], &[]));
    none(watching(&[], &["production"]));
    let release = body(&json!({"type": "release"}), &["error"]);
    none(handle(&request(
        &release,
        Some(TOKEN),
        TOKEN,
        &[],
        &["production"],
    )));
    // A release is watched by its own stage, whatever an error beside it
    // says; an error by the error's.
    let mut both: Value = serde_json::from_str(&body(&json!({"type": "release"}), &[])).unwrap();
    both["release"]["releaseStage"] = json!("production");
    one(handle(&request(
        &both.to_string(),
        Some(TOKEN),
        TOKEN,
        &[],
        &["production"],
    )));
    // An error that names no stage is not one of the stages watched.
    let mut stageless: Value = serde_json::from_str(&error_body("firstException", "")).unwrap();
    stageless["error"]["app"]
        .as_object_mut()
        .unwrap()
        .remove("releaseStage");
    none(handle(&request(
        &stageless.to_string(),
        Some(TOKEN),
        TOKEN,
        &[],
        &["staging"],
    )));
}

#[test]
fn writes_nothing_for_other_bodies() {
    for body in [
        json!({"trigger": {"type": "projectSamplingStarted"}}),
        json!({"trigger": {"type": "projectApproachingRateLimit"}}),
        json!({"trigger": {"type": "firstException"}}),
        json!({"trigger": {"type": "firstException"}, "error": "e"}),
        json!({"trigger": {"type": "release"}, "release": []}),
        json!({"project": {"name": "x"}}),
        json!([]),
    ] {
        none(delivered(&body.to_string()));
    }
}

#[test]
fn refuses_a_body_that_is_not_json() {
    rejected(&delivered("not json"), NOT_JSON);
}

#[test]
fn refuses_another_token_or_none() {
    for (sent, token) in [
        (Some("s3cre"), TOKEN),
        (Some(""), TOKEN),
        (None, TOKEN),
        // An empty token never matches.
        (Some(""), ""),
        (None, ""),
    ] {
        rejected(
            &handle(&request(DOCS_PAYLOAD, sent, token, &[], &[])),
            NO_TOKEN,
        );
    }
    let mut input = request(DOCS_PAYLOAD, Some(TOKEN), TOKEN, &[], &[]);
    input.inputs.remove("token");
    rejected(&handle(&input), NO_TOKEN);
}

#[test]
fn reads_strings_and_numbers_as_text() {
    let value = json!({"s": "x", "n": 12, "z": null});
    assert_eq!(scalar(&value, "/s"), "x");
    assert_eq!(scalar(&value, "/n"), "12");
    assert_eq!(scalar(&value, "/z"), "");
}
