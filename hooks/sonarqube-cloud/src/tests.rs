// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "sonar-secret";

/// The payload example of the docs, as is: a quality gate `OK`.
const DOCS: &str = include_str!("../fixtures/docs-example.json");
/// The docs' example with its `new_coverage` condition failed (value
/// `72.5`), so the quality gate `ERROR`, and the docs' example property
/// `sonar.analysis.buildNumber` `12345`. The docs give no example of a
/// failed quality gate: those changes are written for the test.
const FAILED: &str = include_str!("../fixtures/quality-gate-failed.json");

/// A request with `signature` to a registration with `inputs` (and the
/// secret [`SECRET`]).
fn delivery(signature: Option<&str>, body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("secret".into(), json!(SECRET));
    all.extend(inputs.as_object().cloned().unwrap_or_default());
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: signature
                .map(|sig| (SIGNATURE_HEADER.to_owned(), vec![sig.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: String::new(),
    }
}

/// `body`, signed with [`SECRET`], to a registration with `inputs`.
fn send(body: &str, inputs: &Value) -> Output {
    let signature = hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes());
    handle(&delivery(Some(&signature), body, inputs))
}

/// `fixture` with `change` made to it.
fn changed(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(fixture).unwrap();
    change(&mut body);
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

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).to_owned(),
            a: (*a).to_owned(),
        })
        .collect()
}

const BAD_SIGNATURE: &str = "x-sonar-webhook-hmac-sha256 does not match the webhook secret";

#[test]
fn declares_its_inputs_and_events() {
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert_eq!(icon, json!(svg_icon(include_str!("../icon.svg"))));
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "sonarqube-cloud", "version": "1.0.0", "icon": null,
            "description": "Quality gates: failed, passed; analyses that failed. Checks the X-Sonar-Webhook-HMAC-SHA256 of a SonarQube Cloud webhook.",
            "inputs": [
                {"name": "secret", "label": "Secret: the same value as the webhook's Secret", "type": "string", "secret": true, "required": true},
                {"name": "projects", "label": "Project keys (empty is every project)", "placeholder": "my-org_my-project", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "quality_gate.failed", "description": "A project's quality gate failed, after an analysis or an issue update"},
                {"name": "quality_gate.passed", "description": "A project's quality gate passed, after an analysis or an issue update"},
                {"name": "analysis.failed", "description": "A project analysis failed in SonarQube Cloud (its background task)"},
            ],
        })
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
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

// The docs give no signature to test against; this one is from
// `openssl dgst -sha256 -hmac sonar-secret < fixtures/quality-gate-failed.json`.
#[test]
fn checks_the_signature_of_the_raw_body() {
    let signature = "2a60a800355975a0b99b28749c9ac66dcdd90be6aa71be68d64d7db7787a87f8";
    let event = one(handle(&delivery(Some(signature), FAILED, &json!({}))));
    assert_eq!(event.name, "quality_gate.failed");
    // With spaces around it.
    one(handle(&delivery(
        Some(&format!(" {signature} ")),
        FAILED,
        &json!({}),
    )));
}

#[test]
fn rejects_a_request_without_the_right_signature() {
    rejected(&handle(&delivery(None, FAILED, &json!({}))), BAD_SIGNATURE);
    let other = hmac_sha256_hex(b"another secret", FAILED.as_bytes());
    rejected(
        &handle(&delivery(Some(&other), FAILED, &json!({}))),
        BAD_SIGNATURE,
    );
    // The body changed after it was signed.
    let signature = hmac_sha256_hex(SECRET.as_bytes(), DOCS.as_bytes());
    rejected(
        &handle(&delivery(Some(&signature), FAILED, &json!({}))),
        BAD_SIGNATURE,
    );
    // A registration without a secret takes nothing.
    let mut unset = delivery(Some(&signature), DOCS, &json!({}));
    unset.inputs.remove("secret");
    rejected(&handle(&unset), BAD_SIGNATURE);
}

#[test]
fn rejects_a_body_that_is_not_json() {
    rejected(&send("not json", &json!({})), "the body is not JSON");
}

#[test]
fn a_failed_quality_gate_says_which_conditions_failed() {
    let event = one(send(FAILED, &json!({})));
    assert_eq!(event.name, "quality_gate.failed");
    assert_eq!(
        event.subject,
        "SonarQube Cloud quality gate failed: My Project"
    );
    assert_eq!(event.dedup_key, "AVh21JS2JepAEhwQ-b3u");
    assert_eq!(
        text(&event),
        "SonarQube Cloud quality gate failed: My Project\n\
         Project: My Project (myProject)\n\
         Quality gate: SonarQube way, ERROR\n\
         Failed conditions: new_coverage is 72.5, must not be less than 80\n\
         Analysed: 2016-11-18T10:46:28+0100\n\
         Revision: c739069ec7105e01303e8b3065a81141aad9f129\n\
         Properties: sonar.analysis.buildNumber=12345\n\
         Background task: AVh21JS2JepAEhwQ-b3u (SUCCESS)\n\
         Project page: https://mycompany.com/sonarqube/project/overview?id=myproject"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which project?", "My Project"),
            ("What is the project's key?", "myProject"),
            ("Which quality gate?", "SonarQube way"),
            (
                "Which conditions failed?",
                "new_coverage is 72.5, must not be less than 80"
            ),
            ("When was it analysed?", "2016-11-18T10:46:28+0100"),
            (
                "Which revision?",
                "c739069ec7105e01303e8b3065a81141aad9f129"
            ),
            (
                "Which analysis properties?",
                "sonar.analysis.buildNumber=12345"
            ),
            (
                "Where is the project?",
                "https://mycompany.com/sonarqube/project/overview?id=myproject"
            ),
        ])
    );
}

#[test]
fn describes_each_failed_condition() {
    let body = changed(FAILED, |body| {
        let conditions = &mut body["qualityGate"]["conditions"];
        conditions[0]["status"] = json!("ERROR");
        conditions[0]["value"] = json!(3);
        // An operator the docs do not show, and a condition without value.
        conditions[1]["status"] = json!("ERROR");
        conditions[1]["operator"] = json!("NOT_EQUALS");
        conditions[1]["value"] = Value::Null;
        conditions[2]["status"] = json!("ERROR");
        conditions[2]["operator"] = json!("LIKE");
        conditions[2]["errorThreshold"] = Value::Null;
    });
    let event = one(send(&body, &json!({})));
    assert!(
        text(&event).contains(
            "Failed conditions: new_security_rating is 3, must not be greater than 1; \
             new_reliability_rating is no value, not equals 1; \
             new_maintainability_rating is 1, like; \
             new_coverage is 72.5, must not be less than 80\n"
        ),
        "{}",
        text(&event)
    );
}

#[test]
fn a_passed_quality_gate_from_the_docs_example() {
    let event = one(send(DOCS, &json!({})));
    assert_eq!(event.name, "quality_gate.passed");
    assert_eq!(
        event.subject,
        "SonarQube Cloud quality gate passed: My Project"
    );
    assert_eq!(event.dedup_key, "AVh21JS2JepAEhwQ-b3u");
    assert_eq!(
        text(&event),
        "SonarQube Cloud quality gate passed: My Project\n\
         Project: My Project (myProject)\n\
         Quality gate: SonarQube way, OK\n\
         Analysed: 2016-11-18T10:46:28+0100\n\
         Revision: c739069ec7105e01303e8b3065a81141aad9f129\n\
         Background task: AVh21JS2JepAEhwQ-b3u (SUCCESS)\n\
         Project page: https://mycompany.com/sonarqube/project/overview?id=myproject"
    );
}

/// "Webhooks sent because an issue update changed the quality gate status
/// do not include a `taskId`": no key, and the event says why it came.
#[test]
fn an_issue_update_that_changed_the_quality_gate_has_no_key() {
    let body = changed(FAILED, |body| {
        let body = body.as_object_mut().unwrap();
        body.remove("taskId");
        body.remove("status");
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(event.name, "quality_gate.failed");
    assert_eq!(event.dedup_key, "");
    assert!(
        text(&event).contains(
            "Cause: an issue update changed the quality gate status\n\
             Analysed: "
        ),
        "{}",
        text(&event)
    );
    assert!(!text(&event).contains("Background task"));
    assert!(event.faq.contains(&Faq {
        q: "Why was it sent?".into(),
        a: "an issue update changed the quality gate status".into(),
    }));
}

#[test]
fn a_failed_background_task_is_a_failed_analysis() {
    let body = changed(DOCS, |body| {
        body["status"] = json!("FAILED");
        body.as_object_mut().unwrap().remove("qualityGate");
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(event.name, "analysis.failed");
    assert_eq!(event.subject, "SonarQube Cloud analysis failed: My Project");
    assert_eq!(event.dedup_key, "AVh21JS2JepAEhwQ-b3u");
    assert_eq!(
        text(&event),
        "SonarQube Cloud analysis failed: My Project\n\
         Project: My Project (myProject)\n\
         Analysed: 2016-11-18T10:46:28+0100\n\
         Revision: c739069ec7105e01303e8b3065a81141aad9f129\n\
         Background task: AVh21JS2JepAEhwQ-b3u (FAILED)\n\
         Project page: https://mycompany.com/sonarqube/project/overview?id=myproject"
    );
    // A failed task wins over a quality gate it may carry.
    let body = changed(FAILED, |body| body["status"] = json!("FAILED"));
    let event = one(send(&body, &json!({})));
    assert_eq!(event.name, "analysis.failed");
    assert!(!text(&event).contains("Quality gate"));
    assert!(!text(&event).contains("Failed conditions"));
}

#[test]
fn other_statuses_write_nothing() {
    for status in ["CANCELED", "PENDING", "IN_PROGRESS"] {
        none(&send(
            &changed(FAILED, |body| body["status"] = json!(status)),
            &json!({}),
        ));
    }
    for gate in [json!("WARN"), json!("NONE"), Value::Null] {
        none(&send(
            &changed(FAILED, |body| body["qualityGate"]["status"] = gate),
            &json!({}),
        ));
    }
    // No quality gate at all, and a body of another shape.
    none(&send(
        &changed(DOCS, |body| {
            body.as_object_mut().unwrap().remove("qualityGate");
        }),
        &json!({}),
    ));
    none(&send("[]", &json!({})));
}

#[test]
fn watches_some_projects_only() {
    let watch = |projects: Value| send(FAILED, &json!({ "projects": projects }));
    one(watch(json!(["myProject"])));
    one(watch(json!(["other", " myProject "])));
    one(watch(json!([])));
    none(&watch(json!(["other"])));
    none(&watch(json!(["My Project"])));
}

#[test]
fn names_what_the_payload_has() {
    // Only a key, a gate without a name, a task without a status, a
    // number as a property.
    let body = changed(FAILED, |body| {
        body["project"] = json!({"key": "myProject"});
        body["qualityGate"].as_object_mut().unwrap().remove("name");
        body.as_object_mut().unwrap().remove("status");
        body["properties"] = json!({"sonar.analysis.attempt": 2});
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(
        event.subject,
        "SonarQube Cloud quality gate failed: myProject"
    );
    let lines = text(&event);
    for line in [
        "Project: myProject\n",
        "Quality gate: ERROR\n",
        "Properties: sonar.analysis.attempt=2\n",
        // The last line: the project has no page.
        "\nBackground task: AVh21JS2JepAEhwQ-b3u",
    ] {
        assert!(lines.contains(line), "{line} in {lines}");
    }
    // Only a name, and then no project at all.
    let body = changed(DOCS, |body| body["project"] = json!({"name": "My Project"}));
    assert!(text(&one(send(&body, &json!({})))).contains("Project: My Project\n"));
    let body = changed(DOCS, |body| {
        body.as_object_mut().unwrap().remove("project");
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(
        event.subject,
        "SonarQube Cloud quality gate passed: a project"
    );
    assert!(!text(&event).contains("Project:"));
    // Booleans and other values in properties.
    let body = changed(DOCS, |body| {
        body["properties"] = json!({"a": true, "b": null});
    });
    assert!(text(&one(send(&body, &json!({})))).contains("Properties: a=true, b=\n"));
}
