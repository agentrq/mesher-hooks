// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

/// The example payload of Railway's webhooks page, verbatim but for the
/// trailing comma after `commitMessage`, which made it invalid JSON. Its
/// `details.status` (`SUCCESS`) does not go with its `type`; the hook does not
/// read it.
const DOCS_EXAMPLE: &str = include_str!("../testdata/webhooks-example.json");

/// The example payload of Railway's "Set Up Alerts for Crashes, Restarts, and
/// Failed Deploys" guide, verbatim.
const GUIDE_EXAMPLE: &str = include_str!("../testdata/guide-example.json");

const NO_TOKEN: &str = "Authorization is not \"Bearer <token>\" with the token: add it as a \
                        custom header of the Railway webhook";

/// A request with the `Authorization` header `sent` to a registration with
/// `inputs` (and the token [`TOKEN`]).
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
            headers: sent
                .map(|value| ("authorization".to_owned(), vec![value.to_owned()]))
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
    handle(&delivery(Some(&format!("Bearer {TOKEN}")), body, inputs))
}

/// The events of an accepted request, which the manifest must declare.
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

/// The one event of an accepted request.
fn one(output: Output) -> EventOut {
    let mut all = events(output);
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

fn none(output: Output) {
    assert_eq!(events(output), []);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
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

/// A body of `type` about the service `api` of `production` in `shop`.
fn body(kind: &str, details: &Value) -> String {
    json!({
        "type": kind,
        "details": details,
        "resource": {
            "workspace": {"id": "w1", "name": "Acme"},
            "project": {"id": "p1", "name": "shop"},
            "environment": {"id": "e1", "name": "production", "isEphemeral": false},
            "service": {"id": "s1", "name": "api"},
            "deployment": {"id": "d1"}
        },
        "severity": "CRITICAL",
        "timestamp": "2026-12-09T20:00:00.000Z"
    })
    .to_string()
}

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "railway");
    assert_eq!(manifest.version, env!("CARGO_PKG_VERSION"));
    let inputs: Vec<_> = manifest.inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(inputs, ["token", "environments", "services"]);
    assert!(manifest.inputs[0].secret && manifest.inputs[0].required);
    let names: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "deploy.failed",
            "deploy.crashed",
            "deploy.oom_killed",
            "volume.alert_triggered",
            "monitor.triggered",
            "automation.failed",
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn takes_only_the_bearer_token() {
    let docs = DOCS_EXAMPLE;
    for sent in [
        None,
        Some(""),
        Some(TOKEN),
        Some("Bearer"),
        Some("Bearer "),
        Some("bearer t0ken"),
        Some("Bearer t0ke"),
        Some("Bearer t0ken "),
        Some("Basic t0ken"),
    ] {
        rejected(&handle(&delivery(sent, docs, &json!({}))), NO_TOKEN);
    }
    // A registration without a token takes nothing, not even an empty one.
    let mut input = delivery(Some("Bearer "), docs, &json!({}));
    input.inputs.insert("token".into(), json!(""));
    rejected(&handle(&input), NO_TOKEN);
    input.inputs.remove("token");
    rejected(&handle(&input), NO_TOKEN);
}

#[test]
fn refuses_a_body_that_is_not_json() {
    rejected(
        &send("type=Deployment.failed", &json!({})),
        "the body is not JSON",
    );
}

#[test]
fn writes_the_docs_example_as_a_failed_deployment() {
    let event = one(send(DOCS_EXAMPLE, &json!({})));
    assert_eq!(event.name, "deploy.failed");
    let subject =
        "Railway: deployment failed for <service name> (<environment name>) in <project name>";
    assert_eq!(event.subject, mesher_hook_sdk::subject(subject));
    assert_eq!(
        event.payload,
        Value::String(
            [
                subject,
                "Workspace: <workspace name> (<workspace id>)",
                "Project: <project name> (<project id>)",
                "Environment: <environment name> (<environment id>)",
                "Service: <service name> (<service id>)",
                "Deployment: <deployment id>",
                "Source: GitHub",
                "Branch: ...",
                "Commit: ...",
                "Author: ...",
                "Message: ...",
                "Severity: WARNING",
                "At: 2025-11-21T23:48:42.311Z",
            ]
            .join("\n")
        )
    );
    assert_eq!(
        event.dedup_key,
        "deploy.failed/<deployment id>/2025-11-21T23:48:42.311Z"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which project?", "<project name> (<project id>)"),
            (
                "Which environment?",
                "<environment name> (<environment id>)"
            ),
            ("Which service?", "<service name> (<service id>)"),
            ("Which deployment?", "<deployment id>"),
            ("Which branch?", "..."),
            ("Which commit?", "..."),
            ("Who made the commit?", "..."),
            ("What does the commit say?", "..."),
            ("How severe is it?", "WARNING"),
            ("When did it happen?", "2025-11-21T23:48:42.311Z"),
        ])
    );
}

#[test]
fn writes_the_guide_example_with_its_commit() {
    let event = one(send(GUIDE_EXAMPLE, &json!({})));
    assert_eq!(event.name, "deploy.failed");
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject("Railway: deployment failed for api (production) in my-project")
    );
    let Value::String(text) = &event.payload else {
        panic!("{:?}", event.payload)
    };
    for line in [
        "Project: my-project (...)",
        "Environment: production (...)",
        "Branch: main",
        "Commit: abc123",
        "Author: octocat",
        "Message: fix: handle null response",
    ] {
        assert!(text.lines().any(|have| have == line), "{line} in {text}");
    }
    assert_eq!(
        event.dedup_key,
        "deploy.failed/.../2025-11-21T23:48:42.311Z"
    );
}

#[test]
fn names_each_event_however_the_type_is_spelled() {
    for (kind, name) in [
        ("Deployment.failed", "deploy.failed"),
        ("DEPLOYMENT_FAILED", "deploy.failed"),
        ("Deployment.crashed", "deploy.crashed"),
        ("Deployment Crashed", "deploy.crashed"),
        ("Deployment.oomKilled", "deploy.oom_killed"),
        ("Deployment.oom_killed", "deploy.oom_killed"),
        ("VolumeAlert.triggered", "volume.alert_triggered"),
        ("Monitor.triggered", "monitor.triggered"),
        ("Automation.failed", "automation.failed"),
    ] {
        assert_eq!(
            one(send(&body(kind, &json!({})), &json!({}))).name,
            name,
            "{kind}"
        );
    }
}

#[test]
fn writes_nothing_for_other_types() {
    for kind in [
        json!("Deployment.success"),
        json!("Deployment.building"),
        json!("Deployment.removed"),
        json!("Automation.reported"),
        json!(""),
        json!(7),
        Value::Null,
    ] {
        none(send(
            &json!({"type": kind, "resource": {}}).to_string(),
            &json!({}),
        ));
    }
    for other in ["[]", "1", "\"Deployment.failed\"", "{}"] {
        none(send(other, &json!({})));
    }
}

#[test]
fn passes_on_the_details_of_an_alert() {
    let details = json!({"threshold": 90, "unit": "%"});
    let event = one(send(&body("Monitor.triggered", &details), &json!({})));
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject("Railway: monitor triggered for api (production) in shop")
    );
    let Value::String(text) = &event.payload else {
        panic!("{:?}", event.payload)
    };
    assert!(text.ends_with(&format!("\nDetails: {details}")), "{text}");
    assert!(!text.contains("Commit"), "{text}");
    // An alert's key ends with the 16 hex digits of its details' digest.
    let (key, digest) = event.dedup_key.rsplit_once('/').unwrap();
    assert_eq!(key, "monitor.triggered/d1/2026-12-09T20:00:00.000Z");
    assert!(
        digest.len() == 16 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "{digest}"
    );
    // Details that are empty or not an object add no line.
    for details in [json!({}), json!("x"), Value::Null] {
        let event = one(send(&body("VolumeAlert.triggered", &details), &json!({})));
        let Value::String(text) = &event.payload else {
            panic!("{:?}", event.payload)
        };
        assert!(!text.contains("Details"), "{text}");
    }
}

#[test]
fn a_deployment_without_one_in_resource_is_its_details_id() {
    let event = one(send(
        &json!({
            "type": "Deployment.crashed",
            "details": {"id": "d9"},
            "timestamp": "t"
        })
        .to_string(),
        &json!({}),
    ));
    assert_eq!(event.subject, "Railway: deployment crashed");
    assert_eq!(
        event.payload,
        json!("Railway: deployment crashed\nDeployment: d9\nAt: t")
    );
    assert_eq!(event.dedup_key, "deploy.crashed/d9/t");
    // An alert's `details.id` is not a deployment.
    let event = one(send(
        &json!({
            "type": "Automation.failed",
            "details": {"id": "a1"},
            "resource": {"project": {"id": "p1"}},
            "timestamp": "t"
        })
        .to_string(),
        &json!({}),
    ));
    assert!(
        event.dedup_key.starts_with("automation.failed/p1/t/"),
        "{}",
        event.dedup_key
    );
    assert_eq!(event.subject, "Railway: automation failed in p1");
}

#[test]
fn keys_on_the_most_specific_resource_and_the_time() {
    let key = |resource: Value, timestamp: &str| {
        one(send(
            &json!({"type": "Monitor.triggered", "resource": resource, "timestamp": timestamp})
                .to_string(),
            &json!({}),
        ))
        .dedup_key
    };
    let all = json!({
        "project": {"id": "p"}, "environment": {"id": "e"}, "service": {"id": "s"}
    });
    assert_eq!(key(all.clone(), "t"), "monitor.triggered/s/t");
    assert_eq!(
        key(
            json!({"project": {"id": "p"}, "environment": {"id": "e"}}),
            "t"
        ),
        "monitor.triggered/e/t"
    );
    assert_eq!(
        key(json!({"project": {"id": "p"}}), "t"),
        "monitor.triggered/p/t"
    );
    // Without an id or a time, retries cannot be told apart: no key.
    assert_eq!(key(json!({}), "t"), "");
    assert_eq!(key(all, ""), "");
}

#[test]
fn says_where_with_whatever_names_it_has() {
    let subject = |resource: Value| {
        one(send(
            &json!({"type": "Deployment.failed", "resource": resource}).to_string(),
            &json!({}),
        ))
        .subject
    };
    assert_eq!(
        subject(json!({"service": {"id": "s1"}, "environment": {"name": "staging"}})),
        "Railway: deployment failed for s1 (staging)"
    );
    assert_eq!(
        subject(json!({"service": {"name": "api"}})),
        "Railway: deployment failed for api"
    );
    assert_eq!(
        subject(json!({"environment": {"name": "staging"}, "project": {"name": "shop"}})),
        "Railway: deployment failed for staging in shop"
    );
    assert_eq!(subject(json!({"project": 1})), "Railway: deployment failed");
}

#[test]
fn marks_a_pr_environment() {
    let event = one(send(
        &json!({
            "type": "Deployment.failed",
            "resource": {"environment": {"id": "e2", "name": "shop-pr-12", "isEphemeral": true}}
        })
        .to_string(),
        &json!({}),
    ));
    assert_eq!(
        event.faq,
        faq(&[("Which environment?", "shop-pr-12 (e2), a PR environment")])
    );
    // A PR environment with no name or id is not said to be one.
    let event = one(send(
        &json!({"type": "Deployment.failed", "resource": {"environment": {"isEphemeral": true}}})
            .to_string(),
        &json!({}),
    ));
    assert_eq!(event.faq, []);
}

#[test]
fn watches_only_the_environments_and_services_asked_for() {
    let failed = body("Deployment.failed", &json!({}));
    for inputs in [
        json!({"environments": ["production"]}),
        json!({"environments": ["e1"]}),
        json!({"environments": ["staging", " production "]}),
        json!({"services": ["api"]}),
        json!({"services": ["s1"]}),
        json!({"environments": [], "services": []}),
        json!({"environments": ["production"], "services": ["api"]}),
    ] {
        assert_eq!(events(send(&failed, &inputs)).len(), 1, "{inputs}");
    }
    for inputs in [
        json!({"environments": ["staging"]}),
        json!({"environments": [""]}),
        json!({"services": ["web"]}),
        json!({"environments": ["production"], "services": ["web"]}),
        json!({"environments": ["staging"], "services": ["api"]}),
    ] {
        none(send(&failed, &inputs));
    }
    // An event naming no service is left out once services are asked for.
    let unnamed = json!({"type": "Monitor.triggered", "resource": {}}).to_string();
    none(send(&unnamed, &json!({"services": ["api"]})));
}

#[test]
fn tells_two_alerts_of_one_service_at_one_time_apart_by_their_details() {
    let key =
        |details: Value| one(send(&body("Monitor.triggered", &details), &json!({}))).dedup_key;
    let cpu = key(json!({"metric": "CPU", "threshold": 90}));
    let ram = key(json!({"metric": "RAM", "threshold": 90}));
    assert_ne!(cpu, ram);
    // A retry repeats the body, whatever order its keys come in: one event.
    assert_eq!(cpu, key(json!({"threshold": 90, "metric": "CPU"})));
    // Without details, the key is the resource and the time alone; a
    // deployment's key never takes its details.
    assert_eq!(
        key(json!({})),
        "monitor.triggered/d1/2026-12-09T20:00:00.000Z"
    );
    let crashed =
        |details: Value| one(send(&body("Deployment.crashed", &details), &json!({}))).dedup_key;
    assert_eq!(
        crashed(json!({"source": "GitHub"})),
        "deploy.crashed/d1/2026-12-09T20:00:00.000Z"
    );
}
