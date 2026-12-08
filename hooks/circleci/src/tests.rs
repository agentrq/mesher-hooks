// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are CircleCI's own sample payloads, as they are on
//! <https://circleci.com/docs/reference/outbound-webhooks-reference/#sample-webhook-payloads>:
//! `*.vcs.json` for GitHub OAuth app and Bitbucket Cloud pipelines,
//! `*.gitlab.json` for GitLab, GitHub App and Cursor Origin ones. The
//! signature vectors are the docs' own
//! (<https://circleci.com/docs/guides/integration/outbound-webhooks/#validate-outbound-webhooks>):
//! its table of three and its Python example's.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

const WORKFLOW: &str = include_str!("../fixtures/workflow-completed.vcs.json");
const JOB: &str = include_str!("../fixtures/job-completed.vcs.json");
const GITLAB_WORKFLOW: &str = include_str!("../fixtures/workflow-completed.gitlab.json");
const GITLAB_JOB: &str = include_str!("../fixtures/job-completed.gitlab.json");

/// A request of `body` with the signature header `signature`, if any.
fn raw(body: &str, signature: Option<&str>) -> Request {
    Request {
        method: "POST".into(),
        path: "/".into(),
        headers: signature
            .map(|value| ("circleci-signature".to_owned(), vec![value.to_owned()]))
            .into_iter()
            .collect(),
        body: body.as_bytes().to_vec(),
        ..Request::default()
    }
}

/// A delivery of `body` with the signature header `signature`, to a
/// registration whose secret is `secret` and with the inputs `inputs` too.
fn request(
    body: &str,
    signature: Option<&str>,
    secret: &str,
    inputs: &[(&str, Value)],
) -> HandleInput {
    let mut all = Map::new();
    all.insert("secret".into(), json!(secret));
    for (name, value) in inputs {
        all.insert((*name).into(), value.clone());
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: raw(body, signature),
        inputs: all,
        now: "2021-09-01T22:49:35Z".into(),
    }
}

/// A delivery of `body` signed with [`SECRET`], as CircleCI signs it.
fn delivery(body: &str, inputs: &[(&str, Value)]) -> HandleInput {
    let signature = format!("v1={}", hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes()));
    request(body, Some(&signature), SECRET, inputs)
}

/// `fixture` after `change`.
fn edit(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(fixture).unwrap();
    change(&mut value);
    value.to_string()
}

/// The single event of an accepted request, one the manifest declares.
fn one(output: Output) -> EventOut {
    assert!(
        output.accept && output.events.len() == 1,
        "{output:?}: want one event"
    );
    let event = output.events.into_iter().next().unwrap();
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{} is not in the manifest",
        event.name
    );
    assert!(!event.subject.is_empty() && event.subject.chars().count() <= MAX_SUBJECT_LENGTH);
    assert!(!event.dedup_key.is_empty() && event.dedup_key.len() <= 255);
    event
}

fn none(output: &Output) {
    assert!(
        output.accept && output.events.is_empty(),
        "{output:?}: want accepted with no event"
    );
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept, "{output:?}: want rejected");
    assert_eq!(output.reason, reason);
}

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

/// The answer to `q`.
fn answer<'a>(event: &'a EventOut, q: &str) -> &'a str {
    &event.faq.iter().find(|faq| faq.q == q).unwrap().a
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn manifest_takes_a_required_secret() {
    let manifest = manifest();
    assert_eq!(manifest.name, "circleci");
    let secret = &manifest.inputs[0];
    assert_eq!(secret.name, "secret");
    assert!(secret.secret && secret.required);
}

#[test]
fn checks_the_docs_signature_vectors() {
    for (body, secret, signature) in [
        (
            "hello world",
            "secret",
            "734cc62f32841568f45715aeb9f4d7891324e6d948e4c6c60c0621cdac48623a",
        ),
        (
            "lalala",
            "another-secret",
            "daa220016c8f29a8b214fbfc3671aeec2145cfb1e6790184ffb38b6d0425fa00",
        ),
        (
            "an-important-request-payload",
            "hunter123",
            "9be2242094a9a8c00c64306f382a7f9d691de910b4a266f67bd314ef18ac49fa",
        ),
        (
            "foo",
            "secret",
            "773ba44693c7553d6ee20f61ea5d2757a9a4f4a44d2841ae4e95b52e4cd62db4",
        ),
    ] {
        let header = format!("v1={signature}");
        assert_eq!(
            auth::check(secret, &raw(body, Some(&header))),
            Ok(()),
            "{body}"
        );
        // In capitals too: hex is hex.
        let header = format!("v1={}", signature.to_ascii_uppercase());
        assert_eq!(
            auth::check(secret, &raw(body, Some(&header))),
            Ok(()),
            "{body}"
        );
        assert!(auth::check("other", &raw(body, Some(&header))).is_err());
    }
}

#[test]
fn rejects_what_the_docs_example_rejects() {
    let output = handle(&request(
        "foo",
        Some("v1=not-a-valid-signature"),
        "secret",
        &[],
    ));
    rejected(&output, "circleci-signature does not match the secret");
}

#[test]
fn checks_only_v1_among_versioned_signatures() {
    let good = format!("v1={}", hmac_sha256_hex(b"secret", b"foo"));
    for header in [
        format!("{good},v2=whatever,v3=..."),
        format!("v2=whatever, {good}"),
        // The docs' Python example: the last v1 wins.
        format!("v1=bad,{good}"),
    ] {
        assert_eq!(
            auth::check("secret", &raw("foo", Some(&header))),
            Ok(()),
            "{header}"
        );
    }
    for header in [
        format!("{good},v1=bad"),
        "v2=whatever".into(),
        "v1".into(),
        String::new(),
    ] {
        assert!(
            auth::check("secret", &raw("foo", Some(&header))).is_err(),
            "{header}"
        );
    }
    rejected(
        &handle(&request("foo", Some("v2=abc,v3"), "secret", &[])),
        "circleci-signature has no v1 signature",
    );
}

#[test]
fn rejects_a_request_without_a_signature_or_secret() {
    rejected(
        &handle(&request(WORKFLOW, None, SECRET, &[])),
        "no circleci-signature header: give the CircleCI webhook a Secret token, the hook's secret",
    );
    // An empty secret signs nothing, not even with an empty key.
    let signature = format!("v1={}", hmac_sha256_hex(b"", WORKFLOW.as_bytes()));
    rejected(
        &handle(&request(WORKFLOW, Some(&signature), "", &[])),
        "circleci-signature does not match the secret",
    );
}

#[test]
fn a_successful_workflow_writes_workflow_succeeded() {
    let event = one(handle(&delivery(WORKFLOW, &[])));
    assert_eq!(event.name, "workflow.succeeded");
    assert_eq!(
        text(&event),
        "Workflow `build-test-deploy` succeeded in webhook-service, pipeline #130 on `main` @ 1dc6aa6: Description of change\n\
         Committed by Author Name\n\
         https://app.circleci.com/pipelines/github/circleci/webhook-service/130/workflows/fda08377-fe7e-46b1-8992-3a7aaecac9c3"
    );
    assert_eq!(
        event.subject,
        "CircleCI webhook-service build-test-deploy succeeded on main"
    );
    assert_eq!(event.dedup_key, "3888f21b-eaa7-38e3-8f3d-75a63bba8895");
    assert_eq!(
        answer(&event, "Which project?"),
        "github/circleci/webhook-service"
    );
    assert_eq!(answer(&event, "Which branch?"), "main");
    assert_eq!(
        answer(&event, "Which commit?"),
        "1dc6aa69429bff4806ad6afe58d3d8f57e25973e"
    );
    assert!(answer(&event, "Where is the workflow?").starts_with("https://app.circleci.com/"));
}

#[test]
fn a_gitlab_workflow_that_failed_writes_workflow_failed() {
    let event = one(handle(&delivery(GITLAB_WORKFLOW, &[])));
    assert_eq!(event.name, "workflow.failed");
    assert_eq!(
        text(&event),
        "Workflow `build` failed in hello-world, pipeline #1 on `main` @ 850a151: Update README.md\n\
         Committed by Commit Author\n\
         https://app.circleci.com/pipelines/circleci/DdaVtNusHqi24D4YT3X4eu/6EkDPZoN4ZdMKKZtBkRodt/1/workflows/c2006ece-778d-49fc-9e6e-b9965f72bee9"
    );
    assert_eq!(event.subject, "CircleCI hello-world build failed on main");
    assert_eq!(event.dedup_key, "cbabbb40-6084-4f91-8311-a326c0f4963a");
    assert_eq!(answer(&event, "Which branch?"), "main");
    assert_eq!(
        answer(&event, "Which commit?"),
        "850a1519f25d14e968649cc420d1bd381715c05c"
    );
}

#[test]
fn every_documented_workflow_status_maps_to_its_event() {
    for (status, want) in [
        ("success", Some("workflow.succeeded")),
        ("failed", Some("workflow.failed")),
        ("error", Some("workflow.errored")),
        ("canceled", Some("workflow.canceled")),
        ("unauthorized", None),
        ("running", None),
    ] {
        let body = edit(WORKFLOW, |v| v["workflow"]["status"] = json!(status));
        let output = handle(&delivery(&body, &[]));
        match want {
            Some(name) => assert_eq!(one(output).name, name, "{status}"),
            None => none(&output),
        }
    }
    let body = edit(WORKFLOW, |v| v["workflow"]["status"] = json!("canceled"));
    assert_eq!(
        one(handle(&delivery(&body, &[]))).subject,
        "CircleCI webhook-service build-test-deploy was canceled on main"
    );
}

#[test]
fn a_failed_job_writes_job_failed() {
    let body = edit(JOB, |v| v["job"]["status"] = json!("failed"));
    let event = one(handle(&delivery(&body, &[])));
    assert_eq!(event.name, "job.failed");
    assert_eq!(
        text(&event),
        "Job `test` (#136) failed in workflow `welcome` of webhook-service, pipeline #130 on `main` @ 1dc6aa6: Description of change\n\
         Committed by Author Name\n\
         https://app.circleci.com/pipelines/github/circleci/webhook-service/130/workflows/fda08377-fe7e-46b1-8992-3a7aaecac9c3"
    );
    assert_eq!(
        event.subject,
        "CircleCI webhook-service: test failed on main"
    );
    assert_eq!(event.dedup_key, "8bd71c28-4969-3677-8940-3e3a61c46660");
    assert_eq!(answer(&event, "Which job?"), "test");

    let body = edit(GITLAB_JOB, |v| v["job"]["status"] = json!("failed"));
    let event = one(handle(&delivery(&body, &[])));
    assert_eq!(
        event.subject,
        "CircleCI hello-world: say-hello failed on main"
    );
}

#[test]
fn other_jobs_write_nothing() {
    // The docs' samples are jobs that succeeded.
    none(&handle(&delivery(JOB, &[])));
    none(&handle(&delivery(GITLAB_JOB, &[])));
    for status in ["canceled", "unauthorized"] {
        let body = edit(JOB, |v| v["job"]["status"] = json!(status));
        none(&handle(&delivery(&body, &[])));
    }
    let body = edit(JOB, |v| {
        v.as_object_mut().unwrap().remove("job");
    });
    none(&handle(&delivery(&body, &[])));
}

#[test]
fn other_events_write_nothing() {
    for kind in ["ping", "pipeline-created", ""] {
        let body = edit(WORKFLOW, |v| v["type"] = json!(kind));
        none(&handle(&delivery(&body, &[])));
    }
    none(&handle(&delivery("{}", &[])));
}

#[test]
fn projects_narrow_by_slug_or_name() {
    for (globs, fires) in [
        (json!(["github/circleci/*"]), true),
        (json!(["webhook-*"]), true),
        (json!(["other", "github/circleci/webhook-service"]), true),
        (json!(["github/other/*"]), false),
        (json!(["*"]), true),
        (json!([]), true),
    ] {
        let output = handle(&delivery(WORKFLOW, &[("projects", globs.clone())]));
        assert_eq!(output.events.len(), usize::from(fires), "{globs}");
        assert!(output.accept);
    }
}

#[test]
fn branches_narrow_by_branch() {
    for (fixture, globs, fires) in [
        (WORKFLOW, json!(["main"]), true),
        (WORKFLOW, json!(["release/*"]), false),
        (GITLAB_WORKFLOW, json!(["ma*"]), true),
        (GITLAB_WORKFLOW, json!(["dev"]), false),
    ] {
        let output = handle(&delivery(fixture, &[("branches", globs.clone())]));
        assert_eq!(output.events.len(), usize::from(fires), "{globs}");
    }
}

#[test]
fn a_tag_pipeline_names_its_tag() {
    let body = edit(WORKFLOW, |v| {
        let vcs = v["pipeline"]["vcs"].as_object_mut().unwrap();
        vcs.remove("branch");
        vcs.insert("tag".into(), json!("v1.2.0"));
    });
    let event = one(handle(&delivery(&body, &[])));
    assert!(text(&event).contains(", pipeline #130 on tag `v1.2.0` @ 1dc6aa6:"));
    assert_eq!(
        event.subject,
        "CircleCI webhook-service build-test-deploy succeeded on v1.2.0"
    );
    assert_eq!(answer(&event, "Which tag?"), "v1.2.0");
    assert!(event.faq.iter().all(|faq| faq.q != "Which branch?"));
    // A tag is no branch.
    none(&handle(&delivery(&body, &[("branches", json!(["main"]))])));

    let body = edit(GITLAB_WORKFLOW, |v| {
        let git = &mut v["pipeline"]["trigger_parameters"]["git"];
        git["branch"] = json!("");
        git["tag"] = json!("v2");
    });
    assert_eq!(
        answer(&one(handle(&delivery(&body, &[]))), "Which tag?"),
        "v2"
    );
}

#[test]
fn a_pipeline_without_vcs_says_what_it_knows() {
    let body = edit(WORKFLOW, |v| {
        v["pipeline"]["vcs"] = Value::Null;
        v["id"] = Value::Null;
        v["workflow"]["status"] = json!("error");
    });
    let event = one(handle(&delivery(&body, &[])));
    assert_eq!(event.name, "workflow.errored");
    assert_eq!(
        text(&event),
        "Workflow `build-test-deploy` errored in webhook-service, pipeline #130\n\
         https://app.circleci.com/pipelines/github/circleci/webhook-service/130/workflows/fda08377-fe7e-46b1-8992-3a7aaecac9c3"
    );
    assert_eq!(
        event.subject,
        "CircleCI webhook-service build-test-deploy errored"
    );
    assert_eq!(
        event.dedup_key,
        "workflow fda08377-fe7e-46b1-8992-3a7aaecac9c3 error"
    );

    let body = edit(JOB, |v| {
        v["id"] = json!("");
        v["job"]["status"] = json!("failed");
    });
    assert_eq!(
        one(handle(&delivery(&body, &[]))).dedup_key,
        "job 8b91f9a8-7975-4e60-916c-f0152ccbc937 failed"
    );
}

#[test]
fn a_body_that_is_not_a_webhook_is_ignored_or_rejected() {
    let ignored = handle(&delivery(r#"{"type": 1}"#, &[]));
    assert!(ignored.accept && ignored.events.is_empty());
    assert_eq!(
        ignored.reason,
        "the body is not a CircleCI outbound webhook"
    );
    rejected(&handle(&delivery("not json", &[])), "the body is not JSON");
}

#[test]
fn a_long_subject_is_cut() {
    let name = "x".repeat(100);
    let body = edit(WORKFLOW, |v| v["workflow"]["name"] = json!(name));
    let event = one(handle(&delivery(&body, &[])));
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject(&format!(
            "CircleCI webhook-service {name} succeeded on main"
        ))
    );
}
