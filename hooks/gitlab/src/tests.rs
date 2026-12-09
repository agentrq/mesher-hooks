// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The hook on GitLab's own example payloads
//! (<https://docs.gitlab.com/user/project/integrations/webhook_events/>, in
//! `fixtures/` as the page has them) and on its signing scheme.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

/// A signing token, and the signature GitLab's own Python example
/// (`valid_signature` on the webhooks page) makes of `fixtures/pipeline.json`
/// with the id and timestamp below.
const SIGNING_TOKEN: &str = "whsec_bWVzaGVyIGdpdGxhYiBob29rIHRlc3Qga2V5IDAwMDE=";
const SIGNATURE: &str = "v1,fHekbJPE49QFuhQjVZHU0KTkQD0sgBUdik5sTQA0JOU=";
const ID: &str = "f5e5f430-f57b-4e6e-9fac-d9128cd7232f";
const TIMESTAMP: &str = "1744578123";
const NOW: &str = "2025-04-13T21:02:03Z";

const PUSH: &str = include_str!("../fixtures/push.json");
const ISSUE: &str = include_str!("../fixtures/issue.json");
const MERGE_REQUEST: &str = include_str!("../fixtures/merge_request.json");
const MR_REREQUEST: &str = include_str!("../fixtures/mr_rerequest.json");
const MR_SUBMIT_REVIEW: &str = include_str!("../fixtures/mr_submit_review.json");
const PIPELINE: &str = include_str!("../fixtures/pipeline.json");
const JOB: &str = include_str!("../fixtures/job.json");
const RELEASE: &str = include_str!("../fixtures/release.json");

/// A delivery of the GitLab event `kind` with the secret token, and
/// `inputs` beside it.
fn delivery(kind: &str, body: &str, inputs: &serde_json::Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("token".into(), json!(SECRET));
    if let Some(inputs) = inputs.as_object() {
        all.extend(inputs.clone());
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: [
                ("x-gitlab-event", kind),
                ("x-gitlab-token", SECRET),
                ("webhook-id", ID),
                ("idempotency-key", ID),
                ("webhook-timestamp", TIMESTAMP),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), vec![value.to_owned()]))
            .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: NOW.into(),
    }
}

/// The pipeline example as GitLab signs it with [`SIGNING_TOKEN`].
fn signed() -> HandleInput {
    let mut input = delivery("Pipeline Hook", PIPELINE, &json!({}));
    input.inputs.insert("token".into(), json!(SIGNING_TOKEN));
    input.request.headers.remove("x-gitlab-token");
    set_header(&mut input, "webhook-signature", SIGNATURE);
    input
}

fn set_header(input: &mut HandleInput, name: &str, value: &str) {
    input
        .request
        .headers
        .insert(name.into(), vec![value.into()]);
}

/// `body` with the JSON at `pointer` made `value`.
fn with(body: &str, pointer: &str, value: serde_json::Value) -> String {
    let mut json: serde_json::Value = serde_json::from_str(body).unwrap();
    *json.pointer_mut(pointer).unwrap() = value;
    json.to_string()
}

/// The events of an accepted request, which the manifest declares.
fn accepted(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}: want accepted");
    let manifest = manifest();
    for event in &output.events {
        assert!(
            manifest.events.iter().any(|e| e.name == event.name),
            "{} is not in the manifest",
            event.name
        );
        assert!(event.subject.chars().count() <= MAX_SUBJECT_LENGTH);
    }
    output.events
}

/// The single event of an accepted request.
fn one(output: Output) -> EventOut {
    let mut events = accepted(output);
    assert_eq!(events.len(), 1, "{events:?}: want one event");
    events.remove(0)
}

fn none(output: Output) {
    assert!(accepted(output).is_empty(), "want no event");
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept, "{output:?}: want rejected");
    assert_eq!(output.reason, reason);
}

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

fn faq<'a>(event: &'a EventOut, q: &str) -> &'a str {
    &event.faq.iter().find(|f| f.q == q).unwrap().a
}

#[test]
fn the_manifest() {
    let manifest = manifest();
    assert_eq!(
        (manifest.name.as_str(), manifest.version.as_str()),
        ("gitlab", "1.0.1")
    );
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let token = &manifest.inputs[0];
    assert!(token.secret && token.required && token.from_provider);
    let names: Vec<&str> = manifest.inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["token", "projects", "branches", "labels", "users"]);
    assert!(manifest.inputs[1..].iter().all(|i| !i.required));
    assert_eq!(manifest.events.len(), 9);
}

#[test]
fn the_secret_token_is_checked() {
    let input = delivery("Pipeline Hook", PIPELINE, &json!({}));
    assert_eq!(one(handle(&input)).name, "pipeline.succeeded");

    let mut input = delivery("Pipeline Hook", PIPELINE, &json!({}));
    set_header(&mut input, "x-gitlab-token", "s3cret!");
    rejected(
        &handle(&input),
        "X-Gitlab-Token does not match the secret token",
    );
    input.request.headers.remove("x-gitlab-token");
    rejected(
        &handle(&input),
        "X-Gitlab-Token does not match the secret token",
    );

    let mut input = delivery("Pipeline Hook", PIPELINE, &json!({}));
    input.inputs.remove("token");
    rejected(&handle(&input), "no token is set");
    input.inputs.insert("token".into(), json!(""));
    set_header(&mut input, "x-gitlab-token", "");
    rejected(&handle(&input), "no token is set");
}

#[test]
fn the_signature_of_gitlabs_example_is_checked() {
    let event = one(handle(&signed()));
    assert_eq!(event.name, "pipeline.succeeded");

    // Several signatures: one must match.
    let mut input = signed();
    set_header(
        &mut input,
        "webhook-signature",
        &format!("v1,AAAA v2a,BBBB {SIGNATURE}"),
    );
    assert_eq!(one(handle(&input)).name, "pipeline.succeeded");

    let mut input = signed();
    input.request.body.push(b' ');
    rejected(
        &handle(&input),
        "webhook-signature does not match the signing token",
    );
    for (header, value) in [
        ("webhook-id", "f5e5f430-f57b-4e6e-9fac-d9128cd7232e"),
        ("webhook-timestamp", "1744578124"),
        ("webhook-signature", "v1,AAAA"),
        ("webhook-signature", &SIGNATURE[3..]),
    ] {
        let mut input = signed();
        set_header(&mut input, header, value);
        rejected(
            &handle(&input),
            "webhook-signature does not match the signing token",
        );
    }

    // Another key.
    let mut input = signed();
    input.inputs.insert("token".into(), json!("whsec_c2VjcmV0"));
    rejected(
        &handle(&input),
        "webhook-signature does not match the signing token",
    );
}

#[test]
fn a_signing_token_wants_its_headers() {
    for (header, reason) in [
        (
            "webhook-signature",
            "webhook-signature is missing: is the signing token set on the GitLab webhook?",
        ),
        ("webhook-id", "webhook-id is missing"),
        ("webhook-timestamp", "webhook-timestamp is missing"),
    ] {
        let mut input = signed();
        input.request.headers.remove(header);
        rejected(&handle(&input), reason);
    }
    // A secret token does not stand in for a signature.
    let mut input = signed();
    input.request.headers.remove("webhook-signature");
    set_header(&mut input, "x-gitlab-token", SIGNING_TOKEN);
    assert!(!handle(&input).accept);

    for token in ["whsec_", "whsec_!!!!", "whsec_c2VjcmV0="] {
        let mut input = signed();
        input.inputs.insert("token".into(), json!(token));
        rejected(
            &handle(&input),
            "the signing token is not whsec_ and base64",
        );
    }
}

#[test]
fn the_timestamp_must_be_recent() {
    for now in [
        "2025-04-13T21:07:03Z",
        "2025-04-13T20:57:03Z",
        "2025-04-13T23:07:03.999+02:05",
    ] {
        let mut input = signed();
        input.now = now.into();
        assert!(handle(&input).accept, "{now}");
    }
    for now in ["2025-04-13T21:07:04Z", "2025-04-13T20:57:02Z"] {
        let mut input = signed();
        input.now = now.into();
        rejected(
            &handle(&input),
            "webhook-timestamp is more than 5 minutes from now",
        );
    }
    for now in ["", "yesterday"] {
        let mut input = signed();
        input.now = now.into();
        rejected(
            &handle(&input),
            "the host gave no time to check webhook-timestamp",
        );
    }
    for timestamp in ["", "-1744578123", "1744578123.0", "2025-04-13T21:02:03Z"] {
        let mut input = signed();
        set_header(&mut input, "webhook-timestamp", timestamp);
        rejected(&handle(&input), "webhook-timestamp is not a Unix time");
    }
}

#[test]
fn a_body_that_is_not_json_is_rejected() {
    for kind in ["Pipeline Hook", "Note Hook", ""] {
        let input = delivery(kind, "{", &json!({}));
        rejected(&handle(&input), "the body is not JSON as GitLab sends it");
    }
    // A known event with a field of another type.
    let input = delivery("Push Hook", r#"{"ref":1}"#, &json!({}));
    rejected(&handle(&input), "the body is not JSON as GitLab sends it");
}

#[test]
fn other_events_write_nothing() {
    for kind in ["Note Hook", "Tag Push Hook", "Deployment Hook", ""] {
        none(handle(&delivery(kind, "{}", &json!({}))));
    }
}

#[test]
fn the_dedup_key_is_the_delivery_id() {
    let input = delivery("Pipeline Hook", PIPELINE, &json!({}));
    assert_eq!(
        one(handle(&input)).dedup_key,
        format!("{ID}/pipeline.succeeded")
    );
    // Before GitLab 19.0, only Idempotency-Key.
    let mut input = delivery("Pipeline Hook", PIPELINE, &json!({}));
    input.request.headers.remove("webhook-id");
    set_header(&mut input, "idempotency-key", "k-1");
    assert_eq!(one(handle(&input)).dedup_key, "k-1/pipeline.succeeded");
    input.request.headers.remove("idempotency-key");
    assert_eq!(one(handle(&input)).dedup_key, "");
    set_header(&mut input, "webhook-id", &"x".repeat(240));
    assert_eq!(one(handle(&input)).dedup_key, "");
}

#[test]
fn a_pipeline_that_succeeded() {
    let event = one(handle(&delivery("Pipeline Hook", PIPELINE, &json!({}))));
    assert_eq!(event.name, "pipeline.succeeded");
    assert_eq!(
        text(&event),
        "Pipeline #31 `Pipeline for branch: master` succeeded on `master` @ bcbb5ec3 in gitlab-org/gitlab-test\n\
         Pipeline: http://example.com/gitlab-org/gitlab-test/-/pipelines/31\n\
         Commit: test (User)\n\
         Failed job: test-build (test), script_failure"
    );
    assert_eq!(
        event.subject,
        "GitLab pipeline succeeded on master: gitlab-org/gitlab-test"
    );
    assert_eq!(faq(&event, "Which project?"), "gitlab-org/gitlab-test");
    assert_eq!(faq(&event, "Which branch?"), "master");
    assert_eq!(
        faq(&event, "Which commit?"),
        "bcbb5ec396a2c0f828686f14fac9b80b780504f2"
    );
    assert_eq!(
        faq(&event, "Where is the pipeline?"),
        "http://example.com/gitlab-org/gitlab-test/-/pipelines/31"
    );
}

#[test]
fn a_pipeline_that_failed() {
    let body = with(PIPELINE, "/object_attributes/status", json!("failed"));
    let body = with(&body, "/object_attributes/name", json!(null));
    let body = with(&body, "/builds/2/failure_reason", json!(null));
    let body = with(&body, "/builds/2/allow_failure", json!(true));
    let event = one(handle(&delivery("Pipeline Hook", &body, &json!({}))));
    assert_eq!(event.name, "pipeline.failed");
    assert!(
        text(&event).starts_with("Pipeline #31 failed on `master`"),
        "{}",
        text(&event)
    );
    assert!(
        text(&event).ends_with("\nFailed job: test-build (test), allowed to fail"),
        "{}",
        text(&event)
    );
    for status in ["running", "canceled", "pending", ""] {
        let body = with(PIPELINE, "/object_attributes/status", json!(status));
        none(handle(&delivery("Pipeline Hook", &body, &json!({}))));
    }
}

#[test]
fn pipelines_are_narrowed() {
    for (inputs, fires) in [
        (json!({"branches": ["master"]}), true),
        (json!({"branches": ["main", "release/*"]}), false),
        (json!({"projects": ["gitlab-org/*"]}), true),
        (json!({"projects": ["GitLab-Org/Gitlab-Test"]}), true),
        (json!({"projects": ["other/*"]}), false),
        (json!({"users": ["root"]}), true),
        (json!({"users": ["jsmith"]}), false),
    ] {
        let output = handle(&delivery("Pipeline Hook", PIPELINE, &inputs));
        assert_eq!(accepted(output).len(), usize::from(fires), "{inputs}");
    }
    // A tag's pipeline, only when every branch is watched.
    let body = with(PIPELINE, "/object_attributes/tag", json!(true));
    let body = with(&body, "/object_attributes/ref", json!("v1.0"));
    assert_eq!(
        one(handle(&delivery("Pipeline Hook", &body, &json!({})))).name,
        "pipeline.succeeded"
    );
    let inputs = json!({"branches": ["*"]});
    none(handle(&delivery("Pipeline Hook", &body, &inputs)));
}

#[test]
fn a_job_that_failed() {
    // GitLab's example is a job just created.
    none(handle(&delivery("Job Hook", JOB, &json!({}))));
    let body = with(JOB, "/build_status", json!("failed"));
    let body = with(&body, "/build_failure_reason", json!("script_failure"));
    let event = one(handle(&delivery("Job Hook", &body, &json!({}))));
    assert_eq!(event.name, "job.failed");
    assert_eq!(
        text(&event),
        "Job `test` (stage test) failed on `gitlab-script-trigger` @ 2293ada6 in gitlab-org/gitlab-test: script_failure\n\
         Job id 1977, pipeline id 2366\n\
         Project: http://192.168.64.1:3005/gitlab-org/gitlab-test"
    );
    assert_eq!(
        event.subject,
        "GitLab job test failed on gitlab-script-trigger: gitlab-org/gitlab-test"
    );
    assert_eq!(faq(&event, "What is the job id?"), "1977");
    assert_eq!(faq(&event, "Why did it fail?"), "script_failure");

    let allowed = with(&body, "/build_allow_failure", json!(true));
    none(handle(&delivery("Job Hook", &allowed, &json!({}))));
    for inputs in [
        json!({"branches": ["main"]}),
        json!({"users": ["root"]}),
        json!({"projects": ["mike/*"]}),
    ] {
        none(handle(&delivery("Job Hook", &body, &inputs)));
    }
    let inputs = json!({"branches": ["gitlab-*"], "users": ["user"]});
    assert_eq!(
        one(handle(&delivery("Job Hook", &body, &inputs))).name,
        "job.failed"
    );
}

#[test]
fn a_merge_request_opened() {
    let event = one(handle(&delivery(
        "Merge Request Hook",
        MERGE_REQUEST,
        &json!({}),
    )));
    assert_eq!(event.name, "mr.opened");
    assert_eq!(
        text(&event),
        "Merge request !16 opened by agarcia in flightjs/flight-management: Add input validation to booking form\n\
         `feature/booking-validation` → `main`\n\
         Reviewers: sjones\n\
         http://gitlab.example.com/flightjs/flight-management/-/merge_requests/16"
    );
    assert_eq!(
        event.subject,
        "GL !16: Add input validation to booking form"
    );
    assert_eq!(
        faq(&event, "Which merge request?"),
        "http://gitlab.example.com/flightjs/flight-management/-/merge_requests/16"
    );

    let body = with(MERGE_REQUEST, "/object_attributes/draft", json!(true));
    let body = with(&body, "/reviewers", json!([]));
    let event = one(handle(&delivery("Merge Request Hook", &body, &json!({}))));
    assert!(
        text(&event).contains("→ `main`\nDraft\nhttp"),
        "{}",
        text(&event)
    );
    let body = with(&body, "/object_attributes/draft", json!(false));
    let event = one(handle(&delivery("Merge Request Hook", &body, &json!({}))));
    assert!(text(&event).contains("→ `main`\nhttp"), "{}", text(&event));

    for inputs in [
        json!({"branches": ["main"], "users": ["agarcia"], "projects": ["flightjs/*"]}),
        json!({"labels": ["nothing"]}),
    ] {
        let output = handle(&delivery("Merge Request Hook", MERGE_REQUEST, &inputs));
        assert_eq!(one(output).name, "mr.opened", "{inputs}");
    }
    for inputs in [
        json!({"branches": ["develop"]}),
        json!({"users": ["sjones"]}),
        json!({"projects": ["mike/*"]}),
    ] {
        none(handle(&delivery(
            "Merge Request Hook",
            MERGE_REQUEST,
            &inputs,
        )));
    }
    for action in ["close", "reopen", "merge", "approved", ""] {
        let body = with(MERGE_REQUEST, "/object_attributes/action", json!(action));
        none(handle(&delivery("Merge Request Hook", &body, &json!({}))));
    }
}

#[test]
fn a_review_re_requested() {
    let event = one(handle(&delivery(
        "Merge Request Hook",
        MR_REREQUEST,
        &json!({}),
    )));
    assert_eq!(event.name, "mr.review_requested");
    assert!(
        text(&event).starts_with("Merge request !0 review requested from user1 in : "),
        "{}",
        text(&event)
    );
    assert_eq!(faq(&event, "Who is asked to review?"), "user1");
    // A review submitted is no request.
    none(handle(&delivery(
        "Merge Request Hook",
        MR_SUBMIT_REVIEW,
        &json!({}),
    )));
}

/// An update of the merge request example with `changes`.
fn update(changes: &serde_json::Value) -> String {
    let body = with(MERGE_REQUEST, "/object_attributes/action", json!("update"));
    with(&body, "/changes", changes.clone())
}

#[test]
fn a_reviewer_added() {
    let body = update(&json!({"reviewers": {
        "previous": [{"username": "sjones"}],
        "current": [{"username": "sjones"}, {"username": "bob"}, {"username": "bob"}, {"username": ""}]
    }}));
    let event = one(handle(&delivery("Merge Request Hook", &body, &json!({}))));
    assert_eq!(event.name, "mr.review_requested");
    assert_eq!(faq(&event, "Who is asked to review?"), "bob");
    assert!(
        text(&event).starts_with(
            "Merge request !16 review requested from bob in flightjs/flight-management: "
        ),
        "{}",
        text(&event)
    );
    // A reviewer removed.
    let body =
        update(&json!({"reviewers": {"previous": [{"username": "sjones"}], "current": null}}));
    none(handle(&delivery("Merge Request Hook", &body, &json!({}))));
    let body = update(&json!({"reviewers": []}));
    none(handle(&delivery("Merge Request Hook", &body, &json!({}))));
    // An update with no changes, as GitLab may send.
    let body = update(&json!({}));
    none(handle(&delivery("Merge Request Hook", &body, &json!({}))));
}

#[test]
fn a_label_added() {
    let changes = json!({"labels": {
        "previous": [{"title": "enhancement"}],
        "current": [{"title": "enhancement"}, {"title": "code-review"}, {"title": "API"}]
    }});
    let body = update(&changes);
    let event = one(handle(&delivery("Merge Request Hook", &body, &json!({}))));
    assert_eq!(event.name, "mr.labeled");
    assert_eq!(faq(&event, "Which labels were added?"), "code-review, API");
    assert!(
        text(&event).starts_with(
            "Merge request !16 labeled code-review, API in flightjs/flight-management: "
        ),
        "{}",
        text(&event)
    );
    for (labels, fires) in [
        (json!(["code-review"]), true),
        (json!(["API", "x"]), true),
        (json!(["enhancement"]), false),
        (json!(["api"]), false),
    ] {
        let output = handle(&delivery(
            "Merge Request Hook",
            &body,
            &json!({ "labels": labels }),
        ));
        assert_eq!(accepted(output).len(), usize::from(fires), "{labels}");
    }
    // A label removed.
    let body = update(&json!({"labels": {"previous": [{"title": "x"}], "current": []}}));
    none(handle(&delivery("Merge Request Hook", &body, &json!({}))));

    // A review asked and a label added at once: two events, two keys.
    let mut changes = changes;
    changes["reviewers"] = json!({"previous": [], "current": [{"username": "bob"}]});
    let events = accepted(handle(&delivery(
        "Merge Request Hook",
        &update(&changes),
        &json!({}),
    )));
    let names: Vec<(&str, &str)> = events
        .iter()
        .map(|e| (e.name.as_str(), e.dedup_key.as_str()))
        .collect();
    let review = format!("{ID}/mr.review_requested");
    let labeled = format!("{ID}/mr.labeled");
    assert_eq!(
        names,
        [
            ("mr.review_requested", review.as_str()),
            ("mr.labeled", labeled.as_str())
        ]
    );
}

#[test]
fn an_issue_opened() {
    let event = one(handle(&delivery("Issue Hook", ISSUE, &json!({}))));
    assert_eq!(event.name, "issue.opened");
    assert_eq!(
        text(&event),
        "Issue #23 opened by root in gitlabhq/gitlab-test: New API: create/update/delete file\n\
         http://example.com/diaspora/issues/23"
    );
    assert_eq!(event.subject, "GL #23: New API: create/update/delete file");
    assert_eq!(
        faq(&event, "Which issue?"),
        "http://example.com/diaspora/issues/23"
    );
    let inputs = json!({"users": ["root"], "projects": ["gitlabhq/gitlab-test"]});
    assert_eq!(
        one(handle(&delivery("Issue Hook", ISSUE, &inputs))).name,
        "issue.opened"
    );

    let work_item = with(ISSUE, "/object_kind", json!("work_item"));
    none(handle(&delivery("Issue Hook", &work_item, &json!({}))));
    let updated = with(ISSUE, "/object_attributes/action", json!("update"));
    none(handle(&delivery("Issue Hook", &updated, &json!({}))));
    none(handle(&delivery(
        "Issue Hook",
        ISSUE,
        &json!({"users": ["user1"]}),
    )));
}

#[test]
fn a_release_created() {
    let event = one(handle(&delivery("Release Hook", RELEASE, &json!({}))));
    assert_eq!(event.name, "release.created");
    assert_eq!(
        text(&event),
        "Release v1.1 (v1.1) created in gitlab-org/release-webhook-example\n\
         Commit: ee0a3fb3 Release v1.1\n\
         https://example.com/gitlab-org/release-webhook-example/-/releases/v1.1"
    );
    assert_eq!(
        event.subject,
        "GitLab release v1.1 in gitlab-org/release-webhook-example"
    );
    assert_eq!(faq(&event, "Which tag?"), "v1.1");
    // No user in a release: a user filter does not hold it back.
    let inputs = json!({"users": ["root"]});
    assert_eq!(
        one(handle(&delivery("Release Hook", RELEASE, &inputs))).name,
        "release.created"
    );
    none(handle(&delivery(
        "Release Hook",
        RELEASE,
        &json!({"projects": ["mike/*"]}),
    )));
    for action in ["update", "delete"] {
        let body = with(RELEASE, "/action", json!(action));
        none(handle(&delivery("Release Hook", &body, &json!({}))));
    }
}

#[test]
fn a_push() {
    let event = one(handle(&delivery("Push Hook", PUSH, &json!({}))));
    assert_eq!(event.name, "push");
    assert_eq!(
        text(&event),
        "John Smith pushed 4 commit(s) to `master` in mike/diaspora\n\
         http://example.com/mike/diaspora\n\
         - b6568db1 Update Catalan translation to e38cb41.\n\
         - da156088 fixed readme"
    );
    assert_eq!(event.subject, "Push to master in mike/diaspora");
    assert_eq!(faq(&event, "Which branch?"), "master");

    // Fewer counted than listed: the list.
    let body = with(PUSH, "/total_commits_count", json!(null));
    assert!(
        text(&one(handle(&delivery("Push Hook", &body, &json!({})))))
            .contains("pushed 2 commit(s)")
    );

    let inputs = json!({"branches": ["mas*"], "users": ["jsmith"], "projects": ["mike/diaspora"]});
    assert_eq!(
        one(handle(&delivery("Push Hook", PUSH, &inputs))).name,
        "push"
    );
    for inputs in [
        json!({"branches": ["main"]}),
        json!({"users": ["root"]}),
        json!({"projects": ["gitlab-org/*"]}),
    ] {
        none(handle(&delivery("Push Hook", PUSH, &inputs)));
    }
    let tag = with(PUSH, "/ref", json!("refs/tags/v1"));
    none(handle(&delivery("Push Hook", &tag, &json!({}))));
    let empty = with(PUSH, "/commits", json!([]));
    none(handle(&delivery("Push Hook", &empty, &json!({}))));
}

#[test]
fn short_ids_and_names() {
    assert_eq!(short("bcbb5ec396a2"), "bcbb5ec3");
    assert_eq!(short("abc"), "abc");
    assert_eq!(names(["a", "", "b", "a"].into_iter()), "a, b");
}

#[test]
fn a_payload_with_nulls_reads_as_empty() {
    let body = r#"{"object_kind":null,"user":null,"project":null,"object_attributes":null,"changes":null,"reviewers":null}"#;
    for kind in [
        "Pipeline Hook",
        "Job Hook",
        "Merge Request Hook",
        "Issue Hook",
        "Release Hook",
        "Push Hook",
    ] {
        none(handle(&delivery(kind, body, &json!({}))));
    }
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
