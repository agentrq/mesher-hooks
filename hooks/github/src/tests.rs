// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Go hook's tests (agentrq/agentrq `wasm-hooks/github/main_test.go`),
//! case for case, then the tests of the events added in 1.5.0.
//!
//! GitHub's docs show no example payload for those events, only their
//! schema (<https://docs.github.com/en/webhooks/webhook-events-and-payloads>,
//! generated from `x-webhooks` in GitHub's `OpenAPI` description,
//! <https://github.com/github/rest-api-description>). So each fixture in
//! `fixtures/` is built from that schema by `fixtures/generate.py`: every
//! required property, valued by the schema's own `example` where it has
//! one; `fixtures/spec.json` names the webhook and sets the values the tests
//! read.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

/// A signed delivery of the GitHub event `kind`, watching `branches` when
/// some are given.
fn delivery(kind: &str, body: &str, branches: &[&str]) -> HandleInput {
    let signature = format!(
        "sha256={}",
        hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes())
    );
    let mut inputs = Map::new();
    inputs.insert("webhookSecret".into(), json!(SECRET));
    if !branches.is_empty() {
        inputs.insert("branches".into(), json!(branches));
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: [
                ("x-github-event", kind),
                ("x-github-delivery", "d-1"),
                ("x-hub-signature-256", signature.as_str()),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), vec![value.to_owned()]))
            .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

/// The single event of an accepted request, which the manifest declares.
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
    event
}

fn none(output: &Output) {
    assert!(
        output.accept && output.events.is_empty(),
        "{output:?}: want accepted with no event"
    );
}

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

fn workflow_run(branch: &str, conclusion: &str) -> String {
    format!(
        r#"{{"action":"completed","repository":{{"full_name":"agentrq/agentrq"}},"workflow_run":{{"name":"test","head_branch":"{branch}","head_sha":"5c9201cf0000","conclusion":"{conclusion}","html_url":"https://github.com/agentrq/agentrq/actions/runs/1","head_commit":{{"message":"fix: it\nbody","author":{{"name":"Ada"}}}}}}}}"#
    )
}

#[test]
fn the_manifest_is_agentrqs() {
    let manifest = manifest();
    assert_eq!(
        (manifest.name.as_str(), manifest.version.as_str()),
        ("github", "1.5.0")
    );
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let secret = &manifest.inputs[0];
    assert!(secret.secret && secret.required && !secret.from_provider);
    let names: Vec<&str> = manifest.inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "webhookSecret",
            "branches",
            "repositories",
            "labels",
            "authors"
        ]
    );
    assert_eq!(manifest.inputs[1].placeholder, "main, release/*");
    assert_eq!(manifest.events.len(), 21);
}

#[test]
fn the_signature_is_checked() {
    let mut input = delivery("ping", "{}", &[]);
    input.request.body = br#"{"changed":true}"#.to_vec();
    assert!(
        !handle(&input).accept,
        "a body that does not match its signature"
    );
    let mut input = delivery("ping", "{}", &[]);
    input
        .request
        .headers
        .insert("x-hub-signature-256".into(), vec!["sha1=abc".into()]);
    assert!(!handle(&input).accept, "a signature without sha256=");
    let mut input = delivery("ping", "{}", &[]);
    input.inputs.insert("webhookSecret".into(), json!("other"));
    assert!(!handle(&input).accept, "another secret");
    let mut input = delivery("ping", "{}", &[]);
    input.inputs.remove("webhookSecret");
    input.request.headers.insert(
        "x-hub-signature-256".into(),
        vec![format!("sha256={}", hmac_sha256_hex(b"", b"{}"))],
    );
    assert!(!handle(&input).accept, "no secret");
    let output = handle(&delivery("ping", "not json", &[]));
    assert_eq!(output, Output::reject("the body is not JSON"));
    none(&handle(&delivery(
        "ping",
        r#"{"zen":"Keep it simple."}"#,
        &[],
    )));
}

#[test]
fn workflow_runs() {
    let event = one(handle(&delivery(
        "workflow_run",
        &workflow_run("main", "failure"),
        &[],
    )));
    assert_eq!(event.name, "ci.failed");
    assert_eq!(
        text(&event),
        "Workflow `test` failed on `main` @ 5c9201c in agentrq/agentrq\nRun: https://github.com/agentrq/agentrq/actions/runs/1\nCommit: fix: it (Ada)"
    );
    assert_eq!(event.dedup_key, "d-1");
    assert_eq!(event.faq.len(), 4);
    assert_eq!(event.subject, "CI failed on main: test");

    let event = one(handle(&delivery(
        "workflow_run",
        &workflow_run("main", "timed_out"),
        &[],
    )));
    assert_eq!(event.name, "ci.failed");
    assert!(text(&event).contains("timed out"));
    let event = one(handle(&delivery(
        "workflow_run",
        &workflow_run("main", "success"),
        &[],
    )));
    assert_eq!(event.name, "ci.succeeded");
    none(&handle(&delivery(
        "workflow_run",
        &workflow_run("main", "cancelled"),
        &[],
    )));
    let requested = workflow_run("main", "failure").replacen("completed", "requested", 1);
    none(&handle(&delivery("workflow_run", &requested, &[])));
    none(&handle(&delivery(
        "workflow_run",
        r#"{"action":"completed"}"#,
        &[],
    )));
}

#[test]
fn branches_filter() {
    let failed = |branch: &str, globs: &[&str]| {
        handle(&delivery(
            "workflow_run",
            &workflow_run(branch, "failure"),
            globs,
        ))
    };
    one(failed("release/1.2", &["main", "release/*"]));
    none(&failed("feature/x", &["main", "release/*"]));
    one(failed("anything", &[]));
}

#[test]
fn repositories_filter() {
    let failed = |repos: &[&str]| {
        let mut input = delivery("workflow_run", &workflow_run("main", "failure"), &[]);
        if !repos.is_empty() {
            input.inputs.insert("repositories".into(), json!(repos));
        }
        handle(&input)
    };
    one(failed(&[]));
    one(failed(&["agentrq/agentrq"]));
    one(failed(&["other/x", "AgentRQ/*"]));
    none(&failed(&["agentrq/agentrq-landing", "other/*"]));
}

fn pull_request(action: &str, extra: &str) -> String {
    format!(
        r#"{{"action":"{action}","repository":{{"full_name":"o/r"}},"pull_request":{{"number":7,"title":"Add hooks","html_url":"https://github.com/o/r/pull/7","user":{{"login":"ada"}},"base":{{"ref":"main"}},"head":{{"ref":"feat/hooks"}}}}{extra}}}"#
    )
}

#[test]
fn pull_requests() {
    let event = one(handle(&delivery(
        "pull_request",
        &pull_request("opened", ""),
        &[],
    )));
    assert_eq!(event.name, "pr.opened");
    assert_eq!(
        text(&event),
        "Pull request #7 opened by ada in o/r: Add hooks\n`feat/hooks` → `main`\nhttps://github.com/o/r/pull/7"
    );
    assert_eq!(event.subject, "GH P#7: Add hooks");

    let reviewer = r#","requested_reviewer":{"login":"bob"}"#;
    let event = one(handle(&delivery(
        "pull_request",
        &pull_request("review_requested", reviewer),
        &[],
    )));
    assert_eq!(event.name, "pr.review_requested");
    assert!(text(&event).contains("review requested from bob"));
    let event = one(handle(&delivery(
        "pull_request",
        &pull_request("review_requested", ""),
        &[],
    )));
    assert!(
        text(&event).contains("#7 review requested in"),
        "a team review"
    );

    let long = pull_request("opened", "").replacen("Add hooks", &"x".repeat(100), 1);
    let subject = one(handle(&delivery("pull_request", &long, &[]))).subject;
    assert!(
        subject.starts_with("GH P#7: xxx") && subject.ends_with('…'),
        "{subject}"
    );
    assert_eq!(subject.chars().count(), MAX_SUBJECT_LENGTH);

    none(&handle(&delivery(
        "pull_request",
        &pull_request("edited", ""),
        &[],
    )));
    none(&handle(&delivery(
        "pull_request",
        &pull_request("opened", ""),
        &["release/*"],
    )));
    none(&handle(&delivery(
        "pull_request",
        r#"{"action":"opened"}"#,
        &[],
    )));
}

#[test]
fn pull_request_labels() {
    let body = |label: &str, author: &str| {
        format!(
            r#"{{"action":"labeled","label":{{"name":"{label}"}},"repository":{{"full_name":"o/r"}},"pull_request":{{"number":7,"title":"Add hooks","html_url":"https://github.com/o/r/pull/7","user":{{"login":"{author}"}},"base":{{"ref":"main"}},"head":{{"ref":"feat/hooks"}}}}}}"#
        )
    };
    let labeled =
        |label: &str, author: &str, labels: &[&str], authors: &[&str], branches: &[&str]| {
            let mut input = delivery("pull_request", &body(label, author), branches);
            if !labels.is_empty() {
                input.inputs.insert("labels".into(), json!(labels));
            }
            if !authors.is_empty() {
                input.inputs.insert("authors".into(), json!(authors));
            }
            handle(&input)
        };
    let event = one(labeled(
        "code-review",
        "mustafaturan",
        &["code-review"],
        &["mustafaturan"],
        &[],
    ));
    assert_eq!(event.name, "pr.labeled");
    assert_eq!(
        text(&event),
        "Pull request #7 by mustafaturan labeled `code-review` in o/r: Add hooks\n`feat/hooks` → `main`\nhttps://github.com/o/r/pull/7"
    );
    assert_eq!(event.faq.len(), 3);
    assert_eq!(event.subject, "GH P#7: Add hooks");
    one(labeled(
        "Code-Review",
        "MustafaTuran",
        &["bug", "code-review"],
        &["ada", "mustafaturan"],
        &[],
    ));
    one(labeled("anything", "anyone", &[], &[], &[]));
    none(&labeled("bug", "mustafaturan", &["code-review"], &[], &[]));
    none(&labeled("code-review", "ada", &[], &["mustafaturan"], &[]));
    none(&labeled(
        "code-review",
        "mustafaturan",
        &[],
        &[],
        &["release/*"],
    ));
    let unlabeled = body("code-review", "ada").replacen("labeled", "unlabeled", 1);
    none(&handle(&delivery("pull_request", &unlabeled, &[])));
    none(&handle(&delivery(
        "pull_request",
        r#"{"action":"labeled"}"#,
        &[],
    )));
}

#[test]
fn issues_and_releases() {
    let event = one(handle(&delivery(
        "issues",
        r#"{"action":"opened","repository":{"full_name":"o/r"},"issue":{"number":3,"title":"Bug","html_url":"https://github.com/o/r/issues/3","user":{"login":"ada"}}}"#,
        &[],
    )));
    assert_eq!(event.name, "issue.opened");
    assert_eq!(
        text(&event),
        "Issue #3 opened by ada in o/r: Bug\nhttps://github.com/o/r/issues/3"
    );
    assert_eq!(event.subject, "GH I#3: Bug");

    let event = one(handle(&delivery(
        "release",
        r#"{"action":"published","repository":{"full_name":"o/r"},"release":{"tag_name":"v1.0.0","name":"One","html_url":"https://github.com/o/r/releases/tag/v1.0.0"}}"#,
        &[],
    )));
    assert_eq!(event.name, "release.published");
    assert_eq!(
        text(&event),
        "Release v1.0.0 (One) published in o/r\nhttps://github.com/o/r/releases/tag/v1.0.0"
    );
    assert_eq!(event.subject, "GitHub release v1.0.0");

    none(&handle(&delivery(
        "issues",
        r#"{"action":"edited","issue":{"number":3}}"#,
        &[],
    )));
    none(&handle(&delivery("issues", r#"{"action":"opened"}"#, &[])));
    none(&handle(&delivery(
        "release",
        r#"{"action":"published"}"#,
        &[],
    )));
}

#[test]
fn pushes() {
    let push = |r#ref: &str, commits: &str| {
        format!(
            r#"{{"ref":"{ref}","compare":"https://github.com/o/r/compare/a...b","repository":{{"full_name":"o/r"}},"pusher":{{"name":"ada"}},"commits":{commits}}}"#
        )
    };
    let event = one(handle(&delivery(
        "push",
        &push(
            "refs/heads/main",
            r#"[{"id":"aaaaaaaaaa","message":"one\nmore"},{"id":"bbb","message":"two"}]"#,
        ),
        &[],
    )));
    assert_eq!(event.name, "push");
    assert_eq!(
        text(&event),
        "ada pushed 2 commit(s) to `main` in o/r\nhttps://github.com/o/r/compare/a...b\n- aaaaaaa one\n- bbb two"
    );
    assert_eq!(event.subject, "Push to main in o/r");
    let commit = r#"[{"id":"a","message":"m"}]"#;
    none(&handle(&delivery(
        "push",
        &push("refs/tags/v1", commit),
        &[],
    )));
    none(&handle(&delivery(
        "push",
        &push("refs/heads/main", "[]"),
        &[],
    )));
    none(&handle(&delivery(
        "push",
        &push("refs/heads/main", commit),
        &["release/*"],
    )));
}

fn alert(action: &str, cve: &str, patched: &str) -> String {
    format!(
        concat!(
            r#"{{"action":"{action}","repository":{{"full_name":"o/r"}},"alert":{{"number":4,"state":"open","html_url":"https://github.com/o/r/security/dependabot/4","#,
            r#""dependency":{{"package":{{"ecosystem":"npm","name":"lodash"}},"manifest_path":"frontend/package-lock.json","scope":"runtime"}},"#,
            r#""security_advisory":{{"ghsa_id":"GHSA-xxxx-yyyy-zzzz","cve_id":{cve},"summary":"Prototype pollution in lodash","severity":"high"}},"#,
            r#""security_vulnerability":{{"severity":"high","vulnerable_version_range":"< 4.17.21","first_patched_version":{patched}}}}}}}"#
        ),
        action = action,
        cve = cve,
        patched = patched
    )
}

#[test]
fn dependabot_alerts() {
    let event = one(handle(&delivery(
        "dependabot_alert",
        &alert(
            "created",
            r#""CVE-2021-23337""#,
            r#"{"identifier":"4.17.21"}"#,
        ),
        &[],
    )));
    assert_eq!(event.name, "dependabot.alert");
    assert_eq!(
        text(&event),
        "Dependabot alert #4 opened in o/r: Prototype pollution in lodash\nSeverity: high\nPackage: lodash (npm) in frontend/package-lock.json\nVulnerable: < 4.17.21; patched in 4.17.21\nAdvisory: GHSA-xxxx-yyyy-zzzz, CVE-2021-23337\nhttps://github.com/o/r/security/dependabot/4"
    );
    assert_eq!(event.dedup_key, "d-1");
    assert_eq!(event.faq.len(), 4);
    assert_eq!(event.subject, "GH D#4: Prototype pollution in lodash");

    let event = one(handle(&delivery(
        "dependabot_alert",
        &alert("auto_reopened", "null", "null"),
        &[],
    )));
    let payload = text(&event);
    assert!(payload.contains("#4 auto reopened"), "{payload}");
    assert!(payload.contains("patched in none yet"), "{payload}");
    assert!(
        payload.contains("Advisory: GHSA-xxxx-yyyy-zzzz\n"),
        "{payload}"
    );
    for action in ["reopened", "reintroduced"] {
        one(handle(&delivery(
            "dependabot_alert",
            &alert(action, "null", "null"),
            &[],
        )));
    }
    for action in [
        "fixed",
        "dismissed",
        "auto_dismissed",
        "assignees_changed",
        "withdrawn",
    ] {
        none(&handle(&delivery(
            "dependabot_alert",
            &alert(action, "null", "null"),
            &[],
        )));
    }
    let mut input = delivery("dependabot_alert", &alert("created", "null", "null"), &[]);
    input
        .inputs
        .insert("repositories".into(), json!(["other/*"]));
    none(&handle(&input));
    none(&handle(&delivery(
        "dependabot_alert",
        r#"{"action":"created","repository":{"full_name":"o/r"}}"#,
        &[],
    )));
}

#[test]
fn null_reads_as_go_reads_it_and_a_wrong_type_is_no_json() {
    let event = one(handle(&delivery(
        "issues",
        r#"{"action":"opened","repository":null,"issue":{"number":null,"title":null,"html_url":"u","user":null}}"#,
        &[],
    )));
    assert_eq!(text(&event), "Issue #0 opened by  in : \nu");
    let output = handle(&delivery(
        "issues",
        r#"{"action":"opened","issue":{"number":"3"}}"#,
        &[],
    ));
    assert_eq!(output, Output::reject("the body is not JSON"));
}

#[test]
fn helpers_cut_as_go_does() {
    assert_eq!(short("5c9201cf0000"), "5c9201c");
    assert_eq!(short("abc"), "abc");
    assert_eq!(first_line("one\ntwo"), "one");
    assert_eq!(first_line(""), "");
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

// The events added in 1.5.0, from the fixtures.

const PR_MERGED: &str = include_str!("../fixtures/pull_request_merged.json");
const PR_CLOSED: &str = include_str!("../fixtures/pull_request_closed.json");
const REVIEW_APPROVED: &str = include_str!("../fixtures/pull_request_review_approved.json");
const REVIEW_CHANGES: &str = include_str!("../fixtures/pull_request_review_changes_requested.json");
const REVIEW_COMMENT: &str = include_str!("../fixtures/pull_request_review_comment.json");
const ISSUE_COMMENT: &str = include_str!("../fixtures/issue_comment.json");
const PR_COMMENT: &str = include_str!("../fixtures/issue_comment_on_pull_request.json");
const ISSUE_CLOSED: &str = include_str!("../fixtures/issues_closed.json");
const ISSUE_REOPENED: &str = include_str!("../fixtures/issues_reopened.json");
const DEPLOY_SUCCESS: &str = include_str!("../fixtures/deployment_status_success.json");
const DEPLOY_FAILURE: &str = include_str!("../fixtures/deployment_status_failure.json");
const CREATE_TAG: &str = include_str!("../fixtures/create_tag.json");
const CODE_SCANNING: &str = include_str!("../fixtures/code_scanning_alert.json");
const SECRET_SCANNING: &str = include_str!("../fixtures/secret_scanning_alert.json");

const PR_URL: &str = "https://github.com/octocat/Hello-World/pull/1347";

/// `body` with the JSON value at `path` (dot-separated keys) set to `value`.
fn with(body: &str, path: &str, value: Value) -> String {
    let mut json: Value = serde_json::from_str(body).unwrap();
    let mut at = &mut json;
    for key in path.split('.') {
        at = &mut at[key];
    }
    *at = value;
    json.to_string()
}

/// A delivery of `body` as the event `kind`, with the input `name` set.
fn narrowed(kind: &str, body: &str, name: &str, value: Value) -> Output {
    let mut input = delivery(kind, body, &[]);
    input.inputs.insert(name.into(), value);
    handle(&input)
}

#[test]
fn pull_requests_merged_and_closed() {
    let event = one(handle(&delivery("pull_request", PR_MERGED, &[])));
    assert_eq!(event.name, "pr.merged");
    assert_eq!(
        text(&event),
        format!(
            "Pull request #1347 by octocat merged by hubot in octocat/Hello-World: Amazing new feature\n`new-topic` → `main`\n{PR_URL}"
        )
    );
    assert_eq!(event.subject, "GH P#1347: Amazing new feature");
    assert_eq!(event.dedup_key, "d-1");
    // No `merged_by`: the sender merged it.
    let event = one(handle(&delivery(
        "pull_request",
        &with(PR_MERGED, "pull_request.merged_by", Value::Null),
        &[],
    )));
    assert!(
        text(&event).contains("merged by octocat in"),
        "{}",
        text(&event)
    );

    let event = one(handle(&delivery("pull_request", PR_CLOSED, &[])));
    assert_eq!(event.name, "pr.closed");
    assert!(
        text(&event).starts_with(
            "Pull request #1347 by octocat closed without merging by octocat in octocat/Hello-World: Amazing new feature\n"
        ),
        "{}",
        text(&event)
    );

    // Branch, author and repository filters.
    none(&handle(&delivery(
        "pull_request",
        PR_MERGED,
        &["release/*"],
    )));
    one(handle(&delivery("pull_request", PR_MERGED, &["ma*"])));
    none(&narrowed(
        "pull_request",
        PR_MERGED,
        "authors",
        json!(["hubot"]),
    ));
    one(narrowed(
        "pull_request",
        PR_MERGED,
        "authors",
        json!(["OctoCat"]),
    ));
    none(&narrowed(
        "pull_request",
        PR_CLOSED,
        "repositories",
        json!(["other/*"]),
    ));
    one(narrowed(
        "pull_request",
        PR_CLOSED,
        "repositories",
        json!(["octocat/*"]),
    ));
}

#[test]
fn reviews() {
    let event = one(handle(&delivery(
        "pull_request_review",
        REVIEW_APPROVED,
        &[],
    )));
    assert_eq!(event.name, "pr.approved");
    assert_eq!(
        text(&event),
        format!(
            "hubot approved pull request #1347 by octocat in octocat/Hello-World: Amazing new feature\n`new-topic` → `main`\n> Looks good to me.\n{PR_URL}#pullrequestreview-80\n{PR_URL}"
        )
    );
    assert_eq!(event.faq.last().unwrap().a, "hubot");

    let event = one(handle(&delivery(
        "pull_request_review",
        REVIEW_CHANGES,
        &[],
    )));
    assert_eq!(event.name, "pr.changes_requested");
    assert!(
        text(&event).starts_with("hubot requested changes on pull request #1347 by octocat in"),
        "{}",
        text(&event)
    );
    assert!(text(&event).contains("\n> Please add tests.\n"));
    // The REST API's spelling reads the same.
    let upper = with(REVIEW_CHANGES, "review.state", json!("CHANGES_REQUESTED"));
    assert_eq!(
        one(handle(&delivery("pull_request_review", &upper, &[]))).name,
        "pr.changes_requested"
    );
    // A review that only comments, with a summary, is a comment on the pull
    // request; one without (a single line comment, which comes as
    // `pull_request_review_comment` too), or one dismissed or edited, fires
    // nothing.
    let commented = with(REVIEW_APPROVED, "review.state", json!("commented"));
    let event = one(handle(&delivery("pull_request_review", &commented, &[])));
    assert_eq!(event.name, "pr.commented");
    assert_eq!(
        text(&event),
        format!(
            "hubot reviewed pull request #1347 by octocat in octocat/Hello-World: Amazing new feature\n`new-topic` → `main`\n> Looks good to me.\n{PR_URL}#pullrequestreview-80\n{PR_URL}"
        )
    );
    for body in [json!(" \n "), json!(null)] {
        let bare = with(&commented, "review.body", body);
        none(&handle(&delivery("pull_request_review", &bare, &[])));
    }
    let dismissed = with(REVIEW_APPROVED, "action", json!("dismissed"));
    none(&handle(&delivery("pull_request_review", &dismissed, &[])));
    none(&handle(&delivery(
        "pull_request_review",
        r#"{"action":"submitted","repository":{"full_name":"o/r"},"review":{"state":"approved"}}"#,
        &[],
    )));
    none(&handle(&delivery(
        "pull_request_review",
        REVIEW_APPROVED,
        &["dev"],
    )));
    none(&narrowed(
        "pull_request_review",
        REVIEW_APPROVED,
        "authors",
        json!(["hubot"]),
    ));
}

#[test]
fn comments() {
    let event = one(handle(&delivery(
        "pull_request_review_comment",
        REVIEW_COMMENT,
        &[],
    )));
    assert_eq!(event.name, "pr.commented");
    assert_eq!(
        text(&event),
        format!(
            "hubot commented on pull request #1347 by octocat in octocat/Hello-World: Amazing new feature\n`new-topic` → `main`\nOn `file1.txt` line 7\n> Great stuff!\n{PR_URL}#discussion-diff-1\n{PR_URL}"
        )
    );
    let file_comment = with(REVIEW_COMMENT, "comment.line", Value::Null);
    let event = one(handle(&delivery(
        "pull_request_review_comment",
        &file_comment,
        &[],
    )));
    assert!(
        text(&event).contains("On `file1.txt`\n"),
        "{}",
        text(&event)
    );
    none(&handle(&delivery(
        "pull_request_review_comment",
        REVIEW_COMMENT,
        &["dev"],
    )));
    let edited = with(REVIEW_COMMENT, "action", json!("edited"));
    none(&handle(&delivery(
        "pull_request_review_comment",
        &edited,
        &[],
    )));

    let event = one(handle(&delivery("issue_comment", PR_COMMENT, &[])));
    assert_eq!(event.name, "pr.commented");
    assert_eq!(
        text(&event),
        format!(
            "hubot commented on pull request #1347 by octocat in octocat/Hello-World: Amazing new feature\n> Ship it\n{PR_URL}#issuecomment-1"
        )
    );
    assert_eq!(event.subject, "GH P#1347: Amazing new feature");
    assert_eq!(event.faq[1].q, "Which pull request?");
    // Its payload names no branch: it passes the branch filter.
    one(handle(&delivery("issue_comment", PR_COMMENT, &["dev"])));
    none(&narrowed(
        "issue_comment",
        PR_COMMENT,
        "authors",
        json!(["hubot"]),
    ));

    let event = one(handle(&delivery("issue_comment", ISSUE_COMMENT, &[])));
    assert_eq!(event.name, "comment.created");
    assert_eq!(
        text(&event),
        "hubot commented on issue #1347 by octocat in octocat/Hello-World: Found a bug\n> Me too\nhttps://github.com/octocat/Hello-World/issues/1347#issuecomment-1"
    );
    assert_eq!(event.subject, "GH I#1347: Found a bug");
    assert_eq!(event.faq[1].q, "Which issue?");
    // Authors are pull request authors only.
    one(narrowed(
        "issue_comment",
        ISSUE_COMMENT,
        "authors",
        json!(["hubot"]),
    ));
    none(&handle(&delivery(
        "issue_comment",
        &with(ISSUE_COMMENT, "action", json!("deleted")),
        &[],
    )));
    none(&handle(&delivery(
        "issue_comment",
        r#"{"action":"created","repository":{"full_name":"o/r"},"issue":{"number":1}}"#,
        &[],
    )));
}

#[test]
fn a_long_comment_is_cut() {
    let long = format!("{}\nsecond line", "é".repeat(MAX_QUOTE + 10));
    let body = with(ISSUE_COMMENT, "comment.body", json!(long));
    let event = one(handle(&delivery("issue_comment", &body, &[])));
    let quoted = format!("\n> {}…\n", "é".repeat(MAX_QUOTE));
    assert!(text(&event).contains(&quoted), "{}", text(&event));
    assert!(!text(&event).contains("second line"));
    assert_eq!(quote("  one\ntwo \n"), "\n> one\n> two");
    assert_eq!(quote(""), "");
    let exact = "x".repeat(MAX_QUOTE);
    assert_eq!(quote(&exact), format!("\n> {exact}"));
}

#[test]
fn issues_closed_and_reopened() {
    let event = one(handle(&delivery("issues", ISSUE_CLOSED, &[])));
    assert_eq!(event.name, "issue.closed");
    assert_eq!(
        text(&event),
        "Issue #1347 by octocat closed as completed by octocat in octocat/Hello-World: Found a bug\nhttps://github.com/octocat/Hello-World/issues/1347"
    );
    assert_eq!(event.subject, "GH I#1347: Found a bug");
    let not_planned = with(ISSUE_CLOSED, "issue.state_reason", json!("not_planned"));
    let event = one(handle(&delivery("issues", &not_planned, &[])));
    assert!(text(&event).contains("closed as not planned by"));
    let no_reason = with(ISSUE_CLOSED, "issue.state_reason", Value::Null);
    let event = one(handle(&delivery("issues", &no_reason, &[])));
    assert!(text(&event).contains("octocat closed by octocat"));

    let event = one(handle(&delivery("issues", ISSUE_REOPENED, &[])));
    assert_eq!(event.name, "issue.reopened");
    assert!(
        text(&event).starts_with("Issue #1347 by octocat reopened by octocat in"),
        "{}",
        text(&event)
    );
    none(&narrowed(
        "issues",
        ISSUE_CLOSED,
        "repositories",
        json!(["other/*"]),
    ));
}

#[test]
fn deployments() {
    let event = one(handle(&delivery("deployment_status", DEPLOY_SUCCESS, &[])));
    assert_eq!(event.name, "deploy.succeeded");
    assert_eq!(
        text(&event),
        "Deployment to `production` succeeded in octocat/Hello-World: `main` @ a84d88e\nDeployment finished successfully.\nEnvironment: https://staging.example.com\nLogs: https://example.com/deployment/42/output"
    );
    assert_eq!(
        event.subject,
        "Deploy succeeded to production in octocat/Hello-World"
    );
    assert_eq!(event.faq.len(), 4);
    // Deployments name no branch to watch: they pass the branch filter.
    one(handle(&delivery(
        "deployment_status",
        DEPLOY_SUCCESS,
        &["dev"],
    )));

    let event = one(handle(&delivery("deployment_status", DEPLOY_FAILURE, &[])));
    assert_eq!(event.name, "deploy.failed");
    assert!(text(&event).contains("`production` failed in"));
    let errored = with(DEPLOY_FAILURE, "deployment_status.state", json!("error"));
    let event = one(handle(&delivery("deployment_status", &errored, &[])));
    assert_eq!(event.name, "deploy.failed");
    assert!(text(&event).contains("`production` errored in"));

    // A bare status: the deployment's environment, no links.
    let bare = r#"{"action":"created","repository":{"full_name":"o/r"},"deployment":{"environment":"qa","ref":"main","sha":"abc"},"deployment_status":{"state":"success"}}"#;
    let event = one(handle(&delivery("deployment_status", bare, &[])));
    assert_eq!(
        text(&event),
        "Deployment to `qa` succeeded in o/r: `main` @ abc"
    );
    assert_eq!(event.faq.len(), 3);
    let target_only = with(bare, "deployment_status.target_url", json!("https://ci/1"));
    let event = one(handle(&delivery("deployment_status", &target_only, &[])));
    assert!(text(&event).ends_with("\nLogs: https://ci/1"));

    for state in ["pending", "queued", "in_progress", "inactive"] {
        let body = with(DEPLOY_SUCCESS, "deployment_status.state", json!(state));
        none(&handle(&delivery("deployment_status", &body, &[])));
    }
    none(&handle(&delivery(
        "deployment_status",
        r#"{"action":"created","repository":{"full_name":"o/r"}}"#,
        &[],
    )));
}

#[test]
fn tags() {
    let event = one(handle(&delivery("create", CREATE_TAG, &[])));
    assert_eq!(event.name, "tag.created");
    assert_eq!(
        text(&event),
        "Tag `v1.2.0` created by octocat in octocat/Hello-World\nhttps://github.com/octocat/Hello-World"
    );
    assert_eq!(event.subject, "GitHub tag v1.2.0 in octocat/Hello-World");
    // A tag is no branch: it passes the branch filter.
    one(handle(&delivery("create", CREATE_TAG, &["main"])));
    let branch = with(CREATE_TAG, "ref_type", json!("branch"));
    none(&handle(&delivery("create", &branch, &[])));
}

#[test]
fn security_alerts() {
    let event = one(handle(&delivery("code_scanning_alert", CODE_SCANNING, &[])));
    assert_eq!(event.name, "security.alert");
    assert_eq!(
        text(&event),
        "Code scanning alert #42 opened in octocat/Hello-World: Arbitrary file write during zip extraction\nRule: js/zipslip (CodeQL)\nSeverity: error\nRef: refs/heads/main\nhttps://github.com/octocat/Hello-World/security/code-scanning/42"
    );
    assert_eq!(
        event.subject,
        "GH C#42: Arbitrary file write during zip extraction"
    );
    let bare = r#"{"action":"reopened_by_user","repository":{"full_name":"o/r"},"ref":"","alert":{"number":1,"html_url":"u","rule":{"id":"r1","severity":"warning"},"tool":{"name":"t"}}}"#;
    let event = one(handle(&delivery("code_scanning_alert", bare, &[])));
    assert_eq!(
        text(&event),
        "Code scanning alert #1 reopened by user in o/r: r1\nRule: r1 (t)\nSeverity: warning\nu"
    );
    for action in ["fixed", "closed_by_user", "appeared_in_branch"] {
        let body = with(CODE_SCANNING, "action", json!(action));
        none(&handle(&delivery("code_scanning_alert", &body, &[])));
    }

    let event = one(handle(&delivery(
        "secret_scanning_alert",
        SECRET_SCANNING,
        &[],
    )));
    assert_eq!(event.name, "security.alert");
    assert_eq!(
        text(&event),
        "Secret scanning alert #42 opened in octocat/Hello-World: GitHub Personal Access Token\nValidity: active\nhttps://github.com/octocat/Hello-World/security/secret-scanning/42"
    );
    assert_eq!(event.subject, "GH S#42: GitHub Personal Access Token");
    let leaked = with(SECRET_SCANNING, "action", json!("publicly_leaked"));
    let leaked = with(&leaked, "alert.validity", Value::Null);
    let event = one(handle(&delivery("secret_scanning_alert", &leaked, &[])));
    assert!(
        text(&event).starts_with("Secret scanning alert #42 found leaked in public in")
            && !text(&event).contains("Validity"),
        "{}",
        text(&event)
    );
    for action in ["resolved", "validated", "assigned"] {
        let body = with(SECRET_SCANNING, "action", json!(action));
        none(&handle(&delivery("secret_scanning_alert", &body, &[])));
    }
    // An alert of the wrong shape fires nothing.
    none(&handle(&delivery(
        "secret_scanning_alert",
        r#"{"action":"created","repository":{"full_name":"o/r"},"alert":{"number":"1"}}"#,
        &[],
    )));
    none(&narrowed(
        "secret_scanning_alert",
        SECRET_SCANNING,
        "repositories",
        json!(["x/*"]),
    ));
}

#[test]
fn an_unmapped_event_writes_nothing() {
    // Signed and well-formed, but no event the hook reads.
    for kind in ["star", "watch", "fork", "label", "ping"] {
        none(&handle(&delivery(kind, PR_MERGED, &[])));
    }
    none(&handle(&delivery(
        "pull_request",
        &with(PR_MERGED, "action", json!("synchronize")),
        &[],
    )));
}
