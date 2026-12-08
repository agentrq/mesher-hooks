// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Go hook's tests (agentrq/agentrq `wasm-hooks/github/main_test.go`),
//! case for case.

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
        ("github", "1.4.0")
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
    assert_eq!(manifest.events.len(), 9);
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
        &pull_request("closed", ""),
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
        r#"{"action":"closed","issue":{"number":3}}"#,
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
