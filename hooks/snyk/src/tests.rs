// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are Snyk's own examples from
//! <https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/webhooks-apis/webhooks>:
//! `ping.json` is the `ping` request's body; `project_snapshot.json` is the
//! `project_snapshot` request's body with its `{ ... }` placeholders
//! replaced by the page's "Detailed example of a payload" (the project,
//! org and group examples) and its issue example as the one new issue
//! (`removedIssues` empty). The page's sample signature
//! (`sha256=7d38cd…c5f6`, 40 hex digits) is not a SHA-256, so the vector
//! below is `openssl dgst -sha256 -hmac s3cret` of `ping.json`.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex, subject};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

const PING: &str = include_str!("../fixtures/ping.json");
const SNAPSHOT: &str = include_str!("../fixtures/project_snapshot.json");

/// `openssl dgst -sha256 -hmac s3cret fixtures/ping.json`.
const PING_SIGNATURE: &str = "e8cb19d8873141ec13eaa07725d40a3b30ea91fda7c728b33e39127fe7959439";

const PROJECT_ID: &str = "af137b96-6966-46c1-826b-2e79ac49bbd9";
const BROWSE: &str = "https://app.snyk.io/org/4a18d42f-0706-4ad0-b127-24078731fbed/project/af137b96-6966-46c1-826b-2e79ac49bbd9";
const NOT_SIGNED: &str = "X-Hub-Signature is not sha256= the body's HMAC under the secret";

/// The headers Snyk sends with a delivery, but the signature.
const HEADERS: [(&str, &str); 3] = [
    (
        "x-snyk-transport-id",
        "998fe884-18a0-45db-8ae0-e379eea3bc0a",
    ),
    ("x-snyk-timestamp", "2020-09-25T15:27:53Z"),
    ("user-agent", "Snyk-Webhooks/044aadd"),
];

/// A delivery of `body` as the event `kind`, signed with [`SECRET`] as
/// Snyk signs it, to a registration with the inputs `inputs` too.
fn delivery(kind: &str, body: &str, inputs: &[(&str, Value)]) -> HandleInput {
    let signature = format!(
        "sha256={}",
        hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes())
    );
    signed(kind, body, &signature, SECRET, inputs, &HEADERS)
}

/// A delivery carrying `signature` in `X-Hub-Signature` and `headers`, to
/// a registration whose secret is `secret`.
fn signed(
    kind: &str,
    body: &str,
    signature: &str,
    secret: &str,
    inputs: &[(&str, Value)],
    headers: &[(&str, &str)],
) -> HandleInput {
    let mut all = Map::new();
    all.insert("secret".into(), json!(secret));
    for (name, value) in inputs {
        all.insert((*name).into(), value.clone());
    }
    let mut headers = headers.to_vec();
    headers.push(("x-hub-signature", signature));
    if !kind.is_empty() {
        headers.push(("x-snyk-event", kind));
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), vec![value.to_owned()]))
                .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: String::new(),
    }
}

/// A snapshot delivery of `body`.
fn snapshot(body: &str, inputs: &[(&str, Value)]) -> Output {
    handle(&delivery("project_snapshot/v0", body, inputs))
}

/// `fixture` after `change`.
fn edit(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(fixture).unwrap();
    change(&mut value);
    value.to_string()
}

/// The docs' issue with `severity`, `id` and `ignored`.
fn issue(severity: &str, id: &str, ignored: bool) -> Value {
    let mut issue = serde_json::from_str::<Value>(SNAPSHOT).unwrap()["newIssues"][0].clone();
    issue["id"] = json!(id);
    issue["issueData"]["severity"] = json!(severity);
    issue["isIgnored"] = json!(ignored);
    issue
}

/// The fixture with `new` and `removed` as its issues.
fn with_issues(new: Vec<Value>, removed: Vec<Value>) -> String {
    edit(SNAPSHOT, |body| {
        body["newIssues"] = Value::Array(new);
        body["removedIssues"] = Value::Array(removed);
    })
}

/// The events of an accepted request, each one the manifest declares with
/// a subject a host takes.
fn events(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}: want accepted");
    let manifest = manifest();
    for event in &output.events {
        assert!(
            manifest.events.iter().any(|e| e.name == event.name),
            "{} is not in the manifest",
            event.name
        );
        assert!(!event.subject.is_empty() && event.subject.chars().count() <= MAX_SUBJECT_LENGTH);
        assert!(!event.dedup_key.is_empty() && event.dedup_key.len() <= 255);
    }
    output.events
}

fn one(output: Output) -> EventOut {
    let mut events = events(output);
    assert_eq!(events.len(), 1, "{events:?}: want one event");
    events.remove(0)
}

fn none(output: Output) {
    assert_eq!(events(output), []);
}

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

fn faq<'a>(event: &'a EventOut, q: &str) -> &'a str {
    &event.faq.iter().find(|faq| faq.q == q).unwrap().a
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn manifest_takes_a_required_secret() {
    let manifest = manifest();
    assert_eq!(manifest.name, "snyk");
    let secret = &manifest.inputs[0];
    assert_eq!(secret.name, "secret");
    assert!(secret.secret && secret.required);
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
}

#[test]
fn takes_a_ping_signed_as_openssl_signs_it() {
    let input = signed(
        "ping/v0",
        PING,
        &format!("sha256={PING_SIGNATURE}"),
        SECRET,
        &[],
        &HEADERS,
    );
    none(handle(&input));
    // Hex in upper case is the same signature.
    let upper = format!("sha256={}", PING_SIGNATURE.to_uppercase());
    none(handle(&signed(
        "ping/v0",
        PING,
        &upper,
        SECRET,
        &[],
        &HEADERS,
    )));
}

#[test]
fn rejects_a_request_not_signed_with_the_secret() {
    let good = format!("sha256={PING_SIGNATURE}");
    for (signature, secret) in [
        (good.as_str(), "another"),
        (good.as_str(), ""),
        (PING_SIGNATURE, SECRET),
        ("sha1=e8cb19d8873141ec13eaa07725d40a3b30ea91fd", SECRET),
        ("sha256=", SECRET),
    ] {
        let output = handle(&signed("ping/v0", PING, signature, secret, &[], &HEADERS));
        assert!(!output.accept, "{signature} {secret}");
        assert_eq!(output.reason, NOT_SIGNED);
    }
    // No header at all.
    let mut input = delivery("ping/v0", PING, &[]);
    input.request.headers.remove("x-hub-signature");
    assert_eq!(handle(&input).reason, NOT_SIGNED);
    // A body changed after signing.
    let mut input = delivery("ping/v0", PING, &[]);
    input.request.body.push(b' ');
    assert_eq!(handle(&input).reason, NOT_SIGNED);
}

#[test]
fn the_docs_snapshot_writes_one_issue_found() {
    let event = one(snapshot(SNAPSHOT, &[]));
    assert_eq!(event.name, "issues.found");
    assert_eq!(
        text(&event),
        format!(
            "1 new issue in Snyk project snyk/goof (My Org), the most severe low:\n\
             - low: Regular Expression Denial of Service (ReDoS) in ms@1.0.0 (npm:ms:20170412), fixed in 2.0.0\n  \
             https://snyk.io/vuln/npm:ms:20170412\n{BROWSE}"
        )
    );
    assert_eq!(event.subject, "Snyk: 1 new issue in snyk/goof");
    assert_eq!(faq(&event, "Which project?"), "snyk/goof");
    assert_eq!(faq(&event, "Which organization?"), "My Org");
    assert_eq!(faq(&event, "What is the most severe?"), "low");
    assert_eq!(faq(&event, "Which issues?"), "npm:ms:20170412");
    assert_eq!(faq(&event, "Where is the project in Snyk?"), BROWSE);
    assert_eq!(
        event.dedup_key,
        format!("{PROJECT_ID} 2019-02-05T08:54:07.704Z issues.found")
    );
}

#[test]
fn lists_issues_most_severe_first_and_removed_ones_apart() {
    let body = with_issues(
        vec![
            issue("medium", "a", false),
            issue("critical", "b", false),
            issue("high", "c", true),
        ],
        vec![issue("high", "d", false), issue("low", "e", false)],
    );
    let events = events(snapshot(&body, &[]));
    assert_eq!(events.len(), 2);
    let (found, removed) = (&events[0], &events[1]);
    assert_eq!(found.name, "issues.found");
    // The ignored one is left out.
    assert_eq!(faq(found, "Which issues?"), "b, a");
    assert_eq!(faq(found, "What is the most severe?"), "critical");
    assert!(text(found).starts_with(
        "2 new issues in Snyk project snyk/goof (My Org), the most severe critical:\n- critical:"
    ));
    assert_eq!(found.subject, "Snyk: 2 new issues in snyk/goof");
    assert_eq!(removed.name, "issues.removed");
    assert_eq!(faq(removed, "Which issues?"), "d, e");
    assert_eq!(removed.subject, "Snyk: 2 removed issues in snyk/goof");
    assert!(removed.dedup_key.ends_with(" issues.removed"));
}

#[test]
fn keeps_issues_at_or_above_the_minimum_severity() {
    let body = with_issues(
        vec![
            issue("medium", "a", false),
            issue("HIGH", "b", false),
            issue("odd", "c", false),
        ],
        vec![issue("low", "d", false)],
    );
    let event = one(snapshot(&body, &[("minSeverity", json!(" High "))]));
    assert_eq!(event.name, "issues.found");
    assert_eq!(faq(&event, "Which issues?"), "b");
    // Empty is low: every issue, an undocumented severity as low.
    let events = events(snapshot(&body, &[("minSeverity", json!(""))]));
    assert_eq!(faq(&events[0], "Which issues?"), "b, a, c");
    assert_eq!(faq(&events[1], "Which issues?"), "d");
    // Nothing at or above critical.
    none(snapshot(&body, &[("minSeverity", json!("critical"))]));
}

#[test]
fn rejects_a_minimum_severity_snyk_does_not_have() {
    let output = snapshot(SNAPSHOT, &[("minSeverity", json!("severe"))]);
    assert!(!output.accept);
    assert_eq!(
        output.reason,
        "minSeverity is not low, medium, high or critical"
    );
}

#[test]
fn narrows_by_organization_and_project() {
    for (name, globs) in [
        ("organizations", json!(["my-*"])),
        ("organizations", json!(["MY ORG"])),
        (
            "organizations",
            json!(["a04d9cbd-ae6e-44af-b573-0556b0ad4bd2"]),
        ),
        ("projects", json!(["snyk/*"])),
        ("projects", json!([PROJECT_ID])),
        ("projects", json!([])),
    ] {
        one(snapshot(SNAPSHOT, &[(name, globs.clone())]));
    }
    for (name, globs) in [
        ("organizations", json!(["other"])),
        ("projects", json!(["snyk/other", "other-*"])),
    ] {
        none(snapshot(SNAPSHOT, &[(name, globs)]));
    }
    // An empty name matches no glob.
    let body = edit(SNAPSHOT, |body| body["org"] = json!({"slug": null}));
    none(snapshot(&body, &[("organizations", json!(["*"]))]));
}

#[test]
fn caps_the_list_and_leaves_out_what_is_missing() {
    let many: Vec<Value> = (0..23)
        .map(|n| issue("high", &n.to_string(), false))
        .collect();
    let body = with_issues(many, Vec::new());
    let event = one(snapshot(&body, &[]));
    assert!(text(&event).contains("\n- … 3 more\n"));
    assert_eq!(text(&event).matches("\n- high: ").count(), MAX_LISTED);
    let bare = json!({"id": "x", "pkgName": "p", "issueData": {"severity": "high", "url": null}, "fixInfo": null});
    let body = edit(&with_issues(vec![bare], Vec::new()), |body| {
        body["project"]["browseUrl"] = Value::Null;
    });
    let event = one(snapshot(&body, &[]));
    assert_eq!(
        text(&event),
        "1 new issue in Snyk project snyk/goof (My Org), the most severe high:\n- high:  in p (x)"
    );
}

#[test]
fn dedups_on_the_test_time_else_the_delivery_headers() {
    let body = edit(SNAPSHOT, |body| {
        body["project"]["lastTestedDate"] = Value::Null;
    });
    let event = one(snapshot(&body, &[]));
    assert_eq!(
        event.dedup_key,
        format!("{PROJECT_ID} 2020-09-25T15:27:53Z issues.found")
    );
    let sign = |body: &str| {
        format!(
            "sha256={}",
            hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes())
        )
    };
    let input = signed(
        "project_snapshot/v0",
        &body,
        &sign(&body),
        SECRET,
        &[],
        &HEADERS[..1],
    );
    assert_eq!(
        one(handle(&input)).dedup_key,
        format!("{PROJECT_ID} 998fe884-18a0-45db-8ae0-e379eea3bc0a issues.found")
    );
    let input = signed("project_snapshot/v0", &body, &sign(&body), SECRET, &[], &[]);
    assert_eq!(
        one(handle(&input)).dedup_key,
        format!("{PROJECT_ID}  issues.found")
    );
}

#[test]
fn takes_other_events_and_versions_without_writing() {
    for kind in [
        "ping/v0",
        "ping/v1",
        "something_else/v0",
        "project_snapshot",
        "",
    ] {
        let output = handle(&delivery(kind, SNAPSHOT, &[]));
        assert_eq!(output.reason, "", "{kind}");
        none(output);
    }
    let output = handle(&delivery("project_snapshot/v1", SNAPSHOT, &[]));
    assert_eq!(
        output.reason,
        "project_snapshot/v1 is not a payload version this hook reads"
    );
    none(output);
}

#[test]
fn ignores_a_body_of_another_shape_and_rejects_one_not_json() {
    let output = snapshot(r#"{"newIssues": {}}"#, &[]);
    assert_eq!(
        output.reason,
        "the body is not a Snyk project_snapshot payload"
    );
    none(output);
    let output = snapshot("{not json", &[]);
    assert!(!output.accept);
    assert_eq!(output.reason, "the body is not JSON");
    // `null`s read as empty: nothing new.
    none(snapshot(
        r#"{"project": null, "newIssues": null, "removedIssues": null}"#,
        &[],
    ));
}

#[test]
fn cuts_a_long_project_name_in_the_subject() {
    let name = "my-org/".repeat(20);
    let body = edit(SNAPSHOT, |body| body["project"]["name"] = json!(name));
    let event = one(snapshot(&body, &[]));
    assert_eq!(
        event.subject,
        subject(&format!("Snyk: 1 new issue in {name}"))
    );
}
