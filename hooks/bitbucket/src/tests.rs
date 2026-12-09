// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are Bitbucket Cloud's own examples from
//! <https://support.atlassian.com/bitbucket-cloud/docs/event-payloads/>
//! (`repo:push`, `repo:commit_status_created`, `repo:commit_status_updated`,
//! `pullrequest:created`, `pullrequest:changes_request_created`,
//! `pullrequest:comment_created`), with their `Account`, `User`,
//! `Repository`, `Project`, `PullRequest` and `Comment` placeholders
//! replaced by the page's samples of those entities. The page has no
//! Account sample of its own (its `repo:deleted` example's `actor` stands
//! in, also for `User`) and no Workspace sample (`{"type": "workspace",
//! "slug": "workspace_slug"}` stands in); trailing commas in the samples
//! and non-breaking spaces were dropped. The signature vector is the one on
//! <https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/>.
//!
//! Since 1.1.0 also `pullrequest:fulfilled`, `pullrequest:rejected`,
//! `pullrequest:approved`, `issue:created`, `issue:updated` and
//! `issue:comment_created`, built the same way from the page's templates:
//! their `Issue` is the page's Issue sample with its `a|b|c` placeholders
//! kept, as the `PullRequest` sample's `state` is. The page shows a push of a
//! branch only: a tag pushed is that example with `new.type` `tag`, as the
//! page's `push.changes` fields describe it.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

const PUSH: &str = include_str!("../fixtures/repo_push.json");
const STATUS_CREATED: &str = include_str!("../fixtures/repo_commit_status_created.json");
const STATUS_UPDATED: &str = include_str!("../fixtures/repo_commit_status_updated.json");
const PR_CREATED: &str = include_str!("../fixtures/pullrequest_created.json");
const CHANGES_REQUESTED: &str =
    include_str!("../fixtures/pullrequest_changes_request_created.json");
const COMMENTED: &str = include_str!("../fixtures/pullrequest_comment_created.json");
const FULFILLED: &str = include_str!("../fixtures/pullrequest_fulfilled.json");
const REJECTED: &str = include_str!("../fixtures/pullrequest_rejected.json");
const APPROVED: &str = include_str!("../fixtures/pullrequest_approved.json");
const ISSUE_CREATED: &str = include_str!("../fixtures/issue_created.json");
const ISSUE_UPDATED: &str = include_str!("../fixtures/issue_updated.json");
const ISSUE_COMMENTED: &str = include_str!("../fixtures/issue_comment_created.json");

const REPO: &str = "workspace_slug/repoitory_slug";
const NOT_SIGNED: &str = "X-Hub-Signature is not sha256= the body's HMAC under the secret";

/// A delivery of `body` with the event key `kind`, signed with [`SECRET`]
/// as Bitbucket signs it, to a registration with the inputs `inputs` too.
fn delivery(kind: &str, body: &str, inputs: &[(&str, Value)]) -> HandleInput {
    let signature = format!(
        "sha256={}",
        hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes())
    );
    signed(kind, body, &signature, SECRET, inputs)
}

/// A delivery carrying `signature` in `X-Hub-Signature`, to a registration
/// whose secret is `secret`.
fn signed(
    kind: &str,
    body: &str,
    signature: &str,
    secret: &str,
    inputs: &[(&str, Value)],
) -> HandleInput {
    let mut all = Map::new();
    all.insert("secret".into(), json!(secret));
    for (name, value) in inputs {
        all.insert((*name).into(), value.clone());
    }
    let mut headers = vec![
        ("x-request-uuid", "6e5c3b4a-0000-4000-8000-000000000001"),
        ("x-hook-uuid", "0e3a2b4c-0000-4000-8000-000000000002"),
        ("x-attempt-number", "1"),
        ("x-hub-signature", signature),
    ];
    if !kind.is_empty() {
        headers.push(("x-event-key", kind));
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

/// `fixture` after `change`.
fn edit(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(fixture).unwrap();
    change(&mut value);
    value.to_string()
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
    assert_eq!(manifest.name, "bitbucket");
    let secret = &manifest.inputs[0];
    assert_eq!(secret.name, "secret");
    assert!(secret.secret && secret.required);
}

#[test]
fn checks_the_signature_as_atlassian_documents_it() {
    // The docs' vector: this secret and body give this header.
    let vector = signed(
        "repo:push",
        "Hello World!",
        "sha256=a4771c39fbe90f317c7824e83ddef3caae9cb3d976c214ace1f2937e133263c9",
        "It's a Secret to Everybody",
        &[],
    );
    // Past the check, the body is not JSON.
    let output = handle(&vector);
    assert!(!output.accept);
    assert_eq!(output.reason, "the body is not JSON");
    // In upper case too: hex is hex.
    let upper = signed(
        "repo:push",
        "Hello World!",
        "sha256=A4771C39FBE90F317C7824E83DDEF3CAAE9CB3D976C214ACE1F2937E133263C9",
        "It's a Secret to Everybody",
        &[],
    );
    assert_eq!(handle(&upper).reason, "the body is not JSON");
}

#[test]
fn rejects_a_request_not_signed_with_the_secret() {
    let good = hmac_sha256_hex(SECRET.as_bytes(), PUSH.as_bytes());
    let cases = [
        // Another secret.
        signed("repo:push", PUSH, &format!("sha256={good}"), "other", &[]),
        // No method, another method, a bad hex.
        signed("repo:push", PUSH, &good, SECRET, &[]),
        signed("repo:push", PUSH, &format!("sha1={good}"), SECRET, &[]),
        signed("repo:push", PUSH, "sha256=zz", SECRET, &[]),
        // No secret: nothing is signed with it.
        signed(
            "repo:push",
            PUSH,
            &format!("sha256={}", hmac_sha256_hex(b"", PUSH.as_bytes())),
            "",
            &[],
        ),
    ];
    for input in cases {
        let output = handle(&input);
        assert!(!output.accept, "{output:?}");
        assert_eq!(output.reason, NOT_SIGNED);
    }
    // No header at all.
    let mut input = delivery("repo:push", PUSH, &[]);
    input.request.headers.remove("x-hub-signature");
    assert_eq!(handle(&input).reason, NOT_SIGNED);
}

#[test]
fn a_body_of_another_shape_is_ignored() {
    for body in [
        r#""text""#,
        r#"{"actor": 5}"#,
        r#"{"push": {"changes": {}}}"#,
    ] {
        let output = handle(&delivery("repo:push", body, &[]));
        assert!(output.accept && output.events.is_empty(), "{output:?}");
        assert_eq!(
            output.reason,
            "the body is not a Bitbucket Cloud event payload"
        );
    }
}

#[test]
fn a_build_that_succeeded() {
    let event = one(handle(&delivery(
        "repo:commit_status_updated",
        STATUS_UPDATED,
        &[],
    )));
    assert_eq!(event.name, "ci.succeeded");
    assert_eq!(
        text(&event),
        "Build `Unit Tests (Python)` succeeded on 9fec847 in workspace_slug/repoitory_slug: All tests passed\nhttps://my-build-tool.com/builds/MY-PROJECT/BUILD-792"
    );
    assert_eq!(
        event.subject,
        "CI succeeded on 9fec847: Unit Tests (Python)"
    );
    assert_eq!(faq(&event, "Which repository?"), REPO);
    assert_eq!(
        faq(&event, "Which commit?"),
        "9fec847784abb10b2fa567ee63b85bd238955d0e"
    );
    assert_eq!(faq(&event, "Which build?"), "mybuildtool");
    assert_eq!(
        event.dedup_key,
        "http://api.bitbucket.org/2.0/repositories/tk/test/commit/9fec847784abb10b2fa567ee63b85bd238955d0e/statuses/build/mybuildtool SUCCESSFUL 2015-11-20T08:01:16.433108+00:00"
    );
}

#[test]
fn a_build_that_failed_when_created_or_updated() {
    for (kind, fixture) in [
        ("repo:commit_status_created", STATUS_CREATED),
        ("repo:commit_status_updated", STATUS_UPDATED),
    ] {
        let body = edit(fixture, |v| {
            v["commit_status"]["state"] = json!("FAILED");
            v["commit_status"]["description"] = json!(null);
        });
        let event = one(handle(&delivery(kind, &body, &[])));
        assert_eq!(event.name, "ci.failed");
        assert!(
            text(&event).starts_with(
                "Build `Unit Tests (Python)` failed on 9fec847 in workspace_slug/repoitory_slug\nhttps://my-build-tool.com/builds/MY-PROJECT/BUILD-"
            ),
            "{}",
            text(&event)
        );
    }
}

#[test]
fn a_build_in_progress_or_without_a_status_fires_nothing() {
    none(handle(&delivery(
        "repo:commit_status_created",
        STATUS_CREATED,
        &[],
    )));
    let body = edit(STATUS_UPDATED, |v| v["commit_status"] = json!(null));
    none(handle(&delivery("repo:commit_status_updated", &body, &[])));
}

#[test]
fn builds_are_not_narrowed_by_branch_or_author() {
    let inputs = [
        ("branches", json!(["main"])),
        ("authors", json!(["nobody"])),
    ];
    let event = one(handle(&delivery(
        "repo:commit_status_updated",
        STATUS_UPDATED,
        &inputs,
    )));
    assert_eq!(event.name, "ci.succeeded");
}

#[test]
fn repositories_narrow_every_event_ignoring_case() {
    let take = [("repositories", json!(["Workspace_Slug/*"]))];
    one(handle(&delivery(
        "repo:commit_status_updated",
        STATUS_UPDATED,
        &take,
    )));
    one(handle(&delivery("pullrequest:created", PR_CREATED, &take)));
    let skip = [("repositories", json!(["other/*", "workspace_slug"]))];
    none(handle(&delivery(
        "repo:commit_status_updated",
        STATUS_UPDATED,
        &skip,
    )));
    none(handle(&delivery("repo:push", PUSH, &skip)));
}

#[test]
fn a_pull_request_opened() {
    let event = one(handle(&delivery("pullrequest:created", PR_CREATED, &[])));
    assert_eq!(event.name, "pr.opened");
    assert_eq!(
        text(&event),
        "Pull request #1 opened by User Name in workspace_slug/repoitory_slug: Title of pull request\n`branch2` → `main`\nReviewers: User Name\nhttps://api.bitbucket.org/pullrequest_id"
    );
    assert_eq!(event.subject, "BB P#1: Title of pull request");
    assert_eq!(
        faq(&event, "Which pull request?"),
        "https://api.bitbucket.org/pullrequest_id"
    );
    assert_eq!(faq(&event, "Which branch does it target?"), "main");
    assert_eq!(
        event.dedup_key,
        "pullrequest:created workspace_slug/repoitory_slug#1 opened"
    );
}

#[test]
fn a_pull_request_opened_without_reviewers() {
    let body = edit(PR_CREATED, |v| {
        v["pullrequest"]["reviewers"] = json!([]);
        v["pullrequest"]["author"]["display_name"] = json!(null);
    });
    let event = one(handle(&delivery("pullrequest:created", &body, &[])));
    assert_eq!(
        text(&event),
        "Pull request #1 opened by user_name in workspace_slug/repoitory_slug: Title of pull request\n`branch2` → `main`\nhttps://api.bitbucket.org/pullrequest_id"
    );
}

#[test]
fn pull_requests_are_narrowed_by_target_branch_and_author() {
    for (kind, fixture) in [
        ("pullrequest:created", PR_CREATED),
        ("pullrequest:changes_request_created", CHANGES_REQUESTED),
        ("pullrequest:comment_created", COMMENTED),
        ("pullrequest:fulfilled", FULFILLED),
        ("pullrequest:rejected", REJECTED),
        ("pullrequest:approved", APPROVED),
    ] {
        let take = [
            ("branches", json!(["release/*", "ma*"])),
            ("authors", json!(["someone", "USER_NAME"])),
        ];
        one(handle(&delivery(kind, fixture, &take)));
        none(handle(&delivery(
            kind,
            fixture,
            &[("branches", json!(["branch2"]))],
        )));
        none(handle(&delivery(
            kind,
            fixture,
            &[("authors", json!(["someone"]))],
        )));
    }
}

#[test]
fn changes_requested_on_a_pull_request() {
    let event = one(handle(&delivery(
        "pullrequest:changes_request_created",
        CHANGES_REQUESTED,
        &[],
    )));
    assert_eq!(event.name, "pr.changes_requested");
    assert_eq!(
        text(&event),
        "Changes requested by User Name on pull request #1 by User Name in workspace_slug/repoitory_slug: Title of pull request\n`branch2` → `main`\nhttps://api.bitbucket.org/pullrequest_id"
    );
    assert_eq!(
        event.dedup_key,
        "pullrequest:changes_request_created workspace_slug/repoitory_slug#1 0000 2015-04-06T16:34:59.195330+00:00"
    );
}

#[test]
fn a_comment_on_a_pull_request() {
    let event = one(handle(&delivery(
        "pullrequest:comment_created",
        COMMENTED,
        &[],
    )));
    assert_eq!(event.name, "pr.commented");
    assert_eq!(
        text(&event),
        "User Name commented on pull request #1 by User Name in workspace_slug/repoitory_slug: Title of pull request\n`branch2` → `main`\nOn `path/to/file` line 10\n> Comment text\nhttps://api.bitbucket.org/comment_id\nhttps://api.bitbucket.org/pullrequest_id"
    );
    assert_eq!(
        event.dedup_key,
        "pullrequest:comment_created workspace_slug/repoitory_slug#1 17"
    );
}

#[test]
fn a_comment_off_the_new_lines_or_not_inline() {
    let body = edit(COMMENTED, |v| {
        v["comment"]["inline"]["to"] = json!(null);
        v["comment"]["content"]["raw"] = json!("first\nsecond");
    });
    let event = one(handle(&delivery("pullrequest:comment_created", &body, &[])));
    assert!(
        text(&event).contains("\nOn `path/to/file`\n> first\n> second\n"),
        "{}",
        text(&event)
    );
    let body = edit(COMMENTED, |v| v["comment"]["inline"] = json!(null));
    let event = one(handle(&delivery("pullrequest:comment_created", &body, &[])));
    assert!(
        text(&event).contains("`main`\n> Comment text\n"),
        "{}",
        text(&event)
    );
}

#[test]
fn pull_request_events_missing_their_parts_fire_nothing() {
    let body = edit(PR_CREATED, |v| v["pullrequest"] = json!(null));
    none(handle(&delivery("pullrequest:created", &body, &[])));
    none(handle(&delivery(
        "pullrequest:changes_request_created",
        PR_CREATED,
        &[],
    )));
    none(handle(&delivery(
        "pullrequest:comment_created",
        PR_CREATED,
        &[],
    )));
    none(handle(&delivery("pullrequest:approved", PR_CREATED, &[])));
    let body = edit(FULFILLED, |v| v["pullrequest"] = json!(null));
    none(handle(&delivery("pullrequest:fulfilled", &body, &[])));
}

#[test]
fn a_push() {
    let event = one(handle(&delivery("repo:push", PUSH, &[])));
    assert_eq!(event.name, "push");
    assert_eq!(
        text(&event),
        "User Name pushed to `name-of-branch` in workspace_slug/repoitory_slug\nhttps://bitbucket.org/user_name/repo_name/branches/compare/c4b2b7914156a878aa7c9da452a09fb50c2091f2..b99ea6dad8f416e57c5ca78c1ccef590600d841b\n- 03f4a72 commit message"
    );
    assert_eq!(
        event.subject,
        "Push to name-of-branch in workspace_slug/repoitory_slug"
    );
    assert_eq!(faq(&event, "Which branch?"), "name-of-branch");
    assert_eq!(
        faq(&event, "Which commit is the newest?"),
        "709d658dc5b6d6afcd46049c2f332ee3f515a67d"
    );
    assert_eq!(
        event.dedup_key,
        "repo:push workspace_slug/repoitory_slug name-of-branch 1e65c05c1d5171631d92438a13901ca7dae9618c..709d658dc5b6d6afcd46049c2f332ee3f515a67d"
    );
}

#[test]
fn a_forced_push_of_more_commits_to_a_new_branch() {
    let body = edit(PUSH, |v| {
        let change = &mut v["push"]["changes"][0];
        change["forced"] = json!(true);
        change["truncated"] = json!(true);
        change["old"] = json!(null);
        change["commits"][0]["hash"] = json!("03f4");
    });
    let event = one(handle(&delivery("repo:push", &body, &[])));
    assert_eq!(
        text(&event),
        "User Name pushed to `name-of-branch` (forced) in workspace_slug/repoitory_slug\nhttps://bitbucket.org/user_name/repo_name/branches/compare/c4b2b7914156a878aa7c9da452a09fb50c2091f2..b99ea6dad8f416e57c5ca78c1ccef590600d841b\n- 03f4 commit message\n- … older commits"
    );
    assert_eq!(
        event.dedup_key,
        "repo:push workspace_slug/repoitory_slug name-of-branch ..709d658dc5b6d6afcd46049c2f332ee3f515a67d"
    );
}

#[test]
fn deleted_branches_tags_and_empty_pushes_fire_nothing() {
    let changes = [
        |c: &mut Value| c["new"] = json!(null),
        |c: &mut Value| c["new"]["type"] = json!("tag"),
        |c: &mut Value| c["commits"] = json!([]),
    ];
    for change in changes {
        let body = edit(PUSH, |v| change(&mut v["push"]["changes"][0]));
        none(handle(&delivery("repo:push", &body, &[])));
    }
}

#[test]
fn pushes_are_narrowed_by_branch_and_pusher() {
    let take = [
        ("branches", json!(["name-of-*"])),
        ("authors", json!(["User_Name"])),
    ];
    one(handle(&delivery("repo:push", PUSH, &take)));
    none(handle(&delivery(
        "repo:push",
        PUSH,
        &[("branches", json!(["main"]))],
    )));
    none(handle(&delivery(
        "repo:push",
        PUSH,
        &[("authors", json!(["other"]))],
    )));
}

#[test]
fn a_push_to_many_branches_fires_at_most_32_events() {
    let body = edit(PUSH, |v| {
        let change = v["push"]["changes"][0].clone();
        let changes: Vec<Value> = (0..40)
            .map(|n| {
                let mut change = change.clone();
                change["new"]["name"] = json!(format!("branch-{n}"));
                change
            })
            .collect();
        v["push"]["changes"] = json!(changes);
    });
    let events = events(handle(&delivery("repo:push", &body, &[])));
    assert_eq!(events.len(), MAX_EVENTS);
    assert_eq!(faq(&events[31], "Which branch?"), "branch-31");
}

#[test]
fn other_event_keys_fire_nothing() {
    for kind in [
        "pullrequest:unapproved",
        "pullrequest:changes_request_removed",
        "pullrequest:updated",
        "repo:fork",
        "",
    ] {
        none(handle(&delivery(kind, PR_CREATED, &[])));
    }
}

// The events added in 1.1.0.

const PR_LINK: &str = "https://api.bitbucket.org/pullrequest_id";

#[test]
fn a_pull_request_merged_or_declined() {
    let event = one(handle(&delivery("pullrequest:fulfilled", FULFILLED, &[])));
    assert_eq!(event.name, "pr.merged");
    assert_eq!(
        text(&event),
        format!(
            "Pull request #1 by User Name merged by User Name in {REPO}: Title of pull request\n`branch2` → `main`\n{PR_LINK}"
        )
    );
    assert_eq!(event.subject, "BB P#1: Title of pull request");
    assert_eq!(event.dedup_key, format!("pullrequest:fulfilled {REPO}#1"));

    let event = one(handle(&delivery("pullrequest:rejected", REJECTED, &[])));
    assert_eq!(event.name, "pr.closed");
    assert_eq!(
        text(&event),
        format!(
            "Pull request #1 by User Name declined by User Name in {REPO}: Title of pull request\n`branch2` → `main`\n> reason for declining the PR (if applicable)\n{PR_LINK}"
        )
    );
    assert_eq!(event.dedup_key, format!("pullrequest:rejected {REPO}#1"));
    let body = edit(REJECTED, |v| v["pullrequest"]["reason"] = json!(""));
    let event = one(handle(&delivery("pullrequest:rejected", &body, &[])));
    assert!(text(&event).contains("`main`\nhttps"), "{}", text(&event));
}

#[test]
fn a_pull_request_approved() {
    let event = one(handle(&delivery("pullrequest:approved", APPROVED, &[])));
    assert_eq!(event.name, "pr.approved");
    assert_eq!(
        text(&event),
        format!(
            "User Name approved pull request #1 by User Name in {REPO}: Title of pull request\n`branch2` → `main`\n{PR_LINK}"
        )
    );
    assert_eq!(
        event.dedup_key,
        format!("pullrequest:approved {REPO}#1 0000 2015-04-06T16:34:59.195330+00:00")
    );
    let body = edit(APPROVED, |v| v["approval"] = json!(null));
    none(handle(&delivery("pullrequest:approved", &body, &[])));
}

#[test]
fn a_long_comment_is_cut() {
    let long = "x".repeat(MAX_QUOTE + 1);
    let body = edit(COMMENTED, |v| v["comment"]["content"]["raw"] = json!(long));
    let event = one(handle(&delivery("pullrequest:comment_created", &body, &[])));
    let cut = format!("\n> {}…\n", "x".repeat(MAX_QUOTE));
    assert!(text(&event).contains(&cut), "{}", text(&event));
    assert_eq!(quote("  a\n b \n"), "\n> a\n>  b");
    assert_eq!(quote(""), "");
}

#[test]
fn an_issue_created() {
    let event = one(handle(&delivery("issue:created", ISSUE_CREATED, &[])));
    assert_eq!(event.name, "issue.opened");
    assert_eq!(
        text(&event),
        format!(
            "Issue #1 created by User Name in {REPO}: Issue title\nhttps://api.bitbucket.org/issue_id"
        )
    );
    assert_eq!(event.subject, "BB I#1: Issue title");
    assert_eq!(
        faq(&event, "Which issue?"),
        "https://api.bitbucket.org/issue_id"
    );
    assert_eq!(event.dedup_key, format!("issue:created {REPO}#1"));
    // Issues name no branch and no pull request author: those pass.
    let filters = [
        ("branches", json!(["release/*"])),
        ("authors", json!(["someone"])),
    ];
    one(handle(&delivery("issue:created", ISSUE_CREATED, &filters)));
    none(handle(&delivery(
        "issue:created",
        ISSUE_CREATED,
        &[("repositories", json!(["other/*"]))],
    )));
    let body = edit(ISSUE_CREATED, |v| v["issue"] = json!(null));
    none(handle(&delivery("issue:created", &body, &[])));
}

#[test]
fn an_issue_closed_or_reopened() {
    // The page's own example: open → on hold, both open.
    none(handle(&delivery("issue:updated", ISSUE_UPDATED, &[])));
    let status = |old: &str, new: &str| {
        edit(ISSUE_UPDATED, |v| {
            v["changes"]["status"] = json!({"old": old, "new": new});
        })
    };
    for closed in ["resolved", "duplicate", "invalid", "wontfix", "closed"] {
        let event = one(handle(&delivery(
            "issue:updated",
            &status("open", closed),
            &[],
        )));
        assert_eq!(event.name, "issue.closed");
        assert_eq!(
            text(&event),
            format!(
                "Issue #1 open → {closed} by User Name in {REPO}: Issue title\nhttps://api.bitbucket.org/issue_id"
            )
        );
        assert_eq!(
            event.dedup_key,
            format!("issue:updated {REPO}#1 {closed} 17")
        );
    }
    for open in ["submitted", "new", "open", "on hold"] {
        let event = one(handle(&delivery(
            "issue:updated",
            &status("resolved", open),
            &[],
        )));
        assert_eq!(event.name, "issue.reopened");
    }
    none(handle(&delivery(
        "issue:updated",
        &status("resolved", "closed"),
        &[],
    )));
    // No comment with the update: its key still holds.
    let body = edit(&status("new", "closed"), |v| v["comment"] = json!(null));
    let event = one(handle(&delivery("issue:updated", &body, &[])));
    assert_eq!(event.dedup_key, format!("issue:updated {REPO}#1 closed 0"));
    // Another field changed.
    let body = edit(ISSUE_UPDATED, |v| {
        v["changes"] = json!({"priority": {"old": "minor", "new": "major"}});
    });
    none(handle(&delivery("issue:updated", &body, &[])));
}

#[test]
fn a_comment_on_an_issue() {
    let event = one(handle(&delivery(
        "issue:comment_created",
        ISSUE_COMMENTED,
        &[],
    )));
    assert_eq!(event.name, "comment.created");
    assert_eq!(
        text(&event),
        format!(
            "User Name commented on issue #1 in {REPO}: Issue title\n> Comment text\nhttps://api.bitbucket.org/comment_id\nhttps://api.bitbucket.org/issue_id"
        )
    );
    assert_eq!(
        event.dedup_key,
        format!("issue:comment_created {REPO}#1 17")
    );
    let body = edit(ISSUE_COMMENTED, |v| v["comment"] = json!(null));
    none(handle(&delivery("issue:comment_created", &body, &[])));
}

#[test]
fn a_tag_pushed() {
    let tag = edit(PUSH, |v| {
        let change = &mut v["push"]["changes"][0];
        change["new"]["type"] = json!("tag");
        change["new"]["name"] = json!("v1.0");
        change["old"] = json!(null);
    });
    let event = one(handle(&delivery("repo:push", &tag, &[])));
    assert_eq!(event.name, "tag.created");
    assert_eq!(
        text(&event),
        format!(
            "Tag `v1.0` pushed by User Name in {REPO} @ 709d658: new commit message\nhttps://bitbucket.org/user_name/repo_name/branches/compare/c4b2b7914156a878aa7c9da452a09fb50c2091f2..b99ea6dad8f416e57c5ca78c1ccef590600d841b"
        )
    );
    assert_eq!(event.subject, format!("Bitbucket tag v1.0 in {REPO}"));
    assert_eq!(
        event.dedup_key,
        format!("repo:push {REPO} tag v1.0 709d658dc5b6d6afcd46049c2f332ee3f515a67d")
    );
    // A tag names no branch; its pusher is watched.
    one(handle(&delivery(
        "repo:push",
        &tag,
        &[("branches", json!(["main"]))],
    )));
    one(handle(&delivery(
        "repo:push",
        &tag,
        &[("authors", json!(["USER_NAME"]))],
    )));
    none(handle(&delivery(
        "repo:push",
        &tag,
        &[("authors", json!(["someone"]))],
    )));
}

#[test]
fn an_unmapped_event_writes_nothing() {
    // Signed and of the documented shape, but no event the hook reads.
    for (kind, body) in [
        ("repo:updated", PUSH),
        ("repo:commit_comment_created", COMMENTED),
        ("pullrequest:comment_deleted", COMMENTED),
        ("pullrequest:unapproved", APPROVED),
        ("issue:deleted", ISSUE_CREATED),
    ] {
        none(handle(&delivery(kind, body, &[])));
    }
}
