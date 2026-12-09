// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! `comment.create.json` is Linear's own example from
//! <https://linear.app/developers/webhooks.md#data-change-events-payload>, as
//! it is: a comment created, whose `data` names its issue by `issueId` only.
//! The docs give no example of an issue, so `issue.create.json` and
//! `issue.update.json` are that example's envelope (actor, organization,
//! webhook, `webhookTimestamp`) around an issue filled in from the
//! documented `IssueWebhookPayload` type, every field the hook reads set; the
//! update moves it to In Progress, assigns it and adds the label `agent`, and
//! its `updatedFrom` holds the previous values of those properties.
//!
//! The fixtures of the other events are built the same way, from the
//! documented types: `issue.update.priority.json` (High to Urgent:
//! `priority`, `priorityLabel`), `issue.update.cycle.json` (added to a
//! `CycleChildWebhookPayload`: `cycleId`, `cycle`), `issue.remove.json` (the
//! update's issue removed), `issue_sla.high_risk.json` and
//! `issue_sla.breached.json` (an `IssueSlaWebhookPayload`: the docs' "Issue
//! SLA" actions `highRisk` and `breached`, the issue as `issueData` with its
//! `sla*` fields, type `IssueSLA` as the SDK's webhook client names it),
//! `comment.update.json` (the docs' comment example edited: `body`,
//! `editedAt`, and the old `body` in `updatedFrom`) and
//! `project_update.create.json` (a `ProjectUpdateWebhookPayload` with
//! health `atRisk`, one of `ProjectUpdateHealthType`'s values).

use mesher_hook_sdk::{Faq, MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

/// The docs' example `webhookTimestamp` (1676056940508), 0.492 s later.
const NOW: &str = "2023-02-10T19:22:21Z";

const COMMENT: &str = include_str!("../fixtures/comment.create.json");
const CREATED: &str = include_str!("../fixtures/issue.create.json");
const UPDATED: &str = include_str!("../fixtures/issue.update.json");
const PRIORITY: &str = include_str!("../fixtures/issue.update.priority.json");
const CYCLE: &str = include_str!("../fixtures/issue.update.cycle.json");
const REMOVED: &str = include_str!("../fixtures/issue.remove.json");
const SLA_HIGH_RISK: &str = include_str!("../fixtures/issue_sla.high_risk.json");
const SLA_BREACHED: &str = include_str!("../fixtures/issue_sla.breached.json");
const COMMENT_EDITED: &str = include_str!("../fixtures/comment.update.json");
const PROJECT_UPDATE: &str = include_str!("../fixtures/project_update.create.json");

const ISSUE_ID: &str = "539068e2-ae88-4d09-bd75-22eb4a59612f";
const ISSUE_URL: &str = "https://linear.app/company/issue/LIN-1778/foo-bar";
const COMMENT_URL: &str =
    "https://linear.app/issue/LIN-1778/foo-bar#comment-77217de3-fb52-4dad-bb9a-b356beb93de8";
const ORBIT: &str = "b5ea5f1f-8adc-4f52-b4bd-ab4e84cf51ba";
const ADA: &str = "aacdca22-6266-4c0a-ab3c-8fa70a26765c";

const NOT_SIGNED: &str = "Linear-Signature is not the HMAC-SHA256 of the body under the secret";

/// A delivery of `body`, signed, at [`NOW`], to a registration with `inputs`
/// besides its secret.
fn delivery(body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let body = body.as_ref();
    let mut all = Map::new();
    all.insert("secret".into(), json!(SECRET));
    if let Some(inputs) = inputs.as_object() {
        all.extend(inputs.clone());
    }
    let headers = [
        ("content-type", "application/json; charset=utf-8".to_owned()),
        (
            "linear-delivery",
            "234d1a4e-b617-4388-90fe-adc3633d6b72".to_owned(),
        ),
        ("linear-event", "Issue".to_owned()),
        ("linear-signature", hmac_sha256_hex(SECRET.as_bytes(), body)),
        ("linear-timestamp", "1676056940508".to_owned()),
    ];
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), vec![value]))
                .collect(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: NOW.into(),
    }
}

fn plain(body: impl AsRef<[u8]>) -> HandleInput {
    delivery(body, &json!({}))
}

fn with_signature(mut input: HandleInput, signature: &str) -> HandleInput {
    input
        .request
        .headers
        .insert("linear-signature".into(), vec![signature.into()]);
    input
}

/// `fixture` with `change` made to it.
fn edited(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(fixture).unwrap();
    change(&mut body);
    body.to_string()
}

/// The events of an accepted request, each of which the manifest declares.
fn all(output: Output) -> Vec<EventOut> {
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

fn one(output: Output) -> EventOut {
    let [event] = <[EventOut; 1]>::try_from(all(output)).unwrap();
    event
}

fn names(output: Output) -> Vec<String> {
    all(output).into_iter().map(|e| e.name).collect()
}

fn none(output: &Output) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, "");
}

fn ignored(output: &Output, reason: &str) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, reason);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

fn faqs(pairs: &[(&str, &str)]) -> Vec<Faq> {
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
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert_eq!(
        icon,
        json!(svg_icon(include_str!("../icon.svg"))),
        "the icon is icon.svg"
    );
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "linear", "version": "1.1.1", "icon": null,
            "description": "Issues created, assigned, moved, reprioritized, added to a cycle, labeled and deleted, SLAs at risk or breached, comments on issues and project updates. Checks Linear-Signature.",
            "inputs": [
                {"name": "secret", "label": "Signing secret of the Linear webhook", "type": "string", "secret": true, "fromProvider": true, "required": true},
                {"name": "teams", "label": "Team keys, such as ENG (empty is every team; project updates are not narrowed)", "placeholder": "ENG, OPS", "type": "array", "items": "string"},
                {"name": "assignees", "label": "Assignees: Linear user ids or emails; an issue event's issue must be assigned to one (empty is any issue; comments and project updates are not narrowed)", "placeholder": "agent@example.com", "type": "array", "items": "string"},
                {"name": "labels", "label": "Labels; an issue event's issue must have one, a labeled event must add one (empty is any issue; comments and project updates are not narrowed)", "placeholder": "agent, bug", "type": "array", "items": "string"},
                {"name": "commentKeywords", "label": "Comment keywords; a comment added or edited must contain one (empty is any comment)", "placeholder": "/agent", "type": "array", "items": "string"},
                {"name": "ignore", "label": "Ignore: Linear user ids or emails whose own changes and comments never fire, such as the agent's", "placeholder": "agent@example.com", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "issue.created", "description": "An issue was created"},
                {"name": "issue.assigned", "description": "An issue was assigned to someone"},
                {"name": "issue.status_changed", "description": "An issue moved to another status, such as In Progress or Done"},
                {"name": "issue.labeled", "description": "An issue was given a label"},
                {"name": "issue.priority_changed", "description": "An issue was given another priority, such as Urgent"},
                {"name": "issue.cycle_changed", "description": "An issue was added to a cycle, or moved to another"},
                {"name": "issue.deleted", "description": "An issue was deleted"},
                {"name": "issue.sla_high_risk", "description": "An issue's SLA is at high risk of being breached"},
                {"name": "issue.sla_breached", "description": "An issue's SLA was breached"},
                {"name": "comment.created", "description": "A comment was added to an issue"},
                {"name": "comment.updated", "description": "A comment on an issue was edited"},
                {"name": "project_update.created", "description": "A project update was posted, with the project's health"},
            ],
        })
    );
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

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

// The docs give no signature to test against; this one is from
// `openssl dgst -sha256 -hmac s3cret comment.create.json`.
#[test]
fn signs_the_raw_body() {
    let signature = "d04261abb0bbd5783cbf781a8135e14177425f48a2f527cd60a106cc6fd7da62";
    assert_eq!(
        hmac_sha256_hex(SECRET.as_bytes(), COMMENT.as_bytes()),
        signature
    );
    one(handle(&with_signature(plain(COMMENT), signature)));
    // In any case, and with the spaces a proxy may leave around it.
    let upper = format!(" {} ", signature.to_uppercase());
    one(handle(&with_signature(plain(COMMENT), &upper)));
}

#[test]
fn the_signature_header_is_checked() {
    for signature in [
        "",
        "d04261abb0bbd5783cbf781a8135e14177425f48a2f527cd60a106cc6fd7da6",
        "d04261abb0bbd5783cbf781a8135e14177425f48a2f527cd60a106cc6fd7da63",
        "sha256=d04261abb0bbd5783cbf781a8135e14177425f48a2f527cd60a106cc6fd7da62",
    ] {
        rejected(
            &handle(&with_signature(plain(COMMENT), signature)),
            NOT_SIGNED,
        );
    }
    // Signed with another secret.
    let other = hmac_sha256_hex(b"other", COMMENT.as_bytes());
    rejected(&handle(&with_signature(plain(COMMENT), &other)), NOT_SIGNED);
    // A body changed after signing.
    let mut input = plain(COMMENT);
    input.request.body.push(b' ');
    rejected(&handle(&input), NOT_SIGNED);
    let mut input = plain(COMMENT);
    input.request.headers.remove("linear-signature");
    rejected(&handle(&input), "Linear-Signature is missing");
}

#[test]
fn the_secret_is_needed() {
    for secret in [json!(""), json!(null), json!(7)] {
        let mut input = plain(COMMENT);
        input.inputs.insert("secret".into(), secret);
        rejected(&handle(&input), "no secret is set");
    }
}

#[test]
fn the_signed_timestamp_is_within_a_minute() {
    for now in ["2023-02-10T19:23:20.508Z", "2023-02-10T19:21:20.508Z"] {
        let mut input = plain(COMMENT);
        input.now = now.into();
        one(handle(&input));
    }
    for now in ["2023-02-10T19:23:20.509Z", "2023-02-10T19:21:20Z"] {
        let mut input = plain(COMMENT);
        input.now = now.into();
        rejected(
            &handle(&input),
            "webhookTimestamp is more than a minute from now",
        );
    }
    let mut input = plain(COMMENT);
    input.now = String::new();
    rejected(
        &handle(&input),
        "the host gave no time to check webhookTimestamp",
    );
    // The Linear-Timestamp header is not signed: only the body's counts.
    let body = edited(COMMENT, |b| b["webhookTimestamp"] = json!(null));
    rejected(&handle(&plain(body)), "the body has no webhookTimestamp");
    let body = edited(COMMENT, |b| b["webhookTimestamp"] = json!("1676056940508"));
    ignored(
        &handle(&plain(body)),
        "the body is not a Linear webhook event",
    );
    let body = edited(COMMENT, |b| {
        b.as_object_mut().unwrap().remove("webhookTimestamp");
    });
    rejected(&handle(&plain(body)), "the body has no webhookTimestamp");
}

#[test]
fn a_body_that_is_no_event_writes_nothing() {
    rejected(&handle(&plain("{")), "the body is not JSON");
    // An array reads as an envelope with nothing in it.
    rejected(&handle(&plain("[]")), "the body has no webhookTimestamp");
    for body in ["\"x\"", r#"{"action": 1}"#, r#"{"actor": 1}"#] {
        ignored(
            &handle(&plain(body)),
            "the body is not a Linear webhook event",
        );
    }
    let body = edited(CREATED, |b| b["data"] = json!("x"));
    ignored(
        &handle(&plain(body)),
        "the data of the Issue webhook is not a Linear issue",
    );
    let body = edited(COMMENT, |b| b["data"]["body"] = json!(1));
    ignored(
        &handle(&plain(body)),
        "the data of the Comment webhook is not a Linear comment",
    );
    let body = edited(SLA_BREACHED, |b| b["issueData"] = json!(1));
    ignored(
        &handle(&plain(body)),
        "the issueData of the IssueSLA webhook is not a Linear issue",
    );
    let body = edited(PROJECT_UPDATE, |b| b["data"]["health"] = json!(1));
    ignored(
        &handle(&plain(body)),
        "the data of the ProjectUpdate webhook is not a Linear project update",
    );
}

#[test]
fn unmapped_events_write_nothing() {
    for (kind, action) in [
        ("Issue", "archive"),
        ("Comment", "update"),
        ("Comment", "remove"),
        ("Project", "create"),
        ("ProjectUpdate", "update"),
        ("Cycle", "update"),
        ("IssueLabel", "create"),
        ("Reaction", "create"),
        ("IssueSLA", "set"),
        ("OAuthApp", "revoked"),
    ] {
        let body = edited(CREATED, |b| {
            b["type"] = json!(kind);
            b["action"] = json!(action);
        });
        none(&handle(&plain(body)));
    }
    // An update that changes none of what the hook watches.
    let body = edited(UPDATED, |b| {
        b["updatedFrom"] = json!({"updatedAt": "2023-02-10T19:22:20.000Z", "title": "Foo"});
    });
    none(&handle(&plain(body)));
    // Unassigned, or labels taken away.
    let body = edited(CREATED, |b| {
        b["action"] = json!("update");
        b["updatedFrom"] =
            json!({"assigneeId": ADA, "labelIds": ["f2b1c4a5-3e8d-4c7b-9a6f-1d2e3c4b5a69", "x"]});
    });
    none(&handle(&plain(body)));
    // A comment on a project update rather than an issue.
    let body = edited(COMMENT, |b| b["data"]["issueId"] = json!(null));
    none(&handle(&plain(body)));
}

#[test]
fn an_issue_created() {
    let event = one(handle(&plain(CREATED)));
    assert_eq!(event.name, "issue.created");
    assert_eq!(event.subject, "Linear LIN-1778 created: Foo bar");
    assert_eq!(
        text(&event),
        "Linear issue LIN-1778 created: Foo bar\n\
         Team: Linear (LIN)\n\
         Status: Todo (unstarted)\n\
         Priority: High\n\
         Labels: Bug\n\
         Created by: Linear Orbit\n\
         https://linear.app/company/issue/LIN-1778/foo-bar\n\
         \n\
         The export times out for workspaces with more than 10k issues."
    );
    assert_eq!(event.dedup_key, format!("issue/{ISSUE_ID}/created"));
    assert_eq!(
        event.faq,
        faqs(&[
            ("Which issue?", ISSUE_URL),
            ("What is the issue id?", "LIN-1778"),
            ("What is its status?", "Todo"),
            ("Who made the change?", "Linear Orbit"),
        ])
    );
}

#[test]
fn an_update_writes_each_change() {
    let events = all(handle(&plain(UPDATED)));
    let key = |name: &str| format!("issue/{ISSUE_ID}/2023-02-10T19:22:20.400Z/{name}");
    let [assigned, moved, labeled] = <[EventOut; 3]>::try_from(events).unwrap();

    assert_eq!(assigned.name, "issue.assigned");
    assert_eq!(
        assigned.subject,
        "Linear LIN-1778 assigned to Ada Lovelace: Foo bar"
    );
    assert_eq!(
        text(&assigned),
        "Linear issue LIN-1778 assigned to Ada Lovelace: Foo bar\n\
         Team: Linear (LIN)\n\
         Status: In Progress (started)\n\
         Priority: High\n\
         Assignee: Ada Lovelace\n\
         Labels: Bug, agent\n\
         Changed by: Linear Orbit\n\
         https://linear.app/company/issue/LIN-1778/foo-bar\n\
         \n\
         The export times out for workspaces with more than 10k issues."
    );
    assert_eq!(assigned.dedup_key, key("issue.assigned"));
    assert_eq!(
        assigned.faq,
        faqs(&[
            ("Which issue?", ISSUE_URL),
            ("What is the issue id?", "LIN-1778"),
            ("What is its status?", "In Progress"),
            ("Who is it assigned to?", "Ada Lovelace"),
            ("Who made the change?", "Linear Orbit"),
        ])
    );

    assert_eq!(moved.name, "issue.status_changed");
    assert_eq!(
        moved.subject,
        "Linear LIN-1778 moved to In Progress: Foo bar"
    );
    assert!(text(&moved).starts_with("Linear issue LIN-1778 moved to In Progress: Foo bar\n"));
    assert_eq!(moved.dedup_key, key("issue.status_changed"));

    assert_eq!(labeled.name, "issue.labeled");
    assert_eq!(labeled.subject, "Linear LIN-1778 labeled agent: Foo bar");
    assert!(
        text(&labeled).contains("\nLabels: Bug, agent\nAdded labels: agent\nChanged by: "),
        "{}",
        text(&labeled)
    );
    assert_eq!(labeled.dedup_key, key("issue.labeled"));
}

#[test]
fn labels_count_as_added_when_none_were_there() {
    for before in [json!([]), json!(null), json!("x")] {
        let body = edited(UPDATED, |b| {
            b["updatedFrom"] = json!({"labelIds": before});
        });
        let event = one(handle(&plain(body)));
        assert_eq!(event.subject, "Linear LIN-1778 labeled Bug, agent: Foo bar");
    }
}

#[test]
fn teams_narrow_issues_and_comments() {
    let teams = json!({"teams": ["lin"]});
    one(handle(&delivery(CREATED, &teams)));
    none(&handle(&delivery(CREATED, &json!({"teams": ["ENG"]}))));
    let body = edited(CREATED, |b| b["data"]["team"] = json!(null));
    none(&handle(&delivery(body, &teams)));

    // The docs' comment names no team, so a registration for some teams
    // cannot tell it is one of theirs.
    none(&handle(&delivery(COMMENT, &teams)));
    let body = edited(COMMENT, |b| {
        b["data"]["issue"] = json!({"identifier": "LIN-1778", "title": "Foo bar", "url": ISSUE_URL, "team": {"key": "LIN"}});
    });
    one(handle(&delivery(&body, &teams)));
    none(&handle(&delivery(&body, &json!({"teams": ["ENG"]}))));
}

#[test]
fn assignees_narrow_issues() {
    for assignee in [ADA, "ADA@example.com"] {
        let inputs = json!({"assignees": [assignee]});
        assert_eq!(all(handle(&delivery(UPDATED, &inputs))).len(), 3);
    }
    none(&handle(&delivery(UPDATED, &json!({"assignees": [ORBIT]}))));
    // Unassigned: no assignee matches, not even an empty one.
    none(&handle(&delivery(
        CREATED,
        &json!({"assignees": [ADA, ""]}),
    )));
    // Comments carry no assignee.
    one(handle(&delivery(COMMENT, &json!({"assignees": [ORBIT]}))));
}

#[test]
fn labels_narrow_issues() {
    one(handle(&delivery(CREATED, &json!({"labels": ["bug"]}))));
    none(&handle(&delivery(CREATED, &json!({"labels": ["agent"]}))));
    // The issue has `agent` now: every change; `labeled` only adds it.
    assert_eq!(
        names(handle(&delivery(UPDATED, &json!({"labels": ["agent"]})))),
        ["issue.assigned", "issue.status_changed", "issue.labeled"]
    );
    // It had `Bug` before: `labeled` must add one of the labels.
    assert_eq!(
        names(handle(&delivery(UPDATED, &json!({"labels": ["Bug"]})))),
        ["issue.assigned", "issue.status_changed"]
    );
    none(&handle(&delivery(UPDATED, &json!({"labels": ["docs"]}))));
    one(handle(&delivery(COMMENT, &json!({"labels": ["docs"]}))));
}

#[test]
fn ignored_users_never_fire() {
    for user in [ORBIT, "Orbit@Linear.app"] {
        let inputs = json!({"ignore": [user]});
        none(&handle(&delivery(UPDATED, &inputs)));
        none(&handle(&delivery(COMMENT, &inputs)));
    }
    assert_eq!(
        all(handle(&delivery(UPDATED, &json!({"ignore": [ADA, ""]})))).len(),
        3
    );
    // An actor deleted since is null.
    let body = edited(UPDATED, |b| b["actor"] = json!(null));
    let events = all(handle(&delivery(body, &json!({"ignore": [ORBIT]}))));
    assert!(!text(&events[0]).contains("Changed by"));
}

#[test]
fn a_comment_created() {
    let event = one(handle(&plain(COMMENT)));
    assert_eq!(event.name, "comment.created");
    assert_eq!(event.subject, "Linear comment on an issue");
    assert_eq!(
        text(&event),
        format!(
            "Linear comment on an issue by Linear Orbit\n{COMMENT_URL}\n\n\
             Indeed, I think this is definitely an improvement over the previous version."
        )
    );
    assert_eq!(
        event.dedup_key,
        "comment/2174add1-f7c8-44e3-bbf3-2d60b5ea8bc9/created"
    );
    assert_eq!(
        event.faq,
        faqs(&[
            ("Where is the comment?", COMMENT_URL),
            ("Who commented?", "Linear Orbit"),
        ])
    );
}

#[test]
fn a_comment_names_its_issue_and_author_when_given() {
    let body = edited(COMMENT, |b| {
        b["data"]["issue"] = json!({"identifier": "LIN-1778", "title": "Foo bar", "url": ISSUE_URL, "team": {"key": "LIN"}});
        b["data"]["user"] = json!({"id": ADA, "name": "", "email": "ada@example.com"});
    });
    let event = one(handle(&plain(body)));
    assert_eq!(event.subject, "Linear comment on LIN-1778: Foo bar");
    assert!(text(&event).starts_with("Linear comment on LIN-1778 by ada@example.com: Foo bar\n"));
    assert_eq!(
        event.faq,
        faqs(&[
            ("Which issue?", ISSUE_URL),
            ("What is the issue id?", "LIN-1778"),
            ("Where is the comment?", COMMENT_URL),
            ("Who commented?", "ada@example.com"),
        ])
    );
    // Nobody named at all.
    let body = edited(COMMENT, |b| b["actor"] = json!(null));
    let event = one(handle(&plain(body)));
    assert!(text(&event).starts_with("Linear comment on an issue\n"));
}

#[test]
fn keywords_narrow_comments() {
    let inputs = json!({"commentKeywords": ["", "IMPROVEMENT"]});
    one(handle(&delivery(COMMENT, &inputs)));
    none(&handle(&delivery(
        COMMENT,
        &json!({"commentKeywords": ["/agent", ""]}),
    )));
    // Issues are not narrowed by keywords.
    one(handle(&delivery(
        CREATED,
        &json!({"commentKeywords": ["/agent"]}),
    )));
}

#[test]
fn long_texts_are_cut() {
    let description = "é".repeat(MAX_DESCRIPTION);
    let body = edited(CREATED, |b| b["data"]["description"] = json!(description));
    let event = one(handle(&plain(body)));
    let kept = "é".repeat(MAX_DESCRIPTION / 2);
    assert!(text(&event).ends_with(&format!("\n\n{kept}{CUT}")));

    let comment = format!("x{}", "é".repeat(MAX_COMMENT));
    let body = edited(COMMENT, |b| b["data"]["body"] = json!(comment));
    let event = one(handle(&plain(body)));
    // 4096 bytes would split an é: one byte fewer.
    let kept = format!("x{}", "é".repeat(MAX_COMMENT / 2 - 1));
    assert!(text(&event).ends_with(&format!("\n\n{kept}{CUT}")));

    let title = "t".repeat(100);
    let body = edited(CREATED, |b| b["data"]["title"] = json!(title));
    let event = one(handle(&plain(body)));
    assert_eq!(event.subject.chars().count(), MAX_SUBJECT_LENGTH);
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject(&format!("Linear LIN-1778 created: {title}"))
    );
}

#[test]
fn missing_fields_read_as_empty() {
    let body = edited(UPDATED, |b| {
        let data = &mut b["data"];
        data["url"] = json!(null);
        data["team"] = json!({"key": "LIN", "name": null});
        data["state"] = json!({"name": "In Progress", "type": null});
        data["assignee"] = json!({"id": ADA, "name": null, "email": null});
        data["labels"] = json!([{"id": "n", "name": null}]);
        data["description"] = json!(null);
        data["title"] = json!(null);
        b["updatedFrom"] = json!({"assigneeId": null, "stateId": "s", "labelIds": ["n"]});
    });
    let events = all(handle(&plain(body)));
    let [assigned, moved] = <[EventOut; 2]>::try_from(events).unwrap();
    assert_eq!(assigned.subject, "Linear LIN-1778 assigned to");
    assert_eq!(
        text(&moved),
        "Linear issue LIN-1778 moved to In Progress\n\
         Team: LIN\n\
         Status: In Progress\n\
         Priority: High\n\
         Changed by: Linear Orbit\n\
         https://linear.app/company/issue/LIN-1778/foo-bar"
    );
    // A state with no name is no move to name.
    let body = edited(UPDATED, |b| {
        b["data"]["state"] = json!({"name": "", "type": "started"});
        b["data"]["team"] = json!({"key": "", "name": "Linear"});
        b["updatedFrom"] = json!({"stateId": "s", "assigneeId": null});
    });
    let event = one(handle(&plain(body)));
    assert_eq!(event.name, "issue.assigned");
    assert!(text(&event).contains("\nTeam: Linear\nStatus: started\n"));
    // An integration as the actor.
    let body = edited(CREATED, |b| {
        b["actor"] = json!({"id": "i", "type": "integration", "service": "github"});
    });
    assert!(text(&one(handle(&plain(body)))).contains("\nCreated by: github\n"));
}

#[test]
fn a_priority_changed() {
    let event = one(handle(&plain(PRIORITY)));
    assert_eq!(event.name, "issue.priority_changed");
    assert_eq!(
        event.subject,
        "Linear LIN-1778 set to priority Urgent: Foo bar"
    );
    assert!(
        text(&event).starts_with(
            "Linear issue LIN-1778 set to priority Urgent: Foo bar\n\
             Team: Linear (LIN)\n\
             Status: In Progress (started)\n\
             Priority: Urgent\n"
        ),
        "{}",
        text(&event)
    );
    assert_eq!(
        event.dedup_key,
        format!("issue/{ISSUE_ID}/2023-02-10T19:22:20.400Z/issue.priority_changed")
    );
    // No label to name it by.
    let body = edited(PRIORITY, |b| b["data"]["priorityLabel"] = json!(null));
    let event = one(handle(&plain(body)));
    assert_eq!(
        event.subject,
        "Linear LIN-1778 given another priority: Foo bar"
    );
    // Filters hold: another team.
    none(&handle(&delivery(PRIORITY, &json!({"teams": ["OPS"]}))));
}

#[test]
fn a_cycle_changed() {
    let event = one(handle(&plain(CYCLE)));
    assert_eq!(event.name, "issue.cycle_changed");
    assert_eq!(event.subject, "Linear LIN-1778 added to Sprint 12: Foo bar");
    assert!(
        text(&event).contains("\nPriority: High\nCycle: Sprint 12\nAssignee: Ada Lovelace\n"),
        "{}",
        text(&event)
    );
    // A cycle with no name is named by its number.
    let body = edited(CYCLE, |b| b["data"]["cycle"]["name"] = json!(null));
    let event = one(handle(&plain(body)));
    assert_eq!(event.subject, "Linear LIN-1778 added to Cycle 12: Foo bar");
    // Taken out of its cycle: nothing to route.
    let body = edited(CYCLE, |b| {
        b["data"]["cycleId"] = json!(null);
        b["data"]["cycle"] = json!(null);
        b["updatedFrom"]["cycleId"] = json!("8a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d");
    });
    none(&handle(&plain(body)));
    // Filters hold: another label.
    none(&handle(&delivery(CYCLE, &json!({"labels": ["docs"]}))));
}

#[test]
fn an_issue_deleted() {
    let event = one(handle(&plain(REMOVED)));
    assert_eq!(event.name, "issue.deleted");
    assert_eq!(event.subject, "Linear LIN-1778 deleted: Foo bar");
    assert!(
        text(&event).contains("\nChanged by: Linear Orbit\n"),
        "{}",
        text(&event)
    );
    assert_eq!(event.dedup_key, format!("issue/{ISSUE_ID}/deleted"));
    // Filters hold: another assignee, another label, an ignored user.
    none(&handle(&delivery(REMOVED, &json!({"assignees": [ORBIT]}))));
    none(&handle(&delivery(REMOVED, &json!({"labels": ["docs"]}))));
    none(&handle(&delivery(REMOVED, &json!({"ignore": [ORBIT]}))));
}

#[test]
fn an_sla_at_high_risk_or_breached() {
    let event = one(handle(&plain(SLA_HIGH_RISK)));
    assert_eq!(event.name, "issue.sla_high_risk");
    assert_eq!(event.subject, "Linear LIN-1778 SLA at high risk: Foo bar");
    assert_eq!(
        text(&event),
        "Linear issue LIN-1778 SLA at high risk: Foo bar\n\
         Team: Linear (LIN)\n\
         Status: In Progress (started)\n\
         Priority: High\n\
         Assignee: Ada Lovelace\n\
         Labels: Bug, agent\n\
         SLA counts: calendar days\n\
         SLA breaches at: 2023-02-10T19:22:20.000Z\n\
         https://linear.app/company/issue/LIN-1778/foo-bar\n\
         \n\
         The export times out for workspaces with more than 10k issues."
    );
    assert_eq!(
        event.dedup_key,
        format!("issue/{ISSUE_ID}/issue.sla_high_risk/2023-02-10T19:22:20.000Z")
    );
    // Business days, and a count the schema does not name, as it is.
    for (from, to) in [
        ("onlyBusinessDays", "business days only"),
        ("weekly", "weekly"),
    ] {
        let body = SLA_HIGH_RISK.replace(r#""slaType": "all""#, &format!(r#""slaType": "{from}""#));
        assert!(text(&one(handle(&plain(body)))).contains(&format!("\nSLA counts: {to}\n")));
    }
    // No deadline: no key, rather than one every SLA of the issue shares.
    let body = SLA_HIGH_RISK.replace(
        r#""slaBreachesAt": "2023-02-10T19:22:20.000Z""#,
        r#""slaBreachesAt": null"#,
    );
    assert_ne!(body, SLA_HIGH_RISK);
    assert_eq!(one(handle(&plain(body))).dedup_key, "");
    let event = one(handle(&plain(SLA_BREACHED)));
    assert_eq!(event.name, "issue.sla_breached");
    assert_eq!(event.subject, "Linear LIN-1778 SLA breached: Foo bar");
    // Filters hold: another team, another label.
    none(&handle(&delivery(SLA_BREACHED, &json!({"teams": ["OPS"]}))));
    none(&handle(&delivery(
        SLA_BREACHED,
        &json!({"labels": ["docs"]}),
    )));
}

#[test]
fn a_comment_edited() {
    let event = one(handle(&plain(COMMENT_EDITED)));
    assert_eq!(event.name, "comment.updated");
    assert_eq!(event.subject, "Linear comment on an issue edited");
    assert_eq!(
        text(&event),
        format!(
            "Linear comment on an issue edited by Linear Orbit\n{COMMENT_URL}\n\n\
             Indeed, I think this is definitely an improvement over the previous version. \
             /agent please take it."
        )
    );
    assert_eq!(
        event.dedup_key,
        "comment/2174add1-f7c8-44e3-bbf3-2d60b5ea8bc9/2020-01-23T12:55:02.511Z/edited"
    );
    // No time: no key, rather than one every edit of it shares.
    let timeless = COMMENT_EDITED.replace(
        r#""updatedAt": "2020-01-23T12:55:02.511Z""#,
        r#""updatedAt": null"#,
    );
    assert_ne!(timeless, COMMENT_EDITED);
    assert_eq!(one(handle(&plain(timeless))).dedup_key, "");
    // Keywords hold for an edit too.
    let with = |keywords: Value| {
        handle(&delivery(
            COMMENT_EDITED,
            &json!({"commentKeywords": keywords}),
        ))
    };
    assert_eq!(one(with(json!(["/AGENT"]))).name, "comment.updated");
    none(&with(json!(["/deploy"])));
    // An update that leaves the text as it was, such as the thread resolved.
    let body = edited(COMMENT_EDITED, |b| {
        b["updatedFrom"] = json!({"resolvedAt": null});
    });
    none(&handle(&plain(body)));
}

#[test]
fn a_project_update_posted() {
    let event = one(handle(&plain(PROJECT_UPDATE)));
    assert_eq!(event.name, "project_update.created");
    assert_eq!(
        event.subject,
        "Linear project update on Faster exports: At risk"
    );
    let link = "https://linear.app/company/project/faster-exports-9c8b7a6f5e4d/updates#project-update-5f6e7d8c";
    let project = "https://linear.app/company/project/faster-exports-9c8b7a6f5e4d";
    assert_eq!(
        text(&event),
        format!(
            "Linear project update on Faster exports: At risk\n\
             Posted by: Linear Orbit\n\
             Project: {project}\n\
             {link}\n\
             \n\
             Export is slipping a week: the 10k-issue timeout needs a streaming rewrite."
        )
    );
    assert_eq!(
        event.dedup_key,
        "project_update/5f6e7d8c-9b0a-4c1d-8e2f-3a4b5c6d7e8f/created"
    );
    assert_eq!(
        event.faq,
        faqs(&[
            ("Which project?", project),
            ("Where is the update?", link),
            ("How is the project doing?", "At risk"),
            ("Who posted it?", "Linear Orbit"),
        ])
    );
    // Every health, and none; no user or url of its own; no body.
    for (health, said) in [
        ("onTrack", "On track"),
        ("offTrack", "Off track"),
        ("later", "later"),
    ] {
        let body = edited(PROJECT_UPDATE, |b| b["data"]["health"] = json!(health));
        assert_eq!(
            one(handle(&plain(body))).subject,
            format!("Linear project update on Faster exports: {said}")
        );
    }
    let body = edited(PROJECT_UPDATE, |b| {
        let data = &mut b["data"];
        data["health"] = json!(null);
        data["user"] = json!(null);
        data["url"] = json!(null);
        data["body"] = json!("");
    });
    let event = one(handle(&plain(body)));
    assert_eq!(event.subject, "Linear project update on Faster exports");
    assert_eq!(
        text(&event),
        format!(
            "Linear project update on Faster exports\n\
             Posted by: Linear Orbit\n\
             Project: {project}\n\
             {link}"
        )
    );
    // Teams, assignees and labels do not narrow it; ignored users do.
    let inputs = json!({"teams": ["OPS"], "assignees": [ORBIT], "labels": ["docs"]});
    one(handle(&delivery(PROJECT_UPDATE, &inputs)));
    none(&handle(&delivery(
        PROJECT_UPDATE,
        &json!({"ignore": [ORBIT]}),
    )));
}
