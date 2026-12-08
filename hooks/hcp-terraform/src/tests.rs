// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are HCP Terraform's own sample payloads, unchanged: `run.json`
//! (a canceled run), `assessment.json` (drift detected) and
//! `auto-destroy-reminder.json` from
//! <https://developer.hashicorp.com/terraform/cloud-docs/api-docs/notification-configurations/workspace>,
//! and `verification.json`, the "Send a test" payload of
//! <https://developer.hashicorp.com/terraform/cloud-docs/api-docs/notification-configurations/team>.
//! The docs give no signature example; the vector below is
//! `printf '%s' '{"payload_version":1}' | openssl dgst -sha512 -hmac s3cret`.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "s3cret";

const RUN: &str = include_str!("../fixtures/run.json");
const ASSESSMENT: &str = include_str!("../fixtures/assessment.json");
const AUTO_DESTROY: &str = include_str!("../fixtures/auto-destroy-reminder.json");
const VERIFICATION: &str = include_str!("../fixtures/verification.json");

/// [`TOKEN`]'s signature of `{"payload_version":1}`, by openssl.
const VECTOR: &str = "62073a2c25fd741b24938091564dc0ebf58fe7ad4d41ed485ddedec1cac9b84663cd6e93a7fd6b55981237d97ee9a904a0b2128cbe8c8bc5bd884eb37c761243";

/// A delivery of `body` with `signature`, to a registration with `token` and
/// `inputs`.
fn request(
    body: &str,
    signature: Option<&str>,
    token: &str,
    inputs: &[(&str, Value)],
) -> HandleInput {
    let mut all = Map::new();
    all.insert("token".into(), json!(token));
    for (name, value) in inputs {
        all.insert((*name).into(), value.clone());
    }
    let headers = signature
        .map(|value| {
            (
                "x-tfe-notification-signature".to_owned(),
                vec![value.to_owned()],
            )
        })
        .into_iter()
        .collect();
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers,
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: "2019-01-25T18:37:05Z".into(),
    }
}

/// `body` signed under [`TOKEN`].
fn delivery(body: &str, inputs: &[(&str, Value)]) -> HandleInput {
    let mut mac = Hmac::<Sha512>::new_from_slice(TOKEN.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let signature = hex(&mac.finalize().into_bytes());
    request(body, Some(&signature), TOKEN, inputs)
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

fn faq<'a>(event: &'a EventOut, q: &str) -> &'a str {
    &event.faq.iter().find(|faq| faq.q == q).unwrap().a
}

/// The run fixture with its notification's `trigger`, `trigger_type` and
/// `run_status`.
fn run_with(trigger: &str, trigger_type: Value, status: &str) -> String {
    edit(RUN, |v| {
        let notification = &mut v["notifications"][0];
        notification["trigger"] = json!(trigger);
        notification["trigger_type"] = trigger_type;
        notification["run_status"] = json!(status);
    })
}

const WRONG: &str = "X-TFE-Notification-Signature is not the body's HMAC-SHA512 under the token";

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn manifest_takes_a_required_secret_token() {
    let manifest = manifest();
    assert_eq!(manifest.name, "hcp-terraform");
    let token = &manifest.inputs[0];
    assert_eq!(token.name, "token");
    assert!(token.secret && token.required);
}

#[test]
fn checks_the_signature_against_an_independent_vector() {
    let body = r#"{"payload_version":1}"#;
    none(&handle(&request(body, Some(VECTOR), TOKEN, &[])));
    let upper = format!(" {} ", VECTOR.to_uppercase());
    none(&handle(&request(body, Some(&upper), TOKEN, &[])));
    rejected(&handle(&request(body, Some(VECTOR), "other", &[])), WRONG);
    rejected(
        &handle(&request(body, Some(&VECTOR[2..]), TOKEN, &[])),
        WRONG,
    );
    rejected(
        &handle(&request(
            r#"{"payload_version":2}"#,
            Some(VECTOR),
            TOKEN,
            &[],
        )),
        WRONG,
    );
}

#[test]
fn rejects_a_missing_signature_or_token() {
    rejected(
        &handle(&request(RUN, None, TOKEN, &[])),
        "X-TFE-Notification-Signature is missing",
    );
    // No token set: nothing matches, not even an empty signature.
    rejected(&handle(&request(RUN, Some(""), "", &[])), WRONG);
}

#[test]
fn a_body_not_json_or_of_another_shape() {
    rejected(
        &handle(&delivery("payload_version=1", &[])),
        "the body is not JSON",
    );
    for body in [r#""text""#, r#"{"notifications": {"trigger": 1}}"#] {
        let output = handle(&delivery(body, &[]));
        assert!(output.accept && output.events.is_empty(), "{output:?}");
        assert_eq!(
            output.reason,
            "the body is not an HCP Terraform notification"
        );
    }
}

#[test]
fn the_verification_and_other_notifications_write_nothing() {
    none(&handle(&delivery(VERIFICATION, &[])));
    none(&handle(&delivery(AUTO_DESTROY, &[])));
    for trigger in [
        "run:created",
        "run:planning",
        "run:applying",
        "run:cost_estimated",
        "run:policies_checked",
        "run:policy_soft_failed",
    ] {
        none(&handle(&delivery(
            &run_with(trigger, json!(trigger), "x"),
            &[],
        )));
    }
    let other = edit(ASSESSMENT, |v| v["trigger"] = json!("assessment:other"));
    none(&handle(&delivery(&other, &[])));
}

#[test]
fn a_canceled_run() {
    let event = one(handle(&delivery(RUN, &[])));
    assert_eq!(event.name, "run.canceled");
    assert_eq!(
        text(&event),
        "Run run-FwnENkvDnrpyFC7M in acme-org/my-workspace was canceled: Run Canceled\nhttps://app.terraform.io/app/acme-org/my-workspace/runs/run-FwnENkvDnrpyFC7M\nRun status: canceled\nQueued for: Add five new queue workers\nCreated by: sample-user\nUpdated by: sample-user"
    );
    assert_eq!(
        event.subject,
        "HCP Terraform my-workspace: run was canceled"
    );
    assert_eq!(faq(&event, "Which organization?"), "acme-org");
    assert_eq!(faq(&event, "Which workspace?"), "my-workspace");
    assert_eq!(faq(&event, "Which run?"), "run-FwnENkvDnrpyFC7M");
    assert_eq!(
        faq(&event, "Where is the run?"),
        "https://app.terraform.io/app/acme-org/my-workspace/runs/run-FwnENkvDnrpyFC7M"
    );
    assert_eq!(
        event.dedup_key,
        "run/run-FwnENkvDnrpyFC7M/run:run_canceled/2019-01-25T18:37:04.000Z"
    );
    // Without `trigger_type` (older payloads), a canceled run's state says so.
    let untyped = run_with("run:errored", Value::Null, "canceled");
    assert_eq!(one(handle(&delivery(&untyped, &[]))).name, "run.canceled");
}

#[test]
fn runs_that_errored_need_attention_or_completed() {
    for (trigger, trigger_type, status, name) in [
        (
            "run:errored",
            json!("run:run_errored"),
            "errored",
            "run.errored",
        ),
        ("run:errored", Value::Null, "errored", "run.errored"),
        (
            "run:needs_attention",
            json!("run:needs_attention"),
            "planned",
            "run.needs_attention",
        ),
        (
            "run:needs_attention",
            json!("run:pending_apply_approval"),
            "planned",
            "run.needs_attention",
        ),
        (
            "run:needs_attention",
            json!("run:policy_override_required"),
            "policy_override",
            "run.needs_attention",
        ),
        ("run:completed", json!(""), "applied", "run.completed"),
    ] {
        let event = one(handle(&delivery(
            &run_with(trigger, trigger_type, status),
            &[],
        )));
        assert_eq!(event.name, name, "{trigger} {status}");
    }
    let bare = edit(RUN, |v| {
        v["run_message"] = json!(null);
        v["run_created_by"] = json!(null);
        let notification = &mut v["notifications"][0];
        notification["trigger_type"] = json!("run:completed");
        notification["run_status"] = json!(null);
        notification["run_updated_by"] = json!(null);
        notification["message"] = json!("Applied");
    });
    assert_eq!(
        text(&one(handle(&delivery(&bare, &[])))),
        "Run run-FwnENkvDnrpyFC7M in acme-org/my-workspace completed: Applied\nhttps://app.terraform.io/app/acme-org/my-workspace/runs/run-FwnENkvDnrpyFC7M"
    );
}

#[test]
fn several_notifications_in_one_request() {
    let body = edit(RUN, |v| {
        let first = v["notifications"][0].clone();
        let mut list = vec![first; 40];
        list[1]["trigger_type"] = json!("run:created");
        v["notifications"] = json!(list);
    });
    let output = handle(&delivery(&body, &[]));
    assert_eq!(output.events.len(), MAX_EVENTS);
}

#[test]
fn drift_detected() {
    let event = one(handle(&delivery(ASSESSMENT, &[])));
    assert_eq!(event.name, "assessment.drifted");
    assert_eq!(
        text(&event),
        "Drift Detected in acme-org/my-workspace: 4 resources drifted, 55 match the state\nAssessment result asmtres-vRVQxpqq64EA9V5a at 2022-06-09T05:23:10Z"
    );
    assert_eq!(event.subject, "HCP Terraform my-workspace: drift detected");
    assert_eq!(
        faq(&event, "Which assessment result?"),
        "asmtres-vRVQxpqq64EA9V5a"
    );
    assert_eq!(
        event.dedup_key,
        "assessment/asmtres-vRVQxpqq64EA9V5a/assessment:drifted"
    );
}

#[test]
fn checks_failed_or_an_assessment_failed() {
    let checks = edit(ASSESSMENT, |v| {
        v["trigger"] = json!("assessment:check_failure");
        v["message"] = json!("Check Failure");
        v["details"]["new_assessment_result"]["checks_failed"] = json!(2);
    });
    let event = one(handle(&delivery(&checks, &[])));
    assert_eq!(event.name, "assessment.check_failed");
    assert!(
        text(&event).starts_with(
            "Check Failure in acme-org/my-workspace: checks: 2 failed, 0 errored, 0 unknown, 33 passed\n"
        ),
        "{}",
        text(&event)
    );
    let failed = edit(ASSESSMENT, |v| {
        v["trigger"] = json!("assessment:failed");
        v["message"] = json!("Health Assessment Failed");
    });
    let event = one(handle(&delivery(&failed, &[])));
    assert_eq!(event.name, "assessment.failed");
    assert_eq!(
        event.subject,
        "HCP Terraform my-workspace: health assessment failed"
    );
}

#[test]
fn organizations_and_workspaces_narrow_every_event() {
    for body in [RUN, ASSESSMENT] {
        let take = [
            ("organizations", json!(["other", "acme-*"])),
            ("workspaces", json!(["my-*"])),
        ];
        one(handle(&delivery(body, &take)));
        none(&handle(&delivery(
            body,
            &[("organizations", json!(["other"]))],
        )));
        none(&handle(&delivery(
            body,
            &[("workspaces", json!(["prod-*"]))],
        )));
    }
}
