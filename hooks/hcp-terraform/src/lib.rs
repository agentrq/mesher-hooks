// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The HCP Terraform hook, for a workspace or project notification
//! configuration with the generic (webhook) destination
//! (<https://developer.hashicorp.com/terraform/cloud-docs/workspaces/settings/notifications>,
//! <https://developer.hashicorp.com/terraform/cloud-docs/api-docs/notification-configurations/workspace>).
//! It checks `X-TFE-Notification-Signature`, the hex HMAC-SHA512 of the body
//! under the configuration's token
//! (<https://developer.hashicorp.com/terraform/cloud-docs/api-docs/notification-configurations#notification-authenticity>),
//! and writes events an agent can act on, not the notifications as they
//! come: a run that errored, was canceled, needs attention or completed, and
//! a health assessment that found drift, failed checks or failed. The
//! verification request (`trigger` `verification`) and other notifications
//! are accepted and write nothing. Optional inputs narrow them by
//! organization and workspace. The same `.wasm` runs on mesher.sh and
//! `AgentRQ`; Terraform Enterprise sends the same notifications.

mod glob;
mod payload;

use hmac::{Hmac, KeyInit, Mac};
use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;
use sha2::Sha512;

use payload::{Body, Details, RunNotification};

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("hcp-terraform", env!("CARGO_PKG_VERSION"))
        .description(
            "HCP Terraform and Terraform Enterprise runs that errored, were canceled, need attention or completed, and health assessments that found drift or failed checks. Checks X-TFE-Notification-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token (the notification configuration's Token, which signs X-TFE-Notification-Signature)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "organizations",
                "Organizations, as name globs (empty is every organization)",
                InputType::String,
            )
            .placeholder("acme-org"),
        )
        .input(
            Input::array(
                "workspaces",
                "Workspaces, as name globs such as prod-* (empty is every workspace)",
                InputType::String,
            )
            .placeholder("prod-*"),
        )
        .event("run.errored", "A run errored")
        .event("run.canceled", "A run was canceled")
        .event(
            "run.needs_attention",
            "A run needs attention: plan or apply approval, or a policy override",
        )
        .event("run.completed", "A run completed")
        .event("assessment.drifted", "A health assessment found drift")
        .event(
            "assessment.check_failed",
            "Continuous validation checks failed",
        )
        .event("assessment.failed", "A health assessment failed")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let token = input.input_str("token").unwrap_or_default();
    let Some(signature) = request.header("x-tfe-notification-signature") else {
        return Output::reject("X-TFE-Notification-Signature is missing");
    };
    if !signed(token.as_bytes(), &request.body, signature) {
        return Output::reject(
            "X-TFE-Notification-Signature is not the body's HMAC-SHA512 under the token",
        );
    }
    let body = match serde_json::from_slice::<Body>(&request.body) {
        Ok(body) => body,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not an HCP Terraform notification");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let filters = Filters {
        organizations: input.input_strs("organizations"),
        workspaces: input.input_strs("workspaces"),
    };
    let events = if body.trigger_scope == "assessment" {
        let details = &body.details;
        assessment(&body.trigger, &body.message, details, &filters)
            .into_iter()
            .collect()
    } else if filters.watch(&body.organization_name, &body.workspace_name) {
        body.notifications
            .iter()
            .filter_map(|notification| run(&body, notification))
            .take(MAX_EVENTS)
            .collect()
    } else {
        Vec::new()
    };
    Output::accept(events)
}

/// The most events one delivery writes.
const MAX_EVENTS: usize = 32;

/// Whether `header` is the hex HMAC-SHA512 of `body` under `token`, as the
/// docs' Ruby example computes it, compared in constant time. An empty token
/// never matches.
fn signed(token: &[u8], body: &[u8], header: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let mut mac = Hmac::<Sha512>::new_from_slice(token).expect("HMAC takes a key of any length");
    mac.update(body);
    let expected = hex(&mac.finalize().into_bytes());
    equal(
        expected.as_bytes(),
        header.trim().to_ascii_lowercase().as_bytes(),
    )
}

/// `bytes` as lower-case hex.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    text
}

/// The registration's organization and workspace globs.
struct Filters<'a> {
    organizations: Vec<&'a str>,
    workspaces: Vec<&'a str>,
}

impl Filters<'_> {
    fn watch(&self, organization: &str, workspace: &str) -> bool {
        watched(organization, &self.organizations) && watched(workspace, &self.workspaces)
    }
}

/// One run notification as an event, chosen by the configured trigger that
/// fired (`trigger_type`), else by the run's state (`trigger`).
fn run(body: &Body, notification: &RunNotification) -> Option<EventOut> {
    let key = if notification.trigger_type.is_empty() {
        &notification.trigger
    } else {
        &notification.trigger_type
    };
    let (name, verb) = match key.as_str() {
        "run:errored" if notification.run_status == "canceled" => ("run.canceled", "was canceled"),
        "run:errored" | "run:run_errored" => ("run.errored", "errored"),
        "run:run_canceled" => ("run.canceled", "was canceled"),
        "run:needs_attention" | "run:pending_apply_approval" | "run:policy_override_required" => {
            ("run.needs_attention", "needs attention")
        }
        "run:completed" => ("run.completed", "completed"),
        _ => return None,
    };
    let (organization, workspace) = (&body.organization_name, &body.workspace_name);
    let mut payload = format!(
        "Run {} in {organization}/{workspace} {verb}: {}\n{}",
        body.run_id, notification.message, body.run_url
    );
    for (label, value) in [
        ("Run status", &notification.run_status),
        ("Queued for", &body.run_message),
        ("Created by", &body.run_created_by),
        ("Updated by", &notification.run_updated_by),
    ] {
        if !value.is_empty() {
            payload.extend(["\n", label, ": ", value]);
        }
    }
    Some(
        EventOut::new(name, Value::String(payload))
            .subject(&format!("HCP Terraform {workspace}: run {verb}"))
            .faq("Which organization?", organization)
            .faq("Which workspace?", workspace)
            .faq("Which run?", &body.run_id)
            .faq("Where is the run?", &body.run_url)
            .dedup_key(format!(
                "run/{}/{key}/{}",
                body.run_id, notification.run_updated_at
            )),
    )
}

/// A health assessment notification as an event.
fn assessment(
    trigger: &str,
    message: &str,
    details: &Details,
    filters: &Filters,
) -> Option<EventOut> {
    let (organization, workspace) = (&details.organization_name, &details.workspace_name);
    if !filters.watch(organization, workspace) {
        return None;
    }
    let result = &details.new_assessment_result;
    let (name, verb, summary) = match trigger {
        "assessment:drifted" => (
            "assessment.drifted",
            "drift detected",
            format!(
                "{} resources drifted, {} match the state",
                result.resources_drifted, result.resources_undrifted
            ),
        ),
        "assessment:check_failure" => (
            "assessment.check_failed",
            "checks failed",
            format!(
                "checks: {} failed, {} errored, {} unknown, {} passed",
                result.checks_failed,
                result.checks_errored,
                result.checks_unknown,
                result.checks_passed
            ),
        ),
        "assessment:failed" => (
            "assessment.failed",
            "health assessment failed",
            "the assessment could not run drift detection or continuous validation".to_owned(),
        ),
        _ => return None,
    };
    let payload = format!(
        "{message} in {organization}/{workspace}: {summary}\nAssessment result {} at {}",
        result.id, result.created_at
    );
    Some(
        EventOut::new(name, Value::String(payload))
            .subject(&format!("HCP Terraform {workspace}: {verb}"))
            .faq("Which organization?", organization)
            .faq("Which workspace?", workspace)
            .faq("Which assessment result?", &result.id)
            .dedup_key(format!("assessment/{}/{trigger}", result.id)),
    )
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched(name: &str, globs: &[&str]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob, name))
}

#[cfg(test)]
mod tests;
