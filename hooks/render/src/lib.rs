// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Render hook: for a webhook in a Render workspace (Integrations →
//! Webhooks). It takes a request signed the Standard Webhooks way
//! (`webhook-id`, `webhook-timestamp`, `webhook-signature`; see [`auth`])
//! and writes one event an agent can act on: a deploy that failed or
//! succeeded, a build that failed, a service that became unavailable
//! (a runtime error or a hardware failure), a service suspended, or a cron
//! job run that failed. Each says what happened, has a subject and answers
//! the questions an agent asks first. Render's payloads are thin (the event
//! type, its time, the event's id and its service): the event points at
//! Render's Retrieve event endpoint for the rest. The event's id, signed
//! with the body and the same on every retry, keeps a notification from
//! firing twice. A registration may watch some services only; anything else
//! (another event type, a build or deploy that succeeded or was canceled
//! where only failures count) is accepted and writes nothing.
//!
//! Create a webhook with the hook's URL, select the event types below, and
//! paste its **Signing secret** (`whsec_…`, on the webhook's Settings page).
//! It needs no custom header.
//!
//! - `deploy_ended` with `status` `failed` → `deploy.failed`, `succeeded` →
//!   `deploy.succeeded`
//! - `build_ended` with `status` `failed` → `build.failed`
//! - `server_failed` → `server.failed`
//! - `server_hardware_failure` → `server.hardware_failed`
//! - `service_suspended` → `service.suspended`
//! - `cron_job_run_ended` with `status` `failed` → `cron_job.failed`
//!
//! Everything it reads is in Render's documentation and the spec it
//! follows:
//! - <https://render.com/docs/webhooks.md>: setting a webhook up, the
//!   request body, the headers, retries, validation, the event types
//! - <https://api-docs.render.com/reference/retrieve-event.md>: the
//!   `GET /events/{eventId}` endpoint of `https://api.render.com/v1`
//! - <https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md>:
//!   the signature scheme

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

use payload::{Data, Notification};

mod auth;
mod payload;

/// What the hook writes: Render's event type, the `status` it must have
/// (empty: any), the event's name, its description and what the event's
/// subject says happened.
const EVENTS: [(&str, &str, &str, &str, &str); 7] = [
    (
        "deploy_ended",
        "failed",
        "deploy.failed",
        "A deploy failed",
        "deploy failed",
    ),
    (
        "deploy_ended",
        "succeeded",
        "deploy.succeeded",
        "A deploy succeeded",
        "deploy succeeded",
    ),
    (
        "build_ended",
        "failed",
        "build.failed",
        "A build failed",
        "build failed",
    ),
    (
        "server_failed",
        "",
        "server.failed",
        "A service became unavailable, usually due to a runtime error",
        "server failed",
    ),
    (
        "server_hardware_failure",
        "",
        "server.hardware_failed",
        "A service became unavailable due to a hardware failure",
        "server hardware failure",
    ),
    (
        "service_suspended",
        "",
        "service.suspended",
        "A service was suspended",
        "service suspended",
    ),
    (
        "cron_job_run_ended",
        "failed",
        "cron_job.failed",
        "A cron job run failed",
        "cron job run failed",
    ),
];

/// Where Render's API gives an event's details.
const EVENTS_API: &str = "https://api.render.com/v1/events/";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("render", env!("CARGO_PKG_VERSION"))
        .description(
            "Deploys failed or succeeded, builds failed, services failed or suspended, and cron job runs failed. Checks webhook-signature (Standard Webhooks).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("signingSecret", "Signing secret of the Render webhook")
                .from_provider()
                .required()
                .placeholder("whsec_…"),
        )
        .input(
            Input::array(
                "services",
                "Service IDs or names (empty is every service)",
                InputType::String,
            )
            .placeholder("srv-cukouhrtq21c73e9scng"),
        );
    EVENTS
        .iter()
        .fold(manifest, |manifest, (_, _, name, description, _)| {
            manifest.event(*name, *description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("signingSecret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request, &input.now) {
        return Output::reject(reason);
    }
    let notification = match serde_json::from_slice::<Notification>(&request.body) {
        Ok(notification) => notification,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a Render webhook notification");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let d = &notification.data;
    let Some((_, _, name, _, what)) = EVENTS.iter().find(|(kind, status, ..)| {
        *kind == notification.kind && (status.is_empty() || *status == d.status)
    }) else {
        // Another event type, or a status that writes nothing.
        return Output::accept(Vec::new());
    };
    let services = input.input_strs("services");
    if !services.is_empty()
        && !services.contains(&d.service_id.as_str())
        && !services.contains(&d.service_name.as_str())
    {
        return Output::accept(Vec::new());
    }
    // The event's id is signed with the body and the same on every retry,
    // as `webhook-id` is.
    let key = if d.id.is_empty() {
        request.header("webhook-id").unwrap_or_default()
    } else {
        &d.id
    };
    let out = event(name, what, &notification).dedup_key(key);
    Output::accept(vec![out])
}

/// The event `name`, saying `what` happened, of `notification`.
fn event(name: &str, what: &str, notification: &Notification) -> EventOut {
    let d = &notification.data;
    let service = service(d);
    let details = if d.id.is_empty() {
        String::new()
    } else {
        format!("{EVENTS_API}{}", d.id)
    };
    let named = or(&d.service_name, &d.service_id);
    let mut text = words(&["Render", what, "for", named]);
    line(&mut text, "Service: ", &service);
    line(&mut text, "Event: ", &d.id);
    line(&mut text, "At: ", &notification.timestamp);
    line(&mut text, "Details (Render API): ", &details);
    let out =
        EventOut::new(name, Value::String(text)).subject(&words(&["Render", what, "for", named]));
    let out = faq(out, "Which service?", named);
    let out = faq(out, "What is the service id?", &d.service_id);
    let out = faq(out, "What is the event id?", &d.id);
    let out = faq(out, "When did it happen?", &notification.timestamp);
    faq(out, "Where are the event's details?", &details)
}

/// A service's name and id, `name (id)`, or whichever it has.
fn service(d: &Data) -> String {
    match (d.service_name.as_str(), d.service_id.as_str()) {
        ("", id) => id.to_owned(),
        (name, "") => name.to_owned(),
        (name, id) => format!("{name} ({id})"),
    }
}

/// `value`, else `fallback` when it is empty.
fn or<'a>(value: &'a str, fallback: &'a str) -> &'a str {
    if value.is_empty() { fallback } else { value }
}

/// The words that are not empty, separated by spaces; a trailing `for`
/// with nothing after it is dropped.
fn words(words: &[&str]) -> String {
    let mut words = words
        .iter()
        .filter(|word| !word.is_empty())
        .copied()
        .collect::<Vec<_>>();
    if words.last() == Some(&"for") {
        words.pop();
    }
    words.join(" ")
}

/// `text` with a line of `label` and `value` when there is a value.
fn line(text: &mut String, label: &str, value: &str) {
    if !value.is_empty() {
        text.extend(["\n", label, value]);
    }
}

/// `out` with the question `q` answered `a`, when there is an answer.
fn faq(out: EventOut, q: &str, a: &str) -> EventOut {
    if a.is_empty() { out } else { out.faq(q, a) }
}

#[cfg(test)]
mod tests;
