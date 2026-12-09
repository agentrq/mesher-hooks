// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The PagerDuty hook: for a PagerDuty V3 webhook subscription. It takes a
//! request whose `X-PagerDuty-Signature` carries, among its comma-separated
//! `v1=` signatures, the hex HMAC-SHA256 of the body under the
//! subscription's secret, and writes one event an agent can act on, not
//! PagerDuty's payload as it came: an incident triggered, acknowledged,
//! escalated, reassigned, reopened or resolved, or a note added to one. Each
//! says what happened in a few lines, has a subject and answers the
//! questions an agent asks first; the event's `id`, signed with the body,
//! keeps a delivery sent twice from firing twice. A registration may watch
//! some services only; anything else (the test event `pagey.ping`, any
//! other event type) is accepted and writes nothing.
//!
//! Set up a subscription (Configuration → Integrations → Generic Webhooks
//! (v3), or a service's Integrations → Webhooks) with the hook's URL and
//! the event types it writes,
//! and paste the secret PagerDuty shows when it is created. It needs no
//! custom header. The signature signs no timestamp, so there is no
//! tolerance to enforce.
//!
//! Everything it reads is in PagerDuty's documentation:
//! - <https://docs.pagerduty.com/developer/webhooks-overview>: the payload,
//!   the event types and the `data` of each
//! - <https://docs.pagerduty.com/developer/verifying-webhook-signatures>:
//!   `X-PagerDuty-Signature`
//! - <https://docs.pagerduty.com/developer/webhook-behavior>: delivered at
//!   least once, `X-Webhook-Id`
//! - <https://docs.pagerduty.com/integrations/webhooks>: setting a
//!   subscription up, the test event

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, hmac_sha256_hex, svg_icon,
};
use serde_json::Value;

use payload::{Event, Reference, Webhook};

mod payload;

/// What happens to an incident, as `incident.<verb>` names it, for the
/// events the hook writes.
const INCIDENT_VERBS: [&str; 6] = [
    "triggered",
    "acknowledged",
    "escalated",
    "reassigned",
    "reopened",
    "resolved",
];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("pagerduty", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents triggered, acknowledged, escalated, reassigned, reopened and resolved, and notes. Checks X-PagerDuty-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret of the PagerDuty webhook subscription")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "services",
                "Service IDs (empty is every service; notes name no service and are skipped when set)",
                InputType::String,
            )
            .placeholder("PF9KMXH"),
        )
        .event("incident.triggered", "An incident was triggered")
        .event("incident.acknowledged", "An incident was acknowledged")
        .event(
            "incident.escalated",
            "An incident was escalated to another user",
        )
        .event(
            "incident.reassigned",
            "An incident was reassigned to another user",
        )
        .event("incident.reopened", "A resolved incident was reopened")
        .event("incident.resolved", "An incident was resolved")
        .event("incident.annotated", "A note was added to an incident")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let signatures = request.header("x-pagerduty-signature").unwrap_or_default();
    if !signed(secret.as_bytes(), &request.body, signatures) {
        return Output::reject(
            "X-PagerDuty-Signature has no v1 signature of the body under the secret",
        );
    }
    let webhook = match serde_json::from_slice::<Webhook>(&request.body) {
        Ok(webhook) => webhook,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a PagerDuty V3 webhook event");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let event = &webhook.event;
    let services = input.input_strs("services");
    let out = match event.kind.strip_prefix("incident.") {
        Some("annotated") => note(event, &services),
        Some(verb) if INCIDENT_VERBS.contains(&verb) => incident(verb, event, &services),
        // The test event, another event type, or a service not watched.
        _ => None,
    };
    let Some(out) = out else {
        return Output::accept(Vec::new());
    };
    // The event's id is signed with the body; the delivery's id, which
    // PagerDuty documents for de-duplication, is not.
    let key = if event.id.is_empty() {
        request.header("x-webhook-id").unwrap_or_default()
    } else {
        &event.id
    };
    Output::accept(vec![out.dedup_key(key)])
}

/// Whether one of the `v1` signatures in `header`, comma-separated as
/// `v1=<hex>`, is the HMAC-SHA256 of `body` under `secret`, in any case.
/// Each is compared in constant time; an empty secret never matches.
fn signed(secret: &[u8], body: &[u8], header: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let expected = hmac_sha256_hex(secret, body);
    header
        .split(',')
        .filter_map(|signature| signature.trim().strip_prefix("v1="))
        .any(|signature| {
            equal(
                expected.as_bytes(),
                signature.to_ascii_lowercase().as_bytes(),
            )
        })
}

/// The event of an incident's `incident.<verb>`, unless its service is not
/// watched.
fn incident(verb: &str, event: &Event, services: &[&str]) -> Option<EventOut> {
    let d = &event.data;
    if !services.is_empty() && !services.contains(&d.service.id.as_str()) {
        return None;
    }
    let name = d
        .number
        .map_or_else(|| d.id.clone(), |number| format!("#{number}"));
    let what = words(&["PagerDuty incident", &name, verb]);
    let assignees = d
        .assignees
        .iter()
        .map(Reference::name)
        .collect::<Vec<_>>()
        .join(", ");
    let by = event.agent.name();
    let mut text = titled(&what, &d.title);
    line(&mut text, "Service: ", d.service.name());
    line(&mut text, "Urgency: ", &d.urgency);
    line(&mut text, "Priority: ", d.priority.name());
    line(&mut text, "Assigned to: ", &assignees);
    line(&mut text, "Escalation policy: ", d.escalation_policy.name());
    line(&mut text, "By: ", by);
    line(&mut text, "", &d.html_url);
    let service = match (d.service.summary.as_str(), d.service.id.as_str()) {
        ("", id) => id.to_owned(),
        (summary, "") => summary.to_owned(),
        (summary, id) => format!("{summary} ({id})"),
    };
    let out = EventOut::new(format!("incident.{verb}"), Value::String(text))
        .subject(&titled(&words(&["PagerDuty", &name, verb]), &d.title));
    let out = faq(out, "Which incident?", &d.html_url);
    let out = faq(out, "What is the incident id?", &d.id);
    let out = faq(out, "Which service?", &service);
    let out = faq(out, "What is the urgency?", &d.urgency);
    let out = faq(out, "Who is it assigned to?", &assignees);
    Some(faq(out, "Who did it?", by))
}

/// The event of a note added to an incident. A note's data names its
/// incident but not the incident's service, so a registration that watches
/// some services only takes no note.
fn note(event: &Event, services: &[&str]) -> Option<EventOut> {
    if !services.is_empty() {
        return None;
    }
    let d = &event.data;
    let on = d.incident.name();
    let who = match event.agent.name() {
        "" => "Someone",
        who => who,
    };
    let mut text = words(&[who, "added a note to PagerDuty incident", on]);
    if !d.content.is_empty() {
        text.push_str(":\n");
        text.push_str(&d.content);
    }
    if d.trimmed {
        text.push_str("\n(The note was trimmed: PagerDuty has all of it.)");
    }
    line(&mut text, "", &d.incident.html_url);
    let out = EventOut::new("incident.annotated", Value::String(text))
        .subject(&words(&["PagerDuty note on", on]));
    let out = faq(out, "Which incident?", &d.incident.html_url);
    let out = faq(out, "What is the incident id?", &d.incident.id);
    let out = faq(out, "What is the note id?", &d.id);
    Some(faq(out, "Who wrote it?", event.agent.name()))
}

/// The words that are not empty, separated by spaces.
fn words(words: &[&str]) -> String {
    words
        .iter()
        .filter(|word| !word.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

/// `head`, then `: ` and `title` when there is one.
fn titled(head: &str, title: &str) -> String {
    if title.is_empty() {
        head.to_owned()
    } else {
        format!("{head}: {title}")
    }
}

/// `text` with a line of `label` and `value` when there is a value.
fn line(text: &mut String, label: &str, value: &str) {
    if !value.is_empty() {
        text.push('\n');
        text.push_str(label);
        text.push_str(value);
    }
}

/// `out` with the question `q` answered `a`, when there is an answer.
fn faq(out: EventOut, q: &str, a: &str) -> EventOut {
    if a.is_empty() { out } else { out.faq(q, a) }
}

#[cfg(test)]
mod tests;
