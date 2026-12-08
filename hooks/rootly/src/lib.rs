// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Rootly hook: for a Rootly outgoing webhook endpoint. It takes a
//! request whose `X-Rootly-Signature` (`t=<timestamp>,v1=<signature>`)
//! carries the hex HMAC-SHA256 of the timestamp followed by the body under
//! the endpoint's signing secret, signed within five minutes of now, and
//! writes one event an agent can act on, not Rootly's payload as it came: an
//! incident created, updated, mitigated, resolved or cancelled, or an alert
//! created. Each says what happened in a few lines, has a subject and
//! answers the questions an agent asks first; the event's `id`, signed with
//! the body and the same on every retry, keeps a delivery sent twice from
//! firing twice. A registration may take alerts of some urgencies only;
//! anything else (retrospectives, pulses, workflow runs, any other event
//! type) is accepted and writes nothing.
//!
//! Set up an endpoint (Settings → Webhooks → New Webhook) with the hook's
//! URL and the event types it writes (an empty list sends every event), and
//! paste the signing secret Rootly shows once when it is saved.
//!
//! Everything it reads is in Rootly's documentation:
//! - <https://docs.rootly.com/configuration/webhooks.md>: setting an
//!   endpoint up, the event types, retries with the same event id,
//!   `X-Rootly-Signature`
//! - <https://docs.rootly.com/configuration/event-payloads.md>: the
//!   payloads of `incident.*` and `alert.*`

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

use payload::{Data, Webhook};

mod auth;
mod payload;

/// What happens to an incident, as `incident.<verb>` names it, for the
/// events the hook writes.
const INCIDENT_VERBS: [&str; 5] = ["created", "updated", "mitigated", "resolved", "cancelled"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("rootly", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents created, updated, mitigated, resolved and cancelled, and alerts created. Checks X-Rootly-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Signing secret of the Rootly webhook endpoint")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "urgencies",
                "Alert urgencies (empty is every alert; incidents are not narrowed)",
                InputType::String,
            )
            .placeholder("high"),
        )
        .event("incident.created", "An incident was opened")
        .event("incident.updated", "A field of an incident changed")
        .event("incident.mitigated", "An incident was marked as mitigated")
        .event("incident.resolved", "An incident was resolved")
        .event("incident.cancelled", "An incident was cancelled")
        .event("alert.created", "An alert was created")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request, &input.now) {
        return Output::reject(reason);
    }
    let webhook = match serde_json::from_slice::<Webhook>(&request.body) {
        Ok(webhook) => webhook,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a Rootly webhook event");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let kind = webhook.event.kind.as_str();
    let out = match kind.strip_prefix("incident.") {
        Some(verb) if INCIDENT_VERBS.contains(&verb) => Some(incident(verb, &webhook.data)),
        _ if kind == "alert.created" => alert(&webhook.data, &input.input_strs("urgencies")),
        // Another event type, or an alert of an urgency not watched.
        _ => None,
    };
    let Some(out) = out else {
        return Output::accept(Vec::new());
    };
    Output::accept(vec![out.dedup_key(webhook.event.id)])
}

/// The event of an incident's `incident.<verb>`.
fn incident(verb: &str, d: &Data) -> EventOut {
    let name = d
        .sequential_id
        .map_or_else(|| d.id.clone(), |number| format!("#{number}"));
    let link = if d.url.is_empty() {
        &d.short_url
    } else {
        &d.url
    };
    let started_by = d.started_by.name();
    let mut text = titled(&words(&["Rootly incident", &name, verb]), &d.title);
    line(&mut text, "Status: ", &d.status);
    if d.kind != "normal" {
        line(&mut text, "Kind: ", &d.kind);
    }
    if d.private {
        line(&mut text, "Private: ", "yes");
    }
    line(&mut text, "Summary: ", &d.summary);
    line(&mut text, "Mitigation: ", &d.mitigation_message);
    line(&mut text, "Resolution: ", &d.resolution_message);
    line(&mut text, "Cancellation: ", &d.cancellation_message);
    line(&mut text, "Started by: ", started_by);
    line(&mut text, "", link);
    let out = EventOut::new(format!("incident.{verb}"), Value::String(text))
        .subject(&titled(&words(&["Rootly", &name, verb]), &d.title));
    let out = faq(out, "Which incident?", link);
    let out = faq(out, "What is the incident id?", &d.id);
    let out = faq(out, "What is its status?", &d.status);
    faq(out, "Who started it?", started_by)
}

/// The event of an alert created, unless its urgency is not watched.
fn alert(d: &Data, urgencies: &[&str]) -> Option<EventOut> {
    let urgency = &d.alert_urgency;
    if !urgencies.is_empty()
        && !urgencies
            .iter()
            .any(|watched| watched.eq_ignore_ascii_case(&urgency.urgency))
    {
        return None;
    }
    let level = if urgency.name.is_empty() {
        &urgency.urgency
    } else {
        &urgency.name
    };
    let by = d.created_by.name();
    let mut text = titled("Rootly alert created", &d.summary);
    line(&mut text, "Status: ", &d.status);
    line(&mut text, "Urgency: ", level);
    line(&mut text, "Source: ", &d.source);
    line(&mut text, "Created by: ", by);
    let out = EventOut::new("alert.created", Value::String(text))
        .subject(&titled("Rootly alert", &d.summary));
    let out = faq(out, "What is the alert id?", &d.id);
    let out = faq(out, "What is the urgency?", level);
    let out = faq(out, "Where did it come from?", &d.source);
    Some(faq(out, "Who created it?", by))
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
