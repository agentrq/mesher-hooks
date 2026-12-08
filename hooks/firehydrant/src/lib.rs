// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The FireHydrant hook: for a webhook of FireHydrant's Settings → Webhooks.
//! It takes a request whose `fh-signature` header is the hex HMAC-SHA256 of
//! the body under the webhook's secret, and writes one event an agent can
//! act on, not FireHydrant's payload as it came: an incident opened, moved
//! to another milestone or resolved, or a Signals alert opened or resolved.
//! Each says what happened in a few lines, has a subject and answers the
//! questions an agent asks first. A registration may watch some incident
//! severities only; anything else (change events, an alert acknowledged or
//! ignored) is accepted and writes nothing.
//!
//! FireHydrant sends an incident's webhook on every change to it (a chat
//! message, a task, a field, a milestone, ...), with the whole incident and
//! no delivery or event id, so the hook writes from its `current_milestone`
//! and keys each event by the incident and the milestone: the host keeps the
//! first and drops the rest. An incident starts at the `started` milestone
//! (opened from an alert) or `acknowledged` (declared by someone), and both
//! write `incident.opened`, once; `resolved` writes `incident.resolved`; any
//! other milestone, custom ones too, `incident.milestone_changed`, once per
//! milestone.
//!
//! Add a webhook (Settings → Webhooks → Add webhook) with the hook's URL, a
//! secret, and the event subscriptions Incidents, Incidents (Private) and
//! Signals as wanted, and paste the same secret into the hook. The signature
//! signs no timestamp, so there is no tolerance to enforce.
//!
//! Everything it reads is in FireHydrant's documentation:
//! - <https://docs.firehydrant.com/docs/webhooks>: setting a webhook up,
//!   `fh-signature`, what fires one, the example payloads, a Signals
//!   alert's `status` and `decision`
//! - <https://docs.firehydrant.com/docs/incident-milestones-lifecycle-phases>:
//!   the milestones an incident starts at

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

use payload::{Alert, Incident, Link, Webhook};

mod payload;

/// The milestones an incident is opened at: `started` when it is opened
/// from an alert, `acknowledged` when someone declares it.
const OPENING_MILESTONES: [&str; 2] = ["started", "acknowledged"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("firehydrant", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents opened, moved to another milestone and resolved, and Signals alerts opened and resolved. Checks fh-signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret of the FireHydrant webhook")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "severities",
                "Incident severities (empty is every one; Signals alerts carry none and are always written)",
                InputType::String,
            )
            .placeholder("SEV1"),
        )
        .event("incident.opened", "An incident was opened")
        .event(
            "incident.milestone_changed",
            "An incident moved to another milestone (mitigated, a retrospective, closed, ...)",
        )
        .event("incident.resolved", "An incident was resolved")
        .event("alert.opened", "A Signals alert was opened")
        .event("alert.resolved", "A Signals alert was resolved")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = request.header("fh-signature").unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &request.body, signature) {
        return Output::reject("fh-signature is not the HMAC-SHA256 of the body under the secret");
    }
    let webhook = match serde_json::from_slice::<Webhook>(&request.body) {
        Ok(webhook) => webhook,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a FireHydrant webhook");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let out = match webhook.event.resource_type.as_str() {
        "incident" => incident(&webhook.data.incident, &input.input_strs("severities")),
        "signals_alerts" => alert(&webhook.data.alert),
        // A change event, or anything else.
        _ => None,
    };
    Output::accept(out.into_iter().collect())
}

/// The event of an incident at its current milestone, unless it has none or
/// its severity is not watched.
fn incident(d: &Incident, severities: &[&str]) -> Option<EventOut> {
    let milestone = d.current_milestone.as_str();
    if d.id.is_empty() || milestone.is_empty() {
        return None;
    }
    if !severities.is_empty()
        && !severities
            .iter()
            .any(|severity| severity.eq_ignore_ascii_case(&d.severity.slug))
    {
        return None;
    }
    let (name, verb, key) = if OPENING_MILESTONES.contains(&milestone) {
        ("incident.opened", "opened".to_owned(), "opened")
    } else if milestone == "resolved" {
        ("incident.resolved", "resolved".to_owned(), "resolved")
    } else {
        (
            "incident.milestone_changed",
            format!("moved to {milestone}"),
            milestone,
        )
    };
    let which = d
        .number
        .map_or_else(|| d.id.clone(), |number| format!("#{number}"));
    let channel = first_url(&d.channels);
    let bridge = first_url(&d.conference_bridges);
    let mut text = titled(&words(&["FireHydrant incident", &which, &verb]), &d.name);
    line(&mut text, "Milestone: ", milestone);
    line(&mut text, "Severity: ", &d.severity.slug);
    line(&mut text, "Priority: ", &d.priority.slug);
    line(&mut text, "Started: ", &d.started_at);
    line(&mut text, "Summary: ", &d.summary);
    line(&mut text, "Customer impact: ", &d.customer_impact_summary);
    line(&mut text, "Description: ", &d.description);
    for channel in &d.channels {
        line(
            &mut text,
            "Channel: ",
            &words(&[&channel.name, &channel.url]),
        );
    }
    for bridge in &d.conference_bridges {
        line(&mut text, "Bridge: ", &words(&[&bridge.name, &bridge.url]));
    }
    line(
        &mut text,
        "Internal status page: ",
        &d.private_status_page_url,
    );
    let out = EventOut::new(name, Value::String(text))
        .subject(&titled(&words(&["FireHydrant", &which, &verb]), &d.name))
        .dedup_key(format!("incident/{}/{key}", d.id));
    let out = faq(out, "Which incident?", &titled(&which, &d.name));
    let out = faq(out, "What is the incident id?", &d.id);
    let out = faq(out, "Which milestone is it at?", milestone);
    let out = faq(out, "What is the severity?", &d.severity.slug);
    let out = faq(out, "What is the priority?", &d.priority.slug);
    let out = faq(out, "Where do responders talk?", channel);
    Some(faq(out, "Where is the call?", bridge))
}

/// The event of a Signals alert opened or resolved; none for another
/// status.
fn alert(a: &Alert) -> Option<EventOut> {
    let verb @ ("opened" | "resolved") = a.status.as_str() else {
        return None;
    };
    if a.id.is_empty() {
        return None;
    }
    let mut text = titled(&words(&["FireHydrant alert", verb]), &a.summary);
    line(&mut text, "", &a.body);
    line(&mut text, "Started: ", &a.starts_at);
    line(&mut text, "Decision: ", &a.decision);
    let out = EventOut::new(format!("alert.{verb}"), Value::String(text))
        .subject(&titled(&words(&["FireHydrant alert", verb]), &a.summary))
        .dedup_key(format!("alert/{}/{verb}", a.id));
    let out = faq(out, "Which alert?", &a.summary);
    let out = faq(out, "What is the alert id?", &a.id);
    let out = faq(out, "What is its status?", &a.status);
    Some(faq(out, "What was decided?", &a.decision))
}

/// The URL of the first link that has one.
fn first_url(links: &[Link]) -> &str {
    links
        .iter()
        .map(|link| link.url.as_str())
        .find(|url| !url.is_empty())
        .unwrap_or_default()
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
