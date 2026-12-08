// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The incident.io hook: for an endpoint in incident.io's Settings →
//! Webhooks. It takes a request signed the way Svix, which delivers
//! incident.io's webhooks, signs (`webhook-id`, `webhook-timestamp`,
//! `webhook-signature`; see [`auth`]) and writes one event an agent can act
//! on, not incident.io's payload as it came: an incident created, its status
//! changed, or resolved (moved into a post-incident or closed status), or a
//! follow-up created. Each says what happened in a few lines, has a subject
//! and answers the questions an agent asks first; `webhook-id`, the same
//! when Svix sends a message again and signed with the body, keeps it from
//! firing twice. A registration may watch some severities or incident types
//! only; anything else is accepted and writes nothing.
//!
//! Private incidents and their follow-ups come with their id only: the
//! event says so, and a registration that watches some severities or types
//! skips them, as it does follow-ups, whose payload names neither.
//!
//! Set up an endpoint with the hook's URL, subscribe it to the event types
//! below, and paste its **Signing secret** (`whsec_…`). It needs no custom
//! header.
//!
//! - `public_incident.incident_created_v2`,
//!   `private_incident.incident_created_v2` → `incident.created`
//! - `public_incident.incident_status_updated_v2` →
//!   `incident.status_changed`, or `incident.resolved`
//! - `public_incident.follow_up_created_v2`,
//!   `private_incident.follow_up_created_v2` → `follow_up.created`
//!
//! Everything it reads is in incident.io's documentation:
//! - <https://docs.incident.io/api-reference/webhooks>: Svix, the signature
//!   headers, private resources carrying their id only
//! - <https://docs.incident.io/openapi/webhooks.json>: every event type, its
//!   schema and example (one page each under
//!   <https://docs.incident.io/api-reference/incident-v2/created-public> and
//!   its neighbours)
//! - <https://docs.incident.io/incidents/lifecycle>: triage, active and
//!   post-incident statuses
//! - <https://docs.svix.com/receiving/verifying-payloads/how-manual>: what
//!   is signed, the `whsec_` secret, `webhook-id` the same on a resend

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use payload::{FollowUp, Incident, Private, StatusChange};

mod auth;
mod payload;

/// The status categories of an incident whose impact is over: post-incident
/// (`learning`) and `closed`.
const RESOLVED: [&str; 2] = ["learning", "closed"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("incident-io", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents created, changing status and resolved, and follow-ups created. Checks webhook-signature (Svix).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("signingSecret", "Signing secret of the incident.io webhook endpoint")
                .from_provider()
                .required()
                .placeholder("whsec_…"),
        )
        .input(
            Input::array(
                "severities",
                "Severity names (empty is every severity; private incidents and follow-ups are skipped when set)",
                InputType::String,
            )
            .placeholder("Critical, Major"),
        )
        .input(
            Input::array(
                "incidentTypes",
                "Incident type names (empty is every type; private incidents and follow-ups are skipped when set)",
                InputType::String,
            )
            .placeholder("Production Outage"),
        )
        .event("incident.created", "An incident was created")
        .event("incident.status_changed", "An incident moved to another status")
        .event(
            "incident.resolved",
            "An incident moved into a post-incident or closed status",
        )
        .event("follow_up.created", "A follow-up was created on an incident")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("signingSecret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request, &input.now) {
        return Output::reject(reason);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Value::Object(mut body) = body else {
        return Output::ignore("the body is not an incident.io webhook");
    };
    let kind = match body.get("event_type") {
        Some(Value::String(kind)) => kind.clone(),
        _ => return Output::ignore("the body has no event_type"),
    };
    let filter = Filter {
        severities: input.input_strs("severities"),
        types: input.input_strs("incidentTypes"),
    };
    let out = match kind.as_str() {
        "public_incident.incident_created_v2" => data(&mut body, &kind)
            .map(|incident: Incident| filter.watches(&incident).then(|| created(&incident))),
        "public_incident.incident_status_updated_v2" => {
            data(&mut body, &kind).map(|change: StatusChange| {
                filter
                    .watches(&change.incident)
                    .then(|| status_changed(&change))
            })
        }
        "public_incident.follow_up_created_v2" => data(&mut body, &kind)
            .map(|follow_up: FollowUp| filter.is_empty().then(|| follow_up_created(&follow_up))),
        "private_incident.incident_created_v2" => data(&mut body, &kind)
            .map(|private: Private| filter.is_empty().then(|| private_incident(&private))),
        "private_incident.follow_up_created_v2" => data(&mut body, &kind)
            .map(|private: Private| filter.is_empty().then(|| private_follow_up(&private))),
        // The other event types.
        _ => Some(None),
    };
    match out {
        None => Output::ignore(format!("the body is not an incident.io {kind} webhook")),
        Some(None) => Output::accept(Vec::new()),
        Some(Some(out)) => {
            let key = request.header("webhook-id").unwrap_or_default();
            Output::accept(vec![out.dedup_key(key)])
        }
    }
}

/// The data of an event of type `kind`, which sits under the key `kind`;
/// `None` when it is missing or not of that shape.
fn data<T: DeserializeOwned>(body: &mut Map<String, Value>, kind: &str) -> Option<T> {
    serde_json::from_value(body.remove(kind)?).ok()
}

/// The severities and incident types a registration watches, by name; an
/// empty list watches every one.
#[derive(Debug)]
struct Filter<'a> {
    severities: Vec<&'a str>,
    types: Vec<&'a str>,
}

impl Filter<'_> {
    /// Whether it watches everything, so also what names neither.
    fn is_empty(&self) -> bool {
        self.severities.is_empty() && self.types.is_empty()
    }

    /// Whether it watches `incident`.
    fn watches(&self, incident: &Incident) -> bool {
        let one_of = |list: &[&str], name: &str| list.is_empty() || list.contains(&name);
        one_of(&self.severities, &incident.severity.name)
            && one_of(&self.types, &incident.kind.name)
    }
}

/// The event of an incident created.
fn created(incident: &Incident) -> EventOut {
    let mut text = head(incident, "created");
    line(&mut text, "Status: ", &incident.status.name);
    details(&mut text, incident);
    let out = EventOut::new("incident.created", Value::String(text))
        .subject(&subject(incident, "created"));
    incident_faq(out, incident)
}

/// The event of an incident's status changed: `incident.resolved` when it
/// moved into a post-incident or closed status from any other, else
/// `incident.status_changed`.
fn status_changed(change: &StatusChange) -> EventOut {
    let (from, to) = (&change.previous_status, &change.new_status);
    let resolved =
        RESOLVED.contains(&to.category.as_str()) && !RESOLVED.contains(&from.category.as_str());
    let (name, verb) = if resolved {
        ("incident.resolved", "resolved")
    } else {
        ("incident.status_changed", "status changed")
    };
    let incident = &change.incident;
    let mut text = head(incident, verb);
    line(&mut text, "Status: ", &arrow(&from.name, &to.name));
    line(&mut text, "Update: ", &change.message);
    details(&mut text, incident);
    let out = EventOut::new(name, Value::String(text)).subject(&subject(incident, verb));
    faq(
        incident_faq(out, incident),
        "What was the status before?",
        &from.name,
    )
}

/// The event of a follow-up created.
fn follow_up_created(follow_up: &FollowUp) -> EventOut {
    let mut text = titled(
        &words(&[
            "incident.io follow-up created on incident",
            &follow_up.incident_id,
        ]),
        &follow_up.title,
    );
    line(&mut text, "", &follow_up.description);
    line(&mut text, "Status: ", &follow_up.status);
    line(&mut text, "Priority: ", &follow_up.priority.name);
    line(&mut text, "Assigned to: ", &follow_up.assignee.name);
    let out = EventOut::new("follow_up.created", Value::String(text))
        .subject(&titled("incident.io follow-up", &follow_up.title));
    let out = faq(out, "What is the follow-up id?", &follow_up.id);
    let out = faq(out, "What is the incident id?", &follow_up.incident_id);
    let out = faq(out, "Who is it assigned to?", &follow_up.assignee.name);
    faq(out, "What is the priority?", &follow_up.priority.name)
}

/// The event of a private incident created, of which only the id is sent.
fn private_incident(private: &Private) -> EventOut {
    let text = private_text("A private incident was created in incident.io", private);
    let out = EventOut::new("incident.created", Value::String(text))
        .subject("incident.io private incident created");
    faq(out, "What is the incident id?", &private.id)
}

/// The event of a follow-up created on a private incident, of which only
/// the id is sent.
fn private_follow_up(private: &Private) -> EventOut {
    let text = private_text(
        "A follow-up was created on a private incident in incident.io",
        private,
    );
    let out = EventOut::new("follow_up.created", Value::String(text))
        .subject("incident.io follow-up on a private incident");
    faq(out, "What is the follow-up id?", &private.id)
}

/// What a private resource's event says: `what`, its id, and where the rest
/// is.
fn private_text(what: &str, private: &Private) -> String {
    let mut text = what.to_owned();
    line(&mut text, "Id: ", &private.id);
    text.push_str(
        "\nThe webhook carries its id only: read it with an API key that can see private incidents.",
    );
    text
}

/// The first line of an incident's event: what happened to it, and its name.
fn head(incident: &Incident, verb: &str) -> String {
    titled(
        &words(&["incident.io incident", reference(incident), verb]),
        &incident.name,
    )
}

/// An incident's subject.
fn subject(incident: &Incident, verb: &str) -> String {
    titled(
        &words(&["incident.io", reference(incident), verb]),
        &incident.name,
    )
}

/// The lines every incident's event ends with.
fn details(text: &mut String, incident: &Incident) {
    line(text, "Severity: ", &incident.severity.name);
    line(text, "Type: ", &incident.kind.name);
    if incident.mode != "standard" {
        line(text, "Mode: ", &incident.mode);
    }
    line(text, "", &incident.summary);
    line(text, "", &incident.permalink);
}

/// `out` with the questions about `incident` answered.
fn incident_faq(out: EventOut, incident: &Incident) -> EventOut {
    let out = faq(out, "Which incident?", &incident.permalink);
    let out = faq(out, "What is the incident id?", &incident.id);
    let out = faq(out, "What is the reference?", &incident.reference);
    let out = faq(out, "What is the severity?", &incident.severity.name);
    let out = faq(out, "What is the status?", &incident.status.name);
    faq(out, "What type of incident?", &incident.kind.name)
}

/// What an incident is called across incident.io (`INC-123`), else its id.
fn reference(incident: &Incident) -> &str {
    if incident.reference.is_empty() {
        &incident.id
    } else {
        &incident.reference
    }
}

/// `from → to`, or whichever of them there is.
fn arrow(from: &str, to: &str) -> String {
    match (from, to) {
        ("", to) => to.to_owned(),
        (from, "") => from.to_owned(),
        (from, to) => format!("{from} → {to}"),
    }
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
        text.extend(["\n", label, value]);
    }
}

/// `out` with the question `q` answered `a`, when there is an answer.
fn faq(out: EventOut, q: &str, a: &str) -> EventOut {
    if a.is_empty() { out } else { out.faq(q, a) }
}

#[cfg(test)]
mod tests;
