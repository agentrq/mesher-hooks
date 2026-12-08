// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Opsgenie hook: for Opsgenie's outgoing Webhook integration, which
//! posts an alert's actions (created, acknowledged, closed, escalated, ...)
//! to a URL as JSON. Opsgenie does not sign these requests; the integration
//! lets a user add custom headers. So the integration is set up with the
//! registration's token in the custom header [`TOKEN_HEADER`], and the hook
//! takes a request only when that header holds the token.
//!
//! It writes one event an agent can act on for an alert created,
//! acknowledged, closed or escalated; each says what happened in a few
//! lines, has a subject and answers the questions an agent asks first. Any
//! other action (a note, a tag, a custom action, ...) is accepted and writes
//! nothing. A registration may watch alerts with some tags only.
//!
//! Opsgenie sends no delivery id: the dedup key is the alert id, the action
//! and the alert's `updatedAt` (an escalation: its escalation, the notified
//! recipient, its repeat count and time), so the same action posted twice
//! fires once.
//!
//! Opsgenie's documentation (Opsgenie is shut down on December 15, 2027;
//! <https://www.atlassian.com/software/opsgenie/migration>):
//! - <https://support.atlassian.com/opsgenie/docs/integrate-opsgenie-with-webhook/>:
//!   the integration, its alert actions and custom headers.
//! - <https://support.atlassian.com/opsgenie/docs/opsgenie-edge-connector-alert-action-data/>:
//!   the JSON body of every action, with examples (this crate's fixtures).

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde::Deserialize;
use serde_json::Value;

/// The custom header that carries the registration's token.
pub const TOKEN_HEADER: &str = "X-Hook-Token";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("opsgenie", env!("CARGO_PKG_VERSION"))
        .description(
            "Alerts: created, acknowledged, closed, escalated. Checks the X-Hook-Token custom \
             header.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the integration's custom header X-Hook-Token, with the token as its value",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "tags",
                "Alert tags, one of which the alert must have (empty is every alert; an \
                 escalation names no tags and always passes)",
                InputType::String,
            )
            .placeholder("critical, payments"),
        )
        .event("alert.created", "An alert was created")
        .event("alert.acknowledged", "An alert was acknowledged")
        .event("alert.closed", "An alert was closed")
        .event("alert.escalated", "An alert was escalated")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.header(TOKEN_HEADER).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("X-Hook-Token does not match the token");
    }
    let action = match serde_json::from_slice::<Body>(&input.request.body) {
        Ok(action) => action,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not an Opsgenie alert action");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let event = match action.action.as_str() {
        "Create" => ("alert.created", "created"),
        "Acknowledge" => ("alert.acknowledged", "acknowledged"),
        "Close" => ("alert.closed", "closed"),
        "Escalate" => return Output::accept(vec![action.escalated()]),
        _ => return Output::accept(Vec::new()),
    };
    if !tagged(&input.input_strs("tags"), &action.alert.tags) {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![action.event(event)])
}

/// Whether one of `tags` is in `list`; an empty list takes every alert.
fn tagged(list: &[&str], tags: &[String]) -> bool {
    list.is_empty()
        || tags
            .iter()
            .any(|tag| list.iter().any(|want| want.trim() == tag.trim()))
}

/// The body of an alert action, as far as the hook reads it. Every field is
/// optional: the docs' examples leave some out for some actions.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Body {
    action: String,
    alert: Alert,
    integration_name: String,
    escalation_id: String,
    escalation_name: String,
    escalation_notify: Notify,
    escalation_time: Value,
    repeat_count: Value,
}

/// The alert's fields the docs show.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Alert {
    #[serde(rename = "alertId")]
    id: String,
    tiny_id: String,
    message: String,
    alias: String,
    entity: String,
    source: String,
    username: String,
    priority: String,
    description: String,
    tags: Vec<String>,
    teams: Vec<String>,
    updated_at: Value,
}

/// Who an escalation notified: `entity` is user, group, team or schedule.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Notify {
    id: String,
    name: String,
    entity: String,
}

/// A number or a string as text; anything else is empty.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

impl Body {
    /// "Opsgenie alert #23", or by its id when the action gives no tiny id.
    fn name(&self) -> String {
        let alert = &self.alert;
        if !alert.tiny_id.is_empty() {
            format!("Opsgenie alert #{}", alert.tiny_id)
        } else if !alert.id.is_empty() {
            format!("Opsgenie alert {}", alert.id)
        } else {
            "An Opsgenie alert".to_owned()
        }
    }

    /// The event `name` for an alert that was `verb`.
    fn event(&self, (name, verb): (&str, &str)) -> EventOut {
        let alert = &self.alert;
        let mut head = format!("{} {verb}", self.name());
        if !alert.message.trim().is_empty() {
            head.extend([": ", alert.message.trim()]);
        }
        let mut lines = vec![head.clone()];
        let tags = alert.tags.join(", ");
        let teams = alert.teams.join(", ");
        for (label, value) in [
            ("Priority", alert.priority.as_str()),
            ("Alias", &alert.alias),
            ("Entity", &alert.entity),
            ("Source", &alert.source),
            ("Tags", &tags),
            ("Team ids", &teams),
            ("By", &alert.username),
            ("Integration", &self.integration_name),
            ("Description", &alert.description),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let mut key = [alert.id.as_str(), &self.action].join("/");
        let updated = text(&alert.updated_at);
        if !updated.is_empty() {
            key.extend(["/", &updated]);
        }
        let mut event = EventOut::new(name, Value::String(lines.join("\n")))
            .subject(&head)
            .dedup_key(key);
        for (q, a) in [
            ("Which alert?", &alert.id),
            ("What is its tiny id?", &alert.tiny_id),
            ("What is its alias?", &alert.alias),
            ("Which tags?", &tags),
            ("Who did it?", &alert.username),
            ("Which integration?", &self.integration_name),
        ] {
            if !a.is_empty() {
                event = event.faq(q, a.as_str());
            }
        }
        event
    }

    /// The `alert.escalated` event: its body names only the alert's id.
    fn escalated(&self) -> EventOut {
        let notify = &self.escalation_notify;
        let mut head = format!("{} escalated", self.name());
        if !self.escalation_name.is_empty() {
            head.extend([" by ", &self.escalation_name]);
        }
        let mut lines = vec![head.clone()];
        let notified = match (notify.name.as_str(), notify.entity.as_str()) {
            ("", _) => String::new(),
            (name, "") => name.to_owned(),
            (name, entity) => format!("{name} ({entity})"),
        };
        let repeat = text(&self.repeat_count);
        for (label, value) in [
            ("Notified", notified.as_str()),
            ("Repeat", &repeat),
            ("Integration", &self.integration_name),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let key = [
            self.alert.id.as_str(),
            &self.action,
            &self.escalation_id,
            &notify.id,
            &repeat,
            &text(&self.escalation_time),
        ]
        .join("/");
        let mut event = EventOut::new("alert.escalated", Value::String(lines.join("\n")))
            .subject(&head)
            .dedup_key(key);
        for (q, a) in [
            ("Which alert?", &self.alert.id),
            ("Which escalation?", &self.escalation_name),
            ("Who was notified?", &notified),
            ("Which integration?", &self.integration_name),
        ] {
            if !a.is_empty() {
                event = event.faq(q, a.as_str());
            }
        }
        event
    }
}

#[cfg(test)]
mod tests;
