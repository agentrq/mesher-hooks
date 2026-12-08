// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The New Relic hook: for a webhook destination of New Relic alerts that a
//! workflow notifies. New Relic does not sign its webhooks; the destination
//! can send `Bearer Token` authorization, `Authorization: Bearer <token>`, so
//! the destination is set up with the registration's token there, and the
//! hook takes a request only when the header holds it. The workflow's
//! payload is a Handlebars template of New Relic's variables: it is given
//! [`TEMPLATE`], and the hook reads only what that template writes.
//!
//! It writes one event an agent can act on for an issue that is activated,
//! acknowledged or closed, with a subject and the answers an agent asks
//! first. The template's `current_state` is worked out as the docs' own
//! xMatters template does it: closed when the issue has a close time, else
//! acknowledged when it has an acknowledge time, else open. The dedup key,
//! the issue id and that state, keeps the other updates a workflow sends
//! (priority changed, alert events added) from firing again. A registration
//! may watch some priorities or policies only; anything else is accepted and
//! writes nothing.
//!
//! New Relic's documentation:
//! - <https://docs.newrelic.com/docs/alerts/get-notified/notification-integrations/#webhook>:
//!   the webhook destination (endpoint URL; `Basic Authentication` or `Bearer
//!   Token`; custom headers), the payload as a Handlebars template, and the
//!   xMatters webhook template.
//! - <https://docs.newrelic.com/docs/alerts/get-notified/custom-variables-alert-event-workflows/>:
//!   the variables (`issueId`, `state`, `triggerEvent`, `issueTitle`,
//!   `priority`, `accumulations.policyName`, `accumulations.conditionName`,
//!   `entitiesData.names`, `accumulations.runbookUrl`, `issuePageUrl`,
//!   `acknowledgedBy`, `issueAcknowledgedAt`, `closedBy`, `issueClosedAt`,
//!   `issueUpdatedAt`, `workflowName`) and their values.
//! - <https://docs.newrelic.com/docs/alerts/get-notified/message-templates/>:
//!   the `json` helper and `#if` for attributes that may be missing.
//! - <https://docs.newrelic.com/docs/alerts/get-notified/alert-event-workflows/>:
//!   the notification triggers (activated, acknowledged, closed, priority
//!   changed, other updates).

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;

/// The payload to give the workflow's webhook, as is.
pub const TEMPLATE: &str = r#"{
  "issue_id": {{json issueId}},
  "current_state": {{#if issueClosedAt}}"closed"{{else if issueAcknowledgedAt}}"acknowledged"{{else}}"open"{{/if}},
  "state": {{json state}},
  "trigger_event": {{#if triggerEvent}}{{json triggerEvent}}{{else}}""{{/if}},
  "title": {{json issueTitle}},
  "priority": {{json priority}},
  "policies": {{#if accumulations.policyName}}{{json accumulations.policyName}}{{else}}[]{{/if}},
  "conditions": {{#if accumulations.conditionName}}{{json accumulations.conditionName}}{{else}}[]{{/if}},
  "entities": {{#if entitiesData}}{{#if entitiesData.names}}{{json entitiesData.names}}{{else}}[]{{/if}}{{else}}[]{{/if}},
  "runbooks": {{#if accumulations.runbookUrl}}{{json accumulations.runbookUrl}}{{else}}[]{{/if}},
  "issue_url": {{json issuePageUrl}},
  "acknowledged_by": {{#if acknowledgedBy}}{{json acknowledgedBy}}{{else}}""{{/if}},
  "acknowledged_at": {{#if issueAcknowledgedAt}}{{json issueAcknowledgedAt}}{{else}}""{{/if}},
  "closed_by": {{#if closedBy}}{{json closedBy}}{{else}}""{{/if}},
  "closed_at": {{#if issueClosedAt}}{{json issueClosedAt}}{{else}}""{{/if}},
  "updated_at": {{json issueUpdatedAt}},
  "workflow": {{#if workflowName}}{{json workflowName}}{{else}}""{{/if}}
}"#;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("newrelic", env!("CARGO_PKG_VERSION"))
        .description(
            "New Relic alert issues: activated, acknowledged, closed. Checks the Authorization \
             bearer token.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook destination's Bearer Token authorization",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "priorities",
                "Issue priorities (empty is every issue)",
                InputType::String,
            )
            .placeholder("CRITICAL, HIGH"),
        )
        .input(
            Input::array(
                "policies",
                "Alert policy names, one of which the issue must have (empty is every issue)",
                InputType::String,
            )
            .placeholder("Production services"),
        )
        .event("issue.activated", "An issue was activated")
        .event("issue.acknowledged", "An issue was acknowledged")
        .event("issue.closed", "An issue was closed")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input
        .request
        .header("Authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("Authorization is not \"Bearer <token>\" with the token");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON: give the workflow the hook's payload");
    };
    let issue = Issue::read(&body);
    let Some((name, verb)) = issue.event_name() else {
        return Output::accept(Vec::new());
    };
    if !any(
        &input.input_strs("priorities"),
        std::slice::from_ref(&issue.priority),
        true,
    ) || !any(&input.input_strs("policies"), &issue.policies, false)
    {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![issue.event(name, verb)])
}

/// Whether one of `have` is in `list` (in any case when `fold`); an empty
/// list takes everything.
fn any(list: &[&str], have: &[String], fold: bool) -> bool {
    list.is_empty()
        || have.iter().any(|value| {
            list.iter().any(|want| {
                let want = want.trim();
                if fold {
                    want.eq_ignore_ascii_case(value)
                } else {
                    want == value
                }
            })
        })
}

/// The field `name` of `body` as text: a string trimmed, a number written
/// out; anything else is empty.
fn text(body: &Value, name: &str) -> String {
    match body.get(name) {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

/// The non-empty strings of the array field `name` of `body`.
fn list(body: &Value, name: &str) -> Vec<String> {
    body.get(name)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// What [`TEMPLATE`] writes.
#[derive(Debug, Default)]
struct Issue {
    id: String,
    current_state: String,
    state: String,
    trigger_event: String,
    title: String,
    priority: String,
    policies: Vec<String>,
    conditions: Vec<String>,
    entities: Vec<String>,
    runbooks: Vec<String>,
    url: String,
    acknowledged_by: String,
    acknowledged_at: String,
    closed_by: String,
    closed_at: String,
    updated_at: String,
    workflow: String,
}

impl Issue {
    fn read(body: &Value) -> Self {
        Self {
            id: text(body, "issue_id"),
            current_state: text(body, "current_state"),
            state: text(body, "state"),
            trigger_event: text(body, "trigger_event"),
            title: text(body, "title"),
            priority: text(body, "priority"),
            policies: list(body, "policies"),
            conditions: list(body, "conditions"),
            entities: list(body, "entities"),
            runbooks: list(body, "runbooks"),
            url: text(body, "issue_url"),
            acknowledged_by: text(body, "acknowledged_by"),
            acknowledged_at: text(body, "acknowledged_at"),
            closed_by: text(body, "closed_by"),
            closed_at: text(body, "closed_at"),
            updated_at: text(body, "updated_at"),
            workflow: text(body, "workflow"),
        }
    }

    /// The event and its verb, if the issue is in a state of interest: an
    /// open issue only once it is activated (not while it is `CREATED`).
    fn event_name(&self) -> Option<(&'static str, &'static str)> {
        match self.current_state.as_str() {
            "open" if !self.state.eq_ignore_ascii_case("CREATED") => {
                Some(("issue.activated", "was activated"))
            }
            "acknowledged" => Some(("issue.acknowledged", "was acknowledged")),
            "closed" => Some(("issue.closed", "was closed")),
            _ => None,
        }
    }

    /// The event `name`: the issue `verb`.
    fn event(&self, name: &str, verb: &str) -> EventOut {
        let issue = if self.priority.is_empty() {
            "A New Relic issue".to_owned()
        } else {
            format!("A {} New Relic issue", self.priority)
        };
        let mut lines = vec![if self.title.is_empty() {
            format!("{issue} {verb}")
        } else {
            format!("{issue} {verb}: {}", self.title)
        }];
        let by = match name {
            "issue.acknowledged" => self.acknowledged_by.as_str(),
            "issue.closed" => self.closed_by.as_str(),
            _ => "",
        };
        let policies = self.policies.join(", ");
        let conditions = self.conditions.join(", ");
        let entities = self.entities.join(", ");
        let runbooks = self.runbooks.join(", ");
        for (label, value) in [
            ("By", by),
            ("Policies", &policies),
            ("Conditions", &conditions),
            ("Entities", &entities),
            ("Runbooks", &runbooks),
            ("Acknowledged", &self.acknowledged_at),
            ("Closed", &self.closed_at),
            ("Updated", &self.updated_at),
            ("Issue", &self.url),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let subject = if self.title.is_empty() {
            format!("New Relic issue {verb}")
        } else {
            format!("New Relic: {} {verb}", self.title)
        };
        let mut event = EventOut::new(name, Value::String(lines.join("\n"))).subject(&subject);
        if !self.id.is_empty() {
            event = event.dedup_key(format!("{}/{}", self.id, self.current_state));
        }
        for (q, a) in [
            ("Which issue?", self.id.as_str()),
            ("What is the priority?", &self.priority),
            ("Which policies?", &policies),
            ("Which conditions?", &conditions),
            ("Which entities?", &entities),
            ("Who did it?", by),
            ("Where is the issue?", &self.url),
            ("What sent it?", &self.trigger_event),
            ("Which workflow?", &self.workflow),
        ] {
            if !a.is_empty() {
                event = event.faq(q, a);
            }
        }
        event
    }
}

#[cfg(test)]
mod tests;
