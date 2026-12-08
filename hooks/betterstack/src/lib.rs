// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Better Stack hook: for an **Incident webhook**, one of Better Stack's
//! outgoing webhooks (`trigger_type` `incident_change`), sent when an
//! incident starts, is acknowledged, resolved or reopened, or gets a
//! comment. Better Stack does not sign its webhooks: it offers basic
//! authentication and custom request headers, sent as written, and a
//! request body template whose `$VARIABLES` it fills in. So the webhook is
//! set up with the token of the registration in a custom header,
//! [`TOKEN_HEADER`], and with the body [`TEMPLATE`]: the hook takes a
//! request only when that header holds the token, and reads only what the
//! template writes. (The default body is described only in words, "the
//! incident under `data`, with what happened in `event`, such as
//! `started`", with no example, so the hook does not read it.)
//!
//! It writes one event an agent can act on for an incident that started
//! (a monitor or heartbeat went down, or a reopen), was acknowledged or was
//! resolved, from the incident's `$STATUS`, whose values are those of the
//! incident's `status` in the Incidents API: `Started`, `Acknowledged`,
//! `Resolved`. Each event says what happened in a few lines, has a subject
//! and answers the questions an agent asks first; the incident's id, status
//! and the time of that status keep a request sent twice from firing twice.
//! A comment (`$COMMENT_ID` is set) and any other status are accepted and
//! write nothing. A registration may watch some monitors only, by the
//! `$MONITOR_ID` of the incident.
//!
//! Better Stack's documentation:
//! - <https://betterstack.com/docs/uptime/webhooks/>: setting up an
//!   outgoing webhook (Incident webhook), when it is sent, the request
//!   template.
//! - <https://betterstack.com/docs/uptime/api/create-outgoing-webhook-integration/>:
//!   `trigger_type`, the event toggles, `custom_webhook_template_attributes`
//!   (`headers_template`, sent as written; `body_template` and its
//!   `incident_change` variables, `_ISO8601` times; `auth_username` /
//!   `auth_password`).
//! - <https://betterstack.com/docs/uptime/api/list-all-incidents/>: an
//!   incident's fields and the values of its `status`.

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;

/// The custom header that carries the registration's token.
pub const TOKEN_HEADER: &str = "X-Hook-Token";

/// The request body template to give the webhook, as is. Every value is a
/// string: Better Stack fills each `$VARIABLE` in as text.
pub const TEMPLATE: &str = r#"{
  "incident_id": "$INCIDENT_ID",
  "incident_url": "$INCIDENT_URL",
  "name": "$NAME",
  "status": "$STATUS",
  "cause": "$CAUSE",
  "url": "$URL",
  "monitor_id": "$MONITOR_ID",
  "resource_type": "$RESOURCE_TYPE",
  "resource_id": "$RESOURCE_ID",
  "team_name": "$TEAM_NAME",
  "started_at": "$STARTED_AT_ISO8601",
  "acknowledged_at": "$ACKNOWLEDGED_AT_ISO8601",
  "acknowledged_by": "$ACKNOWLEDGED_BY",
  "resolved_at": "$RESOLVED_AT_ISO8601",
  "resolved_by": "$RESOLVED_BY",
  "comment_id": "$COMMENT_ID"
}"#;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("betterstack", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents: started, acknowledged, resolved (a monitor or heartbeat down or up). \
             Checks the X-Hook-Token custom header.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook's custom header X-Hook-Token, with the token as its value",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "monitors",
                "Monitor ids (empty is every incident)",
                InputType::String,
            )
            .placeholder("123456, 234567"),
        )
        .event("incident.started", "An incident started")
        .event("incident.acknowledged", "An incident was acknowledged")
        .event("incident.resolved", "An incident was resolved")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.header(TOKEN_HEADER).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("X-Hook-Token does not match the token");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON: give the webhook the hook's body template");
    };
    let incident = Incident::read(&body);
    if !incident.comment_id.is_empty() {
        // A comment on the incident, not a change of its status.
        return Output::accept(Vec::new());
    }
    let Some(stage) = Stage::of(&incident.status) else {
        // `Validating`, `Unconfirmed`, or what the template does not write.
        return Output::accept(Vec::new());
    };
    let monitors = input.input_strs("monitors");
    if !monitors.is_empty() && !monitors.iter().any(|m| m.trim() == incident.monitor_id) {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![incident.event(stage)])
}

/// A status of interest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Started,
    Acknowledged,
    Resolved,
}

impl Stage {
    /// The stage of a `$STATUS`, in any letter case.
    fn of(status: &str) -> Option<Self> {
        [Self::Started, Self::Acknowledged, Self::Resolved]
            .into_iter()
            .find(|stage| stage.word().eq_ignore_ascii_case(status))
    }

    fn word(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
        }
    }
}

/// What [`TEMPLATE`] writes. A field missing, or neither a string nor a
/// number, is empty.
#[derive(Debug, Default)]
struct Incident {
    id: String,
    link: String,
    name: String,
    status: String,
    cause: String,
    url: String,
    monitor_id: String,
    resource_type: String,
    resource_id: String,
    team_name: String,
    started_at: String,
    acknowledged_at: String,
    acknowledged_by: String,
    resolved_at: String,
    resolved_by: String,
    comment_id: String,
}

impl Incident {
    fn read(body: &Value) -> Self {
        let field = |name: &str| match body.get(name) {
            Some(Value::String(text)) => text.trim().to_owned(),
            Some(Value::Number(number)) => number.to_string(),
            _ => String::new(),
        };
        Self {
            id: field("incident_id"),
            link: field("incident_url"),
            name: field("name"),
            status: field("status"),
            cause: field("cause"),
            url: field("url"),
            monitor_id: field("monitor_id"),
            resource_type: field("resource_type"),
            resource_id: field("resource_id"),
            team_name: field("team_name"),
            started_at: field("started_at"),
            acknowledged_at: field("acknowledged_at"),
            acknowledged_by: field("acknowledged_by"),
            resolved_at: field("resolved_at"),
            resolved_by: field("resolved_by"),
            comment_id: field("comment_id"),
        }
    }

    /// The event of the incident at `stage`.
    fn event(&self, stage: Stage) -> EventOut {
        let verb = stage.word();
        let (at, by) = match stage {
            Stage::Started => (&self.started_at, ""),
            Stage::Acknowledged => (&self.acknowledged_at, self.acknowledged_by.as_str()),
            Stage::Resolved => (&self.resolved_at, self.resolved_by.as_str()),
        };
        let incident = if self.id.is_empty() {
            "A Better Stack incident".to_owned()
        } else {
            format!("Better Stack incident {}", self.id)
        };
        let head = if self.name.is_empty() {
            format!("{incident} {verb}")
        } else {
            format!("{incident} {verb}: {}", self.name)
        };
        let mut lines = vec![if by.is_empty() {
            head
        } else {
            format!("{head} (by {by})")
        }];
        for (label, value) in [
            ("Cause", &self.cause),
            ("URL", &self.url),
            ("Started", &self.started_at),
            ("Acknowledged", &self.acknowledged_at),
            ("Resolved", &self.resolved_at),
            ("Team", &self.team_name),
            ("Link", &self.link),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let subject = if self.name.is_empty() {
            format!("{incident} {verb}")
        } else {
            format!("Better Stack {verb}: {}", self.name)
        };
        let mut event = EventOut::new(format!("incident.{verb}"), Value::String(lines.join("\n")))
            .subject(&subject);
        if !self.id.is_empty() {
            event = event.dedup_key(format!("{}/{verb}/{at}", self.id));
        }
        for (q, a) in [
            ("Which incident?", &self.id),
            ("What is the cause?", &self.cause),
            ("Which monitor?", &self.monitor_id),
            ("What raised it?", &self.resource_type),
            ("Which resource?", &self.resource_id),
            ("Which URL is checked?", &self.url),
            ("Which team?", &self.team_name),
            ("Where is the incident?", &self.link),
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
