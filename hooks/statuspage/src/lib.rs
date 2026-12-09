// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Statuspage hook: for Atlassian Statuspage's webhook notifications,
//! which a status page posts as JSON to each webhook subscriber's endpoint
//! when an incident (or a scheduled maintenance) is created or updated and
//! when a component changes status.
//!
//! Statuspage documents no signature, no custom headers and no basic auth
//! for these requests: a webhook subscriber is only an endpoint URL (and an
//! email). So the subscriber's URL carries the registration's token in the
//! query parameter [`TOKEN_PARAM`], and the hook takes a request only when
//! that parameter holds the token.
//!
//! Statuspage signs nothing, so the token is only as private as the
//! subscriber's URL: anyone who has it can post notifications that did not
//! happen. Keep it secret, as a password.
//!
//! It writes one event an agent can act on for an open incident updated, an
//! incident resolved, a maintenance started or completed, and a component
//! degraded or recovered; each says what happened in a few lines, has a
//! subject and answers the questions an agent asks first. Any other
//! notification (a maintenance scheduled or verifying, a component put
//! under maintenance, ...) is accepted and writes nothing.
//!
//! The body names no event and carries no delivery id: a component update
//! has its own id, the dedup key; an incident notification is keyed by the
//! incident's id, its status and its newest update's id, so the same
//! notification sent twice fires once.
//!
//! Statuspage's documentation:
//! - <https://support.atlassian.com/statuspage/docs/enable-webhook-notifications/>:
//!   turning webhooks on, what they are, and an example of each body (this
//!   crate's fixtures).
//! - <https://support.atlassian.com/statuspage/docs/notification-event-triggers/>:
//!   which incident, maintenance and component changes send a webhook.
//! - <https://developer.statuspage.io/>: the API; a webhook subscriber
//!   (`POST /pages/{page_id}/subscribers` with `endpoint` and `email`), and
//!   the values of an incident's `status` and a component's `status`.

use mesher_hook_sdk::{EventOut, HandleInput, Input, Manifest, Output, equal, svg_icon};
use serde::Deserialize;
use serde_json::Value;

mod time;

/// The query parameter of the subscriber's URL that carries the token.
pub const TOKEN_PARAM: &str = "token";

/// The component statuses an outage or a slowdown is.
const DEGRADED: [&str; 3] = ["degraded_performance", "partial_outage", "major_outage"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("statuspage", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents updated and resolved, maintenance started and completed, components \
             degraded and recovered. Checks a token in the subscriber's URL.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook subscriber's URL ends with &token= and this token (letters \
                 and digits, or URL-encoded). Statuspage signs nothing, so the token is only as \
                 private as that URL: anyone with it can post, so keep it secret",
            )
            .secret()
            .required(),
        )
        .event(
            "incident.updated",
            "An open incident was created or updated (investigating, identified or monitoring)",
        )
        .event("incident.resolved", "An incident was resolved")
        .event(
            "maintenance.started",
            "A scheduled maintenance is in progress",
        )
        .event(
            "maintenance.completed",
            "A scheduled maintenance was completed",
        )
        .event(
            "component.degraded",
            "A component turned to degraded performance, partial outage or major outage",
        )
        .event(
            "component.recovered",
            "A component went back to operational from degraded performance or an outage",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.query(TOKEN_PARAM).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("the URL's token parameter does not match the token");
    }
    let body = match serde_json::from_slice::<Body>(&input.request.body) {
        Ok(body) => body,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a Statuspage notification");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let event = match (&body.component_update, &body.incident) {
        (Some(update), _) => body.component_event(update),
        (None, Some(incident)) => body.incident_event(incident),
        (None, None) => {
            return Output::ignore("the body is neither a component nor an incident update");
        }
    };
    Output::accept(event.into_iter().collect())
}

/// A webhook's body, as far as the hook reads it: a component update
/// carries `component_update` and `component`, an incident update carries
/// `incident`. Every field is optional.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Body {
    page: Page,
    component_update: Option<ComponentUpdate>,
    component: Component,
    incident: Option<Incident>,
}

/// The status page the notification is from.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Page {
    id: String,
    status_description: String,
}

/// One change of a component's status.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ComponentUpdate {
    id: String,
    component_id: String,
    old_status: String,
    new_status: String,
    created_at: String,
}

/// The component that changed.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Component {
    id: String,
    name: String,
}

/// An incident or a scheduled maintenance, with its updates.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Incident {
    id: String,
    name: String,
    status: String,
    impact: String,
    shortlink: String,
    #[serde(rename = "incident_updates")]
    updates: Vec<IncidentUpdate>,
}

/// One update posted on an incident.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct IncidentUpdate {
    id: String,
    body: String,
    status: String,
    created_at: String,
}

/// `status` in words: `major_outage` is "major outage".
fn words(status: &str) -> String {
    status.replace('_', " ")
}

impl Incident {
    /// The updates, newest first: by the time they were created, else as
    /// listed (the docs' example lists the newest first).
    fn newest_first(&self) -> Vec<&IncidentUpdate> {
        let mut updates: Vec<(usize, &IncidentUpdate)> = self.updates.iter().enumerate().collect();
        updates.sort_by_key(|(index, update)| {
            (
                std::cmp::Reverse(time::rfc3339_seconds(&update.created_at)),
                *index,
            )
        });
        updates.into_iter().map(|(_, update)| update).collect()
    }

    /// Whether the newest update is a further one on a status the
    /// incident already had: it and the one before it both have the
    /// incident's status (each update has its own `status`). Such a
    /// notification does not start, resolve or complete anything again.
    fn already(&self, updates: &[&IncidentUpdate]) -> bool {
        matches!(updates, [newest, before, ..]
            if newest.status == self.status && before.status == self.status)
    }
}

impl Body {
    /// The event for a component update, if its new status is one the hook
    /// reports.
    fn component_event(&self, update: &ComponentUpdate) -> Option<EventOut> {
        let (name, verb) = if DEGRADED.contains(&update.new_status.as_str()) {
            (
                "component.degraded",
                format!("is {}", words(&update.new_status)),
            )
        } else if update.new_status == "operational"
            && DEGRADED.contains(&update.old_status.as_str())
        {
            ("component.recovered", "is operational again".to_owned())
        } else {
            return None;
        };
        let id = if update.component_id.is_empty() {
            &self.component.id
        } else {
            &update.component_id
        };
        let component = if self.component.name.trim().is_empty() {
            format!("Statuspage component {id}")
        } else {
            format!("Statuspage component {}", self.component.name.trim())
        };
        let head = format!("{component} {verb}");
        let change = format!(
            "{} → {}",
            words(&update.old_status),
            words(&update.new_status)
        );
        let mut lines = vec![head.clone()];
        for (label, value) in [
            ("Status", change.as_str()),
            ("At", &update.created_at),
            ("Page", &self.page.status_description),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let key = if update.id.is_empty() {
            ["component", id, &update.created_at, &update.new_status].join("/")
        } else {
            format!("component_update/{}", update.id)
        };
        let event = EventOut::new(name, Value::String(lines.join("\n")))
            .subject(&head)
            .dedup_key(key);
        Some(self.faqs(
            event,
            &[
                ("Which component?", id),
                ("What was its status before?", &words(&update.old_status)),
            ],
        ))
    }

    /// The event for an incident update, if its status is one the hook
    /// reports.
    fn incident_event(&self, incident: &Incident) -> Option<EventOut> {
        let (name, kind, verb) = match incident.status.as_str() {
            "investigating" | "identified" | "monitoring" => (
                "incident.updated",
                "incident",
                format!("updated: {}", incident.status),
            ),
            "resolved" | "in_progress" | "completed"
                if incident.already(&incident.newest_first()) =>
            {
                return None;
            }
            "resolved" => ("incident.resolved", "incident", "resolved".to_owned()),
            "in_progress" => ("maintenance.started", "maintenance", "started".to_owned()),
            "completed" => (
                "maintenance.completed",
                "maintenance",
                "completed".to_owned(),
            ),
            _ => return None,
        };
        let title = incident.name.trim();
        let mut head = format!("Statuspage {kind} {verb}");
        if !title.is_empty() {
            head.extend([": ", title]);
        }
        let newest = incident.newest_first().first().copied();
        let update = newest.map_or("", |update| update.body.trim());
        let mut lines = vec![head.clone()];
        for (label, value) in [
            ("Impact", incident.impact.as_str()),
            ("Update", update),
            ("Link", &incident.shortlink),
            ("Page", &self.page.status_description),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let newest_id = newest.map_or("", |update| update.id.as_str());
        let key = ["incident", &incident.id, &incident.status, newest_id].join("/");
        let event = EventOut::new(name, Value::String(lines.join("\n")))
            .subject(&head)
            .dedup_key(key);
        Some(self.faqs(
            event,
            &[
                ("Which incident?", &incident.id),
                ("What is its impact?", &incident.impact),
                ("Where is it shown?", &incident.shortlink),
            ],
        ))
    }

    /// `event` with the answers in `pairs` that are not empty, then the
    /// page's id.
    fn faqs(&self, mut event: EventOut, pairs: &[(&str, &str)]) -> EventOut {
        for (q, a) in pairs
            .iter()
            .chain([&("Which page?", self.page.id.as_str())])
        {
            if !a.is_empty() {
                event = event.faq(*q, *a);
            }
        }
        event
    }
}

#[cfg(test)]
mod tests;
