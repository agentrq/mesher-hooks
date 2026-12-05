// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of Sentry's webhook payloads the hook reads, decoded as the Go
//! hook's structs are ([`crate::gojson`]). Field names are matched folded:
//! upper case.

use crate::gojson::{Decoder, Fields, Strings};

/// A delivery: what happened, who did it and what to.
#[derive(Debug, Default)]
pub(crate) struct Payload {
    pub(crate) action: String,
    pub(crate) actor: Actor,
    pub(crate) data: Data,
}

impl Fields for Payload {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ACTION" => d.string(&mut self.action),
            "ACTOR" => d.object(&mut self.actor),
            "DATA" => d.object(&mut self.data),
            _ => return false,
        }
        true
    }
}

/// Who did it.
#[derive(Debug, Default)]
pub(crate) struct Actor {
    pub(crate) name: String,
}

impl Fields for Actor {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "NAME" => d.string(&mut self.name),
            _ => return false,
        }
        true
    }
}

/// What it happened to: one of an issue, an error, an issue alert's event,
/// a metric alert or a comment.
#[derive(Debug, Default)]
pub(crate) struct Data {
    pub(crate) issue: Option<Issue>,
    pub(crate) error: Option<Event>,
    pub(crate) event: Option<Event>,
    pub(crate) triggered_rule: String,
    // A metric alert's.
    pub(crate) description_title: String,
    pub(crate) description_text: String,
    pub(crate) web_url: String,
    pub(crate) metric_alert: Option<MetricAlert>,
    // A comment's.
    pub(crate) comment: Option<String>,
    pub(crate) issue_id: String,
    pub(crate) project_slug: String,
}

impl Fields for Data {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ISSUE" => d.pointer(&mut self.issue),
            "ERROR" => d.pointer(&mut self.error),
            "EVENT" => d.pointer(&mut self.event),
            "TRIGGERED_RULE" => d.string(&mut self.triggered_rule),
            "DESCRIPTION_TITLE" => d.string(&mut self.description_title),
            "DESCRIPTION_TEXT" => d.string(&mut self.description_text),
            "WEB_URL" => d.string(&mut self.web_url),
            "METRIC_ALERT" => d.pointer(&mut self.metric_alert),
            "COMMENT" => d.string_pointer(&mut self.comment),
            "ISSUE_ID" => d.id(&mut self.issue_id),
            "PROJECT_SLUG" => d.string(&mut self.project_slug),
            _ => return false,
        }
        true
    }
}

/// A Sentry issue.
#[derive(Debug, Default)]
pub(crate) struct Issue {
    pub(crate) id: String,
    pub(crate) short_id: String,
    pub(crate) title: String,
    pub(crate) culprit: String,
    pub(crate) level: String,
    pub(crate) count: String,
    pub(crate) user_count: String,
    pub(crate) web_url: String,
    /// The JSON of whom it is assigned to ([`Assignee`]), as it was sent.
    pub(crate) assigned_to: String,
    pub(crate) project: Project,
}

impl Fields for Issue {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ID" => d.id(&mut self.id),
            "SHORTID" => d.string(&mut self.short_id),
            "TITLE" => d.string(&mut self.title),
            "CULPRIT" => d.string(&mut self.culprit),
            "LEVEL" => d.string(&mut self.level),
            "COUNT" => d.id(&mut self.count),
            "USERCOUNT" => d.id(&mut self.user_count),
            "WEB_URL" => d.string(&mut self.web_url),
            "ASSIGNEDTO" => d.raw(&mut self.assigned_to),
            "PROJECT" => d.object(&mut self.project),
            _ => return false,
        }
        true
    }
}

/// An issue's project.
#[derive(Debug, Default)]
pub(crate) struct Project {
    pub(crate) slug: String,
}

impl Fields for Project {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "SLUG" => d.string(&mut self.slug),
            _ => return false,
        }
        true
    }
}

/// Whom an issue is assigned to: a user or a team.
#[derive(Debug, Default)]
pub(crate) struct Assignee {
    pub(crate) name: String,
    pub(crate) email: String,
}

impl Fields for Assignee {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "NAME" => d.string(&mut self.name),
            "EMAIL" => d.string(&mut self.email),
            _ => return false,
        }
        true
    }
}

/// An error event, as an error or an issue alert carries it.
#[derive(Debug, Default)]
pub(crate) struct Event {
    pub(crate) id: String,
    pub(crate) issue_id: String,
    pub(crate) title: String,
    pub(crate) culprit: String,
    pub(crate) level: String,
    pub(crate) url: String,
    pub(crate) web_url: String,
}

impl Event {
    /// The event's project slug, which its API URL names:
    /// `/api/0/projects/<org>/<project>/events/<id>/`; empty when it does
    /// not.
    pub(crate) fn project(&self) -> &str {
        self.url
            .split_once("/projects/")
            .and_then(|(_, rest)| rest.split('/').nth(1))
            .unwrap_or_default()
    }
}

impl Fields for Event {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "EVENT_ID" => d.string(&mut self.id),
            "ISSUE_ID" => d.id(&mut self.issue_id),
            "TITLE" => d.string(&mut self.title),
            "CULPRIT" => d.string(&mut self.culprit),
            "LEVEL" => d.string(&mut self.level),
            "URL" => d.string(&mut self.url),
            "WEB_URL" => d.string(&mut self.web_url),
            _ => return false,
        }
        true
    }
}

/// A metric alert.
#[derive(Debug, Default)]
pub(crate) struct MetricAlert {
    pub(crate) alert_rule: AlertRule,
}

impl Fields for MetricAlert {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ALERT_RULE" => d.object(&mut self.alert_rule),
            _ => return false,
        }
        true
    }
}

/// A metric alert's rule.
#[derive(Debug, Default)]
pub(crate) struct AlertRule {
    pub(crate) name: String,
    pub(crate) projects: Strings,
}

impl Fields for AlertRule {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "NAME" => d.string(&mut self.name),
            "PROJECTS" => d.strings(&mut self.projects),
            _ => return false,
        }
        true
    }
}
