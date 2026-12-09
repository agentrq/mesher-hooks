// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Linear data change webhook the hook reads. The envelope is
//! in <https://linear.app/developers/webhooks.md#data-change-events-payload>;
//! `data` is the entity the docs point to in the Webhooks schema, whose types
//! Linear publishes in its SDK's
//! <https://github.com/linear/linear/blob/master/packages/sdk/src/schema.graphql>:
//! `IssueWebhookPayload`, `CommentWebhookPayload` and
//! `ProjectUpdateWebhookPayload` with their `TeamChildWebhookPayload`,
//! `UserChildWebhookPayload`, `WorkflowStateChildWebhookPayload`,
//! `IssueLabelChildWebhookPayload`, `CycleChildWebhookPayload`,
//! `IssueChildWebhookPayload` and `ProjectChildWebhookPayload`; an SLA
//! event's `IssueSlaWebhookPayload`, which holds the issue as `issueData`;
//! and the actor's
//! `UserActorWebhookPayload`, `OauthClientActorWebhookPayload` and
//! `IntegrationActorWebhookPayload`. A field may be missing or `null`: either
//! reads as empty.

use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

/// A delivery: what happened (`action`) to which kind of entity (`type`),
/// by whom (`actor`), the entity as it is now (`data`), and for an update
/// the previous values of the properties that changed (`updatedFrom`).
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "nullable")]
    pub(crate) action: String,
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) actor: Actor,
    pub(crate) data: Value,
    /// An `IssueSLA` event's issue, which it sends in place of `data`.
    pub(crate) issue_data: Value,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) updated_from: Map<String, Value>,
    #[serde(rename = "webhookTimestamp")]
    pub(crate) sent: Option<f64>,
}

/// Who made the change: a user (`name`, `email`), an OAuth client (`name`) or
/// an integration (`service`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Actor {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) email: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) service: String,
}

impl Actor {
    /// Their name, else their email, else the integration's service.
    pub(crate) fn name(&self) -> &str {
        [&self.name, &self.email, &self.service]
            .into_iter()
            .find(|name| !name.is_empty())
            .map_or("", String::as_str)
    }
}

/// An issue, as `data` of an `Issue` delivery.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Issue {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) identifier: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) description: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) priority_label: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) updated_at: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) team: Team,
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: State,
    #[serde(deserialize_with = "nullable")]
    pub(crate) assignee: User,
    #[serde(deserialize_with = "nullable")]
    pub(crate) labels: Vec<Label>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) cycle: Cycle,
    /// How its SLA's days are counted: `all` (calendar days) or
    /// `onlyBusinessDays`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) sla_type: String,
    /// When its SLA is breached.
    #[serde(deserialize_with = "nullable")]
    pub(crate) sla_breaches_at: String,
}

/// The cycle an issue is in.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Cycle {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) number: Option<f64>,
}

impl Cycle {
    /// Its name, else `Cycle <number>`; empty when it has neither (no
    /// cycle).
    pub(crate) fn label(&self) -> String {
        match (self.name.as_str(), self.number) {
            ("", Some(number)) => format!("Cycle {number}"),
            (name, _) => name.to_owned(),
        }
    }
}

/// A comment, as `data` of a `Comment` delivery: on an issue when it has an
/// `issueId`, else on a project or initiative update or a document.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Comment {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) body: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) issue_id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) issue: IssueRef,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
    #[serde(deserialize_with = "nullable")]
    pub(crate) updated_at: String,
}

/// A project update, as `data` of a `ProjectUpdate` delivery.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct ProjectUpdate {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) body: String,
    /// `onTrack`, `atRisk` or `offTrack`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) health: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
}

/// The project an update is about.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Project {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
}

/// The issue a comment is on.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct IssueRef {
    #[serde(deserialize_with = "nullable")]
    pub(crate) identifier: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) team: Team,
}

/// A team: its `key` (the `ENG` of `ENG-123`) and `name`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Team {
    #[serde(deserialize_with = "nullable")]
    pub(crate) key: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

/// A workflow state: its `name` (such as `In Progress`) and `type` (such as
/// `started`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct State {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub(crate) kind: String,
}

/// A Linear user.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct User {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) email: String,
}

impl User {
    /// Their name, else their email.
    pub(crate) fn name(&self) -> &str {
        if self.name.is_empty() {
            &self.email
        } else {
            &self.name
        }
    }
}

/// An issue label.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Label {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
