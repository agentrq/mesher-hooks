// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of an incident.io webhook the hook reads, as the schemas of
//! <https://docs.incident.io/openapi/webhooks.json> document them. A body is
//! `{"event_type": "<type>", "<type>": {..}}`: the event's data sits under a
//! key named like its type. A field may be missing or `null`: either reads
//! as empty.

use serde::{Deserialize, Deserializer};

/// An incident (`IncidentV2`, `WebhookIncidentV2`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Incident {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) reference: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) summary: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) permalink: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) mode: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) severity: Named,
    #[serde(rename = "incident_type", deserialize_with = "nullable")]
    pub(crate) kind: Named,
    #[serde(rename = "incident_status", deserialize_with = "nullable")]
    pub(crate) status: Status,
}

/// An incident's status changed (`IncidentWithStatusChangeV2`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct StatusChange {
    #[serde(deserialize_with = "nullable")]
    pub(crate) incident: Incident,
    #[serde(deserialize_with = "nullable")]
    pub(crate) previous_status: Status,
    #[serde(deserialize_with = "nullable")]
    pub(crate) new_status: Status,
    #[serde(deserialize_with = "nullable")]
    pub(crate) message: String,
}

/// A follow-up (`FollowUpV2`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct FollowUp {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) incident_id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) description: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) assignee: Named,
    #[serde(deserialize_with = "nullable")]
    pub(crate) priority: Named,
}

/// A private incident or follow-up: its id only (`WebhookPrivateResourceV2`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Private {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
}

/// A severity, incident type, user or priority: what it is called.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Named {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

/// An incident status (`IncidentStatusV2`): its name and its `category`
/// (`triage`, `declined`, `merged`, `canceled`, `live`, `learning`,
/// `closed` or `paused`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Status {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) category: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
