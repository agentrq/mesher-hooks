// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a PagerDuty V3 webhook the hook reads, as
//! <https://docs.pagerduty.com/developer/webhooks-overview> documents them.
//! A field may be missing or `null`: either reads as empty.

use serde::{Deserialize, Deserializer};

/// A delivery: one event, by design.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "nullable")]
    pub(crate) event: Event,
}

/// What happened (`event_type`), who did it (`agent`, `null` for
/// automation) and what to (`data`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Event {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(rename = "event_type", deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) agent: Reference,
    #[serde(deserialize_with = "nullable")]
    pub(crate) data: Data,
}

/// An event's `data`: an incident (`data.type` `incident`) or a note
/// (`incident_note`), whose fields do not overlap but for `id`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Data {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    // An incident's.
    pub(crate) number: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) urgency: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) html_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) service: Reference,
    #[serde(deserialize_with = "nullable")]
    pub(crate) assignees: Vec<Reference>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) escalation_policy: Reference,
    #[serde(deserialize_with = "nullable")]
    pub(crate) priority: Reference,
    // A note's.
    #[serde(deserialize_with = "nullable")]
    pub(crate) incident: Reference,
    #[serde(deserialize_with = "nullable")]
    pub(crate) content: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) trimmed: bool,
}

/// A reference to a user, service, escalation policy, priority or
/// incident.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Reference {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) summary: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) html_url: String,
}

impl Reference {
    /// What it is called (`summary`), else its id.
    pub(crate) fn name(&self) -> &str {
        if self.summary.is_empty() {
            &self.id
        } else {
            &self.summary
        }
    }
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
