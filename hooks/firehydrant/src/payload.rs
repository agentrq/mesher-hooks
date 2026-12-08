// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a FireHydrant webhook the hook reads, as
//! <https://docs.firehydrant.com/docs/webhooks> documents them (its
//! "Example Payloads"). A field may be missing or `null`: either reads as
//! empty.

use serde::{Deserialize, Deserializer};

/// A delivery: what happened (`event`) and to what (`data`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "nullable")]
    pub(crate) event: Event,
    #[serde(deserialize_with = "nullable")]
    pub(crate) data: Data,
}

/// The kind of thing a delivery is about (`resource_type`: `incident`,
/// `change_event`, `signals_alerts`) and what was done to it (`operation`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Event {
    #[serde(deserialize_with = "nullable")]
    pub(crate) operation: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) resource_type: String,
}

/// A delivery's `data`: an incident's holds `incident`, a Signals alert's
/// `alert`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Data {
    #[serde(deserialize_with = "nullable")]
    pub(crate) incident: Incident,
    #[serde(deserialize_with = "nullable")]
    pub(crate) alert: Alert,
}

/// An incident, as it stands after the change that sent it.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Incident {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    pub(crate) number: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) summary: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) description: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) customer_impact_summary: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) current_milestone: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) started_at: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) severity: Level,
    #[serde(deserialize_with = "nullable")]
    pub(crate) priority: Level,
    #[serde(rename = "incident_channels", deserialize_with = "nullable")]
    pub(crate) channels: Vec<Link>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) conference_bridges: Vec<Link>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) private_status_page_url: String,
}

/// An incident's severity or priority: `slug` is what it is called
/// (`SEV2`, `P3`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Level {
    #[serde(deserialize_with = "nullable")]
    pub(crate) slug: String,
}

/// An incident's chat channel or conference bridge.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Link {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
}

/// A Signals alert: `status` is `opened`, `acknowledged`, `resolved` or
/// `ignored`; `decision` what moved it there (`null` when it was created).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Alert {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) summary: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) body: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) decision: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) starts_at: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
