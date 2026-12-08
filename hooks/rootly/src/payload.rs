// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Rootly webhook delivery the hook reads, as
//! <https://docs.rootly.com/configuration/event-payloads.md> shows them. A
//! field may be missing or `null`: either reads as empty.

use serde::{Deserialize, Deserializer};

/// A delivery: what happened (`event`) and to what (`data`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "nullable")]
    pub(crate) event: Meta,
    #[serde(deserialize_with = "nullable")]
    pub(crate) data: Data,
}

/// The event's `id`, the same on every retry of a delivery, and its `type`,
/// such as `incident.created`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Meta {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub(crate) kind: String,
}

/// The event's `data`: an incident (`incident.*`) or an alert (`alert.*`),
/// whose fields the hook reads overlap in `id`, `summary` and `status`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Data {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) summary: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    // An incident's.
    pub(crate) sequential_id: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) private: bool,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) short_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) mitigation_message: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) resolution_message: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) cancellation_message: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) started_by: User,
    // An alert's.
    #[serde(deserialize_with = "nullable")]
    pub(crate) source: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) alert_urgency: Urgency,
    #[serde(deserialize_with = "nullable")]
    pub(crate) created_by: User,
}

/// A Rootly user.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct User {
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

/// An alert's urgency: its `name` (such as `High`) and its level
/// (`urgency`, such as `high`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Urgency {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) urgency: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
