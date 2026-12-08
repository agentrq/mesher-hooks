// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of an HCP Terraform generic notification the hook reads
//! (<https://developer.hashicorp.com/terraform/cloud-docs/api-docs/notification-configurations/workspace#notification-payload>):
//! a run notification (`notifications`, one event per item) or a workspace
//! notification (`trigger_scope`, `trigger`, `details`). A field may be
//! missing or `null` (the test payload has no run or workspace): either
//! reads as empty.

use serde::{Deserialize, Deserializer};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Body {
    // Run notifications.
    #[serde(deserialize_with = "nullable")]
    pub(crate) run_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) run_id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) run_message: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) run_created_by: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) workspace_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) organization_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) notifications: Vec<RunNotification>,
    // Workspace notifications.
    /// `assessment` or `workspace`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) trigger_scope: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) trigger: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) message: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) details: Details,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct RunNotification {
    #[serde(deserialize_with = "nullable")]
    pub(crate) message: String,
    /// The run's state, such as `run:errored`, or `verification`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) trigger: String,
    /// The configured trigger that fired, such as `run:run_canceled`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) trigger_type: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) run_status: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) run_updated_at: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) run_updated_by: String,
}

/// A health assessment notification's `details`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Details {
    #[serde(deserialize_with = "nullable")]
    pub(crate) new_assessment_result: Assessment,
    #[serde(deserialize_with = "nullable")]
    pub(crate) workspace_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) organization_name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Assessment {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) resources_drifted: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) resources_undrifted: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) checks_passed: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) checks_failed: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) checks_errored: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) checks_unknown: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) created_at: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
