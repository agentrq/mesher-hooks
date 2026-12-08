// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! A Render webhook notification as <https://render.com/docs/webhooks.md>
//! ("Request body") documents it: a thin payload naming the event's type,
//! when it happened, and in `data` the event's id, its service and, for
//! some types, a status. A field may be missing or `null`: either reads as
//! empty.

use serde::{Deserialize, Deserializer};

/// One notification.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Notification {
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) timestamp: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) data: Data,
}

/// A notification's `data`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Data {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) service_id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) service_name: String,
    /// `succeeded`, `failed` or `canceled`, for `build_ended`,
    /// `deploy_ended`, `cron_job_run_ended` and `job_run_ended` only.
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
