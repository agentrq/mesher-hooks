// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Buildkite pipelines webhook the hook reads. The body is
//! `{"event", "build", "pipeline", "sender"}`, with `job` too for job
//! events (<https://buildkite.com/docs/apis/webhooks/pipelines/build-events.md>,
//! <https://buildkite.com/docs/apis/webhooks/pipelines/job-events.md>); the
//! build, job and pipeline are the REST API's objects
//! (<https://buildkite.com/docs/apis/rest-api/builds.md>), a webhook's build
//! without its jobs. A field may be missing or `null`: either reads as
//! empty.

use serde::{Deserialize, Deserializer};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    /// The event, such as `build.finished`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) event: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) build: Build,
    #[serde(deserialize_with = "nullable")]
    pub(crate) pipeline: Pipeline,
    /// Job events'.
    pub(crate) job: Option<Job>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Build {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) number: u64,
    /// `passed`, `failed`, `canceled` and others.
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
    /// Waiting on a block step: `state` keeps its last value then.
    #[serde(deserialize_with = "nullable")]
    pub(crate) blocked: bool,
    #[serde(deserialize_with = "nullable")]
    pub(crate) cancel_reason: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) message: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) commit: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) branch: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) web_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) creator: Named,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Pipeline {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) slug: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Job {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) step_key: String,
    /// `passed`, `failed`, `timed_out`, `canceled` and others.
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
    pub(crate) exit_status: Option<i64>,
    /// A failure its step allows: the build does not fail for it.
    #[serde(deserialize_with = "nullable")]
    pub(crate) soft_failed: bool,
    #[serde(deserialize_with = "nullable")]
    pub(crate) web_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) raw_log_url: String,
}

impl Job {
    /// The step's label, else its key.
    pub(crate) fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.step_key
        } else {
            &self.name
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Named {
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
