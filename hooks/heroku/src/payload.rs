// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Heroku app webhook notification the hook reads, as
//! <https://devcenter.heroku.com/articles/webhook-events> shows them for each
//! entity and <https://devcenter.heroku.com/articles/app-webhooks-schema>
//! describes the envelope. A field may be missing or `null`: either reads as
//! empty.

use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// A notification: what kind of resource it is about (`resource`), and the
/// resource as it is now (`data`), read by [`Build`], [`Release`] or
/// [`Dyno`] once the kind is known.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Notification {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) resource: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) actor: User,
    pub(crate) data: Value,
}

/// A build's `data` (`resource` `build`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Build {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) app: App,
    #[serde(deserialize_with = "nullable")]
    pub(crate) output_stream_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) stack: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) source_blob: SourceBlob,
    #[serde(deserialize_with = "nullable")]
    pub(crate) release: ReleaseRef,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
}

/// A release's `data` (`resource` `release`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Release {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    pub(crate) version: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) description: String,
    pub(crate) current: Option<bool>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) app: App,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
}

/// A dyno's `data` (`resource` `dyno`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Dyno {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) command: String,
    pub(crate) exit_status: Option<i64>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) size: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) release: ReleaseRef,
    #[serde(deserialize_with = "nullable")]
    pub(crate) app: App,
}

/// The app a resource belongs to.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct App {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

/// A Heroku user: the actor of a notification, the user of a build or
/// release.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct User {
    #[serde(deserialize_with = "nullable")]
    pub(crate) email: String,
}

/// The release a build made or a dyno runs.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct ReleaseRef {
    pub(crate) version: Option<u64>,
}

/// Where a build's source came from: `version` is the commit or other
/// version of the source, when it was given.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct SourceBlob {
    #[serde(deserialize_with = "nullable")]
    pub(crate) version: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
