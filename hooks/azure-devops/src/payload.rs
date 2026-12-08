// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of an Azure DevOps service hook event the hook reads, as the
//! sample payloads of
//! <https://learn.microsoft.com/en-us/azure/devops/service-hooks/events?view=azure-devops>
//! show them: `{"eventType", "resource", ...}`, the resource's shape chosen
//! by the event. A field may be missing or `null` (the subscription's
//! **Resource details to send** can be Minimal or None): either reads as
//! empty.

use serde::{Deserialize, Deserializer};
use serde_json::Value;

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Webhook {
    /// The event ID, such as `build.complete`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) event_type: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) resource: Value,
}

/// `build.complete`'s resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Build {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    #[serde(rename = "buildNumber", deserialize_with = "nullable")]
    pub(crate) number: String,
    /// `succeeded`, `partiallySucceeded`, `failed` and others.
    #[serde(deserialize_with = "nullable")]
    pub(crate) result: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) source_branch: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) source_version: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) definition: Named,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Named,
    #[serde(deserialize_with = "nullable")]
    pub(crate) repository: Named,
    #[serde(deserialize_with = "nullable")]
    pub(crate) requested_for: Identity,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(rename = "_links", deserialize_with = "nullable")]
    pub(crate) links: Links,
}

/// `ms.vss-pipelines.stage-state-changed-event`'s resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct StageEvent {
    #[serde(deserialize_with = "nullable")]
    pub(crate) stage: Stage,
    #[serde(deserialize_with = "nullable")]
    pub(crate) run: Run,
    #[serde(deserialize_with = "nullable")]
    pub(crate) pipeline: Named,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Stage {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) display_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) result: String,
    #[serde(rename = "_links", deserialize_with = "nullable")]
    pub(crate) links: Links,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Run {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

/// A pull request, the resource of `git.pullrequest.created` and the
/// `pullRequest` of a comment event.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct PullRequest {
    #[serde(deserialize_with = "nullable")]
    pub(crate) repository: Repository,
    #[serde(rename = "pullRequestId", deserialize_with = "nullable")]
    pub(crate) id: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) description: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) source_ref_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) target_ref_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) created_by: Identity,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(rename = "_links", deserialize_with = "nullable")]
    pub(crate) links: Links,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Repository {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Named,
}

/// `ms.vss-code.git-pullrequest-comment-event`'s resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct CommentEvent {
    #[serde(deserialize_with = "nullable")]
    pub(crate) comment: Comment,
    #[serde(deserialize_with = "nullable")]
    pub(crate) pull_request: PullRequest,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Comment {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) content: String,
    /// `text`, `codeChange`, `system` or `unknown`.
    #[serde(rename = "commentType", deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) author: Identity,
    #[serde(deserialize_with = "nullable")]
    pub(crate) published_date: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) last_content_updated_date: String,
}

/// `workitem.created`'s resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct WorkItem {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    /// Reference name to value, such as `System.Title`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) fields: serde_json::Map<String, Value>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(rename = "_links", deserialize_with = "nullable")]
    pub(crate) links: Links,
}

impl WorkItem {
    /// The field `name` as text: a string, a number, or an identity's
    /// `displayName`; else empty.
    pub(crate) fn field(&self, name: &str) -> String {
        match self.fields.get(name) {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Number(number)) => number.to_string(),
            Some(Value::Object(object)) => object
                .get("displayName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            _ => String::new(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Named {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Identity {
    #[serde(deserialize_with = "nullable")]
    pub(crate) display_name: String,
}

/// `_links`: the web page is `web` (builds, stages, pull requests) or
/// `html` (work items).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Links {
    #[serde(deserialize_with = "nullable")]
    pub(crate) web: Link,
    #[serde(deserialize_with = "nullable")]
    pub(crate) html: Link,
}

impl Links {
    /// The web page's address, else `fallback`.
    pub(crate) fn page<'a>(&'a self, fallback: &'a str) -> &'a str {
        [&self.web.href, &self.html.href]
            .into_iter()
            .find(|href| !href.is_empty())
            .map_or(fallback, String::as_str)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Link {
    #[serde(deserialize_with = "nullable")]
    pub(crate) href: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
