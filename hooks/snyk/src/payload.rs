// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Snyk `project_snapshot/v0` payload the hook reads, as
//! <https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/webhooks-apis/webhooks>
//! documents them (its "Detailed example of a payload" for the project,
//! the organization and an issue). A field may be missing or `null`:
//! either reads as empty.

use serde::{Deserialize, Deserializer};

/// One test of a project: the project, its organization and the issues the
/// test found that the one before did not (`newIssues`), and those it no
/// longer found (`removedIssues`).
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Snapshot {
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) org: Org,
    #[serde(deserialize_with = "nullable")]
    pub(crate) new_issues: Vec<Issue>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) removed_issues: Vec<Issue>,
}

/// A project, as the Projects (v1) API answers it.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Project {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    /// When it was tested: this snapshot's time.
    #[serde(deserialize_with = "nullable")]
    pub(crate) last_tested_date: String,
    /// The project's page on Snyk.
    #[serde(deserialize_with = "nullable")]
    pub(crate) browse_url: String,
}

/// An organization, as the Organizations (v1) API answers it.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Org {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) slug: String,
}

/// A vulnerability or licence issue in a package.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Issue {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) pkg_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) pkg_versions: Vec<String>,
    #[serde(rename = "issueData", deserialize_with = "nullable")]
    pub(crate) data: IssueData,
    /// Ignored in Snyk: nobody needs to act on it.
    #[serde(deserialize_with = "nullable")]
    pub(crate) is_ignored: bool,
    #[serde(deserialize_with = "nullable")]
    pub(crate) fix_info: FixInfo,
}

/// What the issue is.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct IssueData {
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    /// `low`, `medium`, `high` or `critical`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) severity: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
}

/// How the issue can be fixed.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct FixInfo {
    #[serde(deserialize_with = "nullable")]
    pub(crate) nearest_fixed_in_version: String,
}

/// A `null` as the type's empty value.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
