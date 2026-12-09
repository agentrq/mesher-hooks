// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of GitLab's webhook payloads the hook reads, one type per
//! `X-Gitlab-Event`, as
//! <https://docs.gitlab.com/user/project/integrations/webhook_events/>
//! shows them. Every field is optional: missing or `null` is empty.

use serde::{Deserialize, Deserializer};

/// `null` read as the type's empty value.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}

/// `project`, which every event the hook reads carries.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Project {
    #[serde(deserialize_with = "nullable")]
    pub(crate) path_with_namespace: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) web_url: String,
}

/// `user`: who did it.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct User {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) username: String,
}

/// A commit's `author`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Author {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

/// A commit in a push, a pipeline or a release.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Commit {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) author: Author,
}

/// A label.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Label {
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
}

/// `Push Hook`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Push {
    #[serde(deserialize_with = "nullable")]
    pub(crate) r#ref: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user_username: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) commits: Vec<Commit>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) total_commits_count: i64,
}

/// `Pipeline Hook`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Pipeline {
    #[serde(deserialize_with = "nullable")]
    pub(crate) object_attributes: PipelineAttributes,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) commit: Commit,
    #[serde(deserialize_with = "nullable")]
    pub(crate) builds: Vec<Build>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct PipelineAttributes {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: i64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) r#ref: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) tag: bool,
    #[serde(deserialize_with = "nullable")]
    pub(crate) sha: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
}

/// A job of a pipeline, in `builds`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Build {
    #[serde(deserialize_with = "nullable")]
    pub(crate) stage: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) failure_reason: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) allow_failure: bool,
}

/// `Job Hook`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Job {
    #[serde(deserialize_with = "nullable")]
    pub(crate) r#ref: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) tag: bool,
    #[serde(deserialize_with = "nullable")]
    pub(crate) sha: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) build_id: i64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) build_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) build_stage: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) build_status: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) build_allow_failure: bool,
    #[serde(deserialize_with = "nullable")]
    pub(crate) build_failure_reason: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) pipeline_id: i64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
}

/// `Merge Request Hook`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct MergeRequest {
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) object_attributes: MergeRequestAttributes,
    #[serde(deserialize_with = "nullable")]
    pub(crate) changes: Changes,
    #[serde(deserialize_with = "nullable")]
    pub(crate) reviewers: Vec<Reviewer>,
}

/// A reviewer of a merge request.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Reviewer {
    #[serde(deserialize_with = "nullable")]
    pub(crate) username: String,
    /// Whether the review was asked again, in `changes.reviewers`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) re_requested: bool,
    /// The review's state: `unreviewed`, `review_started`, `reviewed`,
    /// `requested_changes`, `approved` or `unapproved`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct MergeRequestAttributes {
    #[serde(deserialize_with = "nullable")]
    pub(crate) iid: i64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) action: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) source_branch: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) target_branch: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) draft: bool,
}

/// A merge request's `changes`: what the action changed.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Changes {
    #[serde(deserialize_with = "nullable")]
    pub(crate) labels: Change<Label>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) reviewers: Change<Reviewer>,
}

/// A list before and after a change. GitLab documents `changes` entries as
/// `{"previous": …, "current": …}` but shows `reviewers` as the pair
/// `[previous, current]`: both are read.
#[derive(Debug, Default)]
pub(crate) struct Change<T> {
    pub(crate) previous: Vec<T>,
    pub(crate) current: Vec<T>,
}

impl<'de, T: Deserialize<'de> + Default> Deserialize<'de> for Change<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Form<T> {
            Object {
                #[serde(default, deserialize_with = "nullable")]
                previous: Vec<T>,
                #[serde(default, deserialize_with = "nullable")]
                current: Vec<T>,
            },
            Pair(Vec<Vec<T>>),
        }
        Ok(match Form::deserialize(input)? {
            Form::Object { previous, current } => Self { previous, current },
            Form::Pair(pair) => {
                let mut pair = pair.into_iter();
                let previous = pair.next().unwrap_or_default();
                let current = pair.next().unwrap_or_default();
                Self { previous, current }
            }
        })
    }
}

/// `Issue Hook`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Issue {
    #[serde(deserialize_with = "nullable")]
    pub(crate) object_kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) object_attributes: IssueAttributes,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct IssueAttributes {
    #[serde(deserialize_with = "nullable")]
    pub(crate) iid: i64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) action: String,
}

/// `Release Hook`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Release {
    #[serde(deserialize_with = "nullable")]
    pub(crate) action: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) tag: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) commit: Commit,
}

/// `Note Hook`: a comment.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Note {
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) object_attributes: NoteAttributes,
    /// The merge request commented on, for `noteable_type` `MergeRequest`.
    pub(crate) merge_request: Option<NoteMergeRequest>,
    /// The issue commented on, for `noteable_type` `Issue`.
    pub(crate) issue: Option<NoteIssue>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct NoteAttributes {
    #[serde(deserialize_with = "nullable")]
    pub(crate) note: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) noteable_type: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) action: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct NoteMergeRequest {
    #[serde(deserialize_with = "nullable")]
    pub(crate) iid: i64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) source_branch: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) target_branch: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct NoteIssue {
    #[serde(deserialize_with = "nullable")]
    pub(crate) iid: i64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
}

/// `Deployment Hook`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Deployment {
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    #[serde(rename = "deployment_id", deserialize_with = "nullable")]
    pub(crate) id: i64,
    #[serde(deserialize_with = "nullable")]
    pub(crate) deployable_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) environment: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) environment_external_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) short_sha: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) commit_url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) commit_title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: User,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
}

/// `Tag Push Hook`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct TagPush {
    #[serde(deserialize_with = "nullable")]
    pub(crate) r#ref: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) before: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) after: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) message: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user_username: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
}

/// `Vulnerability Hook`. It names no user, and its project only by id.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Vulnerability {
    #[serde(deserialize_with = "nullable")]
    pub(crate) object_attributes: VulnerabilityAttributes,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct VulnerabilityAttributes {
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) severity: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) report_type: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) location: Location,
    #[serde(deserialize_with = "nullable")]
    pub(crate) identifiers: Vec<Identifier>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Location {
    #[serde(deserialize_with = "nullable")]
    pub(crate) file: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Identifier {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}
