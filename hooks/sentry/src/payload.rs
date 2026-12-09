// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of Sentry's webhook payloads the hook reads, decoded as the Go
//! hook's structs are ([`gojson`]). Field names are matched folded:
//! upper case. The Go hook reads no substatus, activity alert or Seer run:
//! those fields are this hook's own, read the same way but leniently
//! ([`Decoder::lenient`]), so that a body the Go hook took is never refused
//! for one of them.

use gojson::{Decoder, Fields, Slice, Strings};

/// A delivery: what happened, who did it and what to.
#[derive(Debug, Default)]
pub(crate) struct Payload {
    pub(crate) action: String,
    pub(crate) actor: Actor,
    pub(crate) data: Data,
}

impl Fields for Payload {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ACTION" => d.string(&mut self.action),
            "ACTOR" => d.object(&mut self.actor),
            "DATA" => d.object(&mut self.data),
            _ => return false,
        }
        true
    }
}

/// Who did it.
#[derive(Debug, Default)]
pub(crate) struct Actor {
    pub(crate) name: String,
}

impl Fields for Actor {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "NAME" => d.string(&mut self.name),
            _ => return false,
        }
        true
    }
}

/// What it happened to: one of an issue, an error, an issue alert's event,
/// a metric alert, a comment, an activity alert or a Seer run.
#[derive(Debug, Default)]
pub(crate) struct Data {
    pub(crate) issue: Option<Issue>,
    pub(crate) error: Option<Event>,
    pub(crate) event: Option<Event>,
    pub(crate) triggered_rule: String,
    // A metric alert's.
    pub(crate) description_title: String,
    pub(crate) description_text: String,
    pub(crate) web_url: String,
    pub(crate) metric_alert: Option<MetricAlert>,
    // A comment's.
    pub(crate) comment: Option<String>,
    pub(crate) issue_id: String,
    pub(crate) project_slug: String,
    // An activity alert's, with its issue.
    pub(crate) activity: Option<Activity>,
    pub(crate) alert: Option<Alert>,
    // A Seer run's.
    pub(crate) run_id: String,
    pub(crate) group_id: String,
    pub(crate) root_cause: Option<RootCause>,
    pub(crate) solution: Option<Solution>,
    pub(crate) pull_requests: Slice<SeerPullRequest>,
    pub(crate) stop: Option<Stop>,
    pub(crate) failure_reason: String,
}

impl Fields for Data {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ISSUE" => d.pointer(&mut self.issue),
            "ERROR" => d.pointer(&mut self.error),
            "EVENT" => d.pointer(&mut self.event),
            "TRIGGERED_RULE" => d.string(&mut self.triggered_rule),
            "DESCRIPTION_TITLE" => d.string(&mut self.description_title),
            "DESCRIPTION_TEXT" => d.string(&mut self.description_text),
            "WEB_URL" => d.string(&mut self.web_url),
            "METRIC_ALERT" => d.pointer(&mut self.metric_alert),
            "COMMENT" => d.string_pointer(&mut self.comment),
            "ISSUE_ID" => d.id(&mut self.issue_id),
            "PROJECT_SLUG" => d.string(&mut self.project_slug),
            // The Go hook skips these: a value of another shape fails nothing.
            "ACTIVITY" => d.lenient(|d| d.pointer(&mut self.activity)),
            "ALERT" => d.lenient(|d| d.pointer(&mut self.alert)),
            "RUN_ID" => d.id(&mut self.run_id),
            "GROUP_ID" => d.id(&mut self.group_id),
            "ROOT_CAUSE" => d.lenient(|d| d.pointer(&mut self.root_cause)),
            "SOLUTION" => d.lenient(|d| d.pointer(&mut self.solution)),
            "PULL_REQUESTS" => d.lenient(|d| d.slice(&mut self.pull_requests, Decoder::object)),
            "STOP" => d.lenient(|d| d.pointer(&mut self.stop)),
            "FAILURE_REASON" => d.lenient(|d| d.string(&mut self.failure_reason)),
            _ => return false,
        }
        true
    }
}

/// A Sentry issue.
#[derive(Debug, Default)]
pub(crate) struct Issue {
    pub(crate) id: String,
    pub(crate) short_id: String,
    pub(crate) title: String,
    pub(crate) culprit: String,
    pub(crate) level: String,
    pub(crate) count: String,
    pub(crate) user_count: String,
    pub(crate) web_url: String,
    /// Why it has its status, such as `regressed` or `escalating`.
    pub(crate) substatus: String,
    /// The JSON of whom it is assigned to ([`Assignee`]), as it was sent.
    pub(crate) assigned_to: String,
    pub(crate) project: Project,
}

impl Fields for Issue {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ID" => d.id(&mut self.id),
            "SHORTID" => d.string(&mut self.short_id),
            "TITLE" => d.string(&mut self.title),
            "CULPRIT" => d.string(&mut self.culprit),
            "LEVEL" => d.string(&mut self.level),
            "COUNT" => d.id(&mut self.count),
            "USERCOUNT" => d.id(&mut self.user_count),
            "WEB_URL" => d.string(&mut self.web_url),
            "SUBSTATUS" => d.lenient(|d| d.string(&mut self.substatus)),
            "ASSIGNEDTO" => d.raw(&mut self.assigned_to),
            "PROJECT" => d.object(&mut self.project),
            _ => return false,
        }
        true
    }
}

/// An issue's project.
#[derive(Debug, Default)]
pub(crate) struct Project {
    pub(crate) slug: String,
}

impl Fields for Project {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "SLUG" => d.string(&mut self.slug),
            _ => return false,
        }
        true
    }
}

/// Whom an issue is assigned to: a user or a team.
#[derive(Debug, Default)]
pub(crate) struct Assignee {
    pub(crate) name: String,
    pub(crate) email: String,
}

impl Fields for Assignee {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "NAME" => d.string(&mut self.name),
            "EMAIL" => d.string(&mut self.email),
            _ => return false,
        }
        true
    }
}

/// An error event, as an error or an issue alert carries it.
#[derive(Debug, Default)]
pub(crate) struct Event {
    pub(crate) id: String,
    pub(crate) issue_id: String,
    pub(crate) title: String,
    pub(crate) culprit: String,
    pub(crate) level: String,
    pub(crate) url: String,
    pub(crate) web_url: String,
}

impl Event {
    /// The event's project slug, which its API URL names:
    /// `/api/0/projects/<org>/<project>/events/<id>/`; empty when it does
    /// not.
    pub(crate) fn project(&self) -> &str {
        self.url
            .split_once("/projects/")
            .and_then(|(_, rest)| rest.split('/').nth(1))
            .unwrap_or_default()
    }
}

impl Fields for Event {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "EVENT_ID" => d.string(&mut self.id),
            "ISSUE_ID" => d.id(&mut self.issue_id),
            "TITLE" => d.string(&mut self.title),
            "CULPRIT" => d.string(&mut self.culprit),
            "LEVEL" => d.string(&mut self.level),
            "URL" => d.string(&mut self.url),
            "WEB_URL" => d.string(&mut self.web_url),
            _ => return false,
        }
        true
    }
}

/// A metric alert.
#[derive(Debug, Default)]
pub(crate) struct MetricAlert {
    pub(crate) alert_rule: AlertRule,
}

impl Fields for MetricAlert {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ALERT_RULE" => d.object(&mut self.alert_rule),
            _ => return false,
        }
        true
    }
}

/// A metric alert's rule.
#[derive(Debug, Default)]
pub(crate) struct AlertRule {
    pub(crate) name: String,
    pub(crate) projects: Strings,
}

impl Fields for AlertRule {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "NAME" => d.string(&mut self.name),
            "PROJECTS" => d.strings(&mut self.projects),
            _ => return false,
        }
        true
    }
}

/// The issue activity an activity alert fired on.
#[derive(Debug, Default)]
pub(crate) struct Activity {
    /// Such as `seer_root_cause_completed`.
    pub(crate) kind: String,
    pub(crate) details: ActivityDetails,
}

impl Fields for Activity {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "TYPE" => d.string(&mut self.kind),
            "DETAILS" => d.object(&mut self.details),
            _ => return false,
        }
        true
    }
}

/// What an activity holds: a summary, or the pull requests Seer opened.
#[derive(Debug, Default)]
pub(crate) struct ActivityDetails {
    pub(crate) summary: String,
    pub(crate) pull_requests: Slice<RepoLink>,
}

impl Fields for ActivityDetails {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "SUMMARY" => d.string(&mut self.summary),
            "PULL_REQUESTS" => d.slice(&mut self.pull_requests, Decoder::object),
            _ => return false,
        }
        true
    }
}

/// A pull request an activity names: its repository and page.
#[derive(Debug, Default)]
pub(crate) struct RepoLink {
    pub(crate) repo_name: String,
    pub(crate) url: String,
}

impl Fields for RepoLink {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "REPO_NAME" => d.string(&mut self.repo_name),
            "URL" => d.string(&mut self.url),
            _ => return false,
        }
        true
    }
}

/// The alert an activity alert's webhook was sent for.
#[derive(Debug, Default)]
pub(crate) struct Alert {
    pub(crate) title: String,
    pub(crate) url: String,
    pub(crate) web_url: String,
}

impl Fields for Alert {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "TITLE" => d.string(&mut self.title),
            "URL" => d.string(&mut self.url),
            "WEB_URL" => d.string(&mut self.web_url),
            _ => return false,
        }
        true
    }
}

/// The root cause a Seer run found.
#[derive(Debug, Default)]
pub(crate) struct RootCause {
    pub(crate) one_line_description: String,
    pub(crate) relevant_repo: String,
}

impl Fields for RootCause {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ONE_LINE_DESCRIPTION" => d.string(&mut self.one_line_description),
            "RELEVANT_REPO" => d.string(&mut self.relevant_repo),
            _ => return false,
        }
        true
    }
}

/// The fix a Seer run proposes: a summary and the titles of its steps.
#[derive(Debug, Default)]
pub(crate) struct Solution {
    pub(crate) one_line_summary: String,
    pub(crate) steps: Slice<Step>,
}

impl Fields for Solution {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ONE_LINE_SUMMARY" => d.string(&mut self.one_line_summary),
            "STEPS" => d.slice(&mut self.steps, Decoder::object),
            _ => return false,
        }
        true
    }
}

/// One step of a Seer solution.
#[derive(Debug, Default)]
pub(crate) struct Step {
    pub(crate) title: String,
}

impl Fields for Step {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "TITLE" => d.string(&mut self.title),
            _ => return false,
        }
        true
    }
}

/// A pull request a Seer run opened, in one repository.
#[derive(Debug, Default)]
pub(crate) struct SeerPullRequest {
    pub(crate) repo_name: String,
    pub(crate) pull_request: PullRequest,
}

impl Fields for SeerPullRequest {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "REPO_NAME" => d.string(&mut self.repo_name),
            "PULL_REQUEST" => d.object(&mut self.pull_request),
            _ => return false,
        }
        true
    }
}

/// A pull request's page.
#[derive(Debug, Default)]
pub(crate) struct PullRequest {
    pub(crate) pr_url: String,
}

impl Fields for PullRequest {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "PR_URL" => d.string(&mut self.pr_url),
            _ => return false,
        }
        true
    }
}

/// Why a Seer run stopped early, and what to do about it.
#[derive(Debug, Default)]
pub(crate) struct Stop {
    pub(crate) reason: String,
    pub(crate) suggestion: String,
}

impl Fields for Stop {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "REASON" => d.string(&mut self.reason),
            "SUGGESTION" => d.string(&mut self.suggestion),
            _ => return false,
        }
        true
    }
}
