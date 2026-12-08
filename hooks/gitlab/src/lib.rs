// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The GitLab hook, for a project's or a group's webhook. It checks the
//! webhook's signing token (`webhook-signature`, recommended) or its secret
//! token (`X-Gitlab-Token`) and writes events an agent can act on, not
//! GitLab's payloads as they come: `pipeline.failed`, `pipeline.succeeded`,
//! `job.failed`, `mr.opened`, `mr.review_requested`, `mr.labeled`,
//! `issue.opened`, `release.created` and `push`. Optional inputs narrow them
//! by project, branch, label and user; `webhook-id` (or, before GitLab 19.0,
//! `Idempotency-Key`) keeps a delivery GitLab retries from firing twice.
//! Anything else is accepted and writes nothing. The same `.wasm` runs on
//! mesher.sh and `AgentRQ`.
//!
//! What it reads, and only that, is in GitLab's documentation:
//! - <https://docs.gitlab.com/user/project/integrations/webhooks/>: the
//!   signing and secret tokens, the delivery headers.
//! - <https://docs.gitlab.com/user/project/integrations/webhook_events/>:
//!   the events and their payloads.
//! - <https://docs.gitlab.com/api/pipelines/> and
//!   <https://docs.gitlab.com/api/jobs/>: pipeline and job statuses.
//! - <https://www.standardwebhooks.com/>: the signature scheme GitLab follows.

mod auth;
mod glob;
mod payload;

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::Value;

use payload::{Issue, Job, MergeRequest, Pipeline, Project, Push, Release};

/// The longest dedup key a host takes, in bytes.
const MAX_DEDUP_KEY: usize = 255;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("gitlab", env!("CARGO_PKG_VERSION"))
        .description(
            "Pipelines, failed jobs, merge requests, issues, releases and pushes. Checks webhook-signature (signing token) or X-Gitlab-Token (secret token).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "The webhook's signing token (whsec_…, recommended) or its secret token",
            )
            .from_provider()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Projects, as path globs such as my-group/* (empty is all)",
                InputType::String,
            )
            .placeholder("my-group/my-project"),
        )
        .input(
            Input::array(
                "branches",
                "Branches, as globs such as release/* (empty is every branch)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .input(
            Input::array(
                "labels",
                "Labels for mr.labeled (empty is any label)",
                InputType::String,
            )
            .placeholder("code-review"),
        )
        .input(
            Input::array(
                "users",
                "Who acted, as GitLab usernames: who opened, labeled, pushed or ran it (empty is anyone; releases carry no user)",
                InputType::String,
            )
            .placeholder("jsmith"),
        )
        .event("pipeline.failed", "A pipeline failed")
        .event("pipeline.succeeded", "A pipeline succeeded")
        .event(
            "job.failed",
            "A job failed, one that is not allowed to fail",
        )
        .event("mr.opened", "A merge request was opened")
        .event(
            "mr.review_requested",
            "A review was requested or re-requested on a merge request",
        )
        .event("mr.labeled", "A label was added to a merge request")
        .event("issue.opened", "An issue was opened")
        .event("release.created", "A release was created")
        .event("push", "Commits were pushed to a branch")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let token = input.input_str("token").unwrap_or_default();
    if let Err(reason) = auth::check(token, request, &input.now) {
        return Output::reject(reason);
    }
    let filters = Filters {
        // Project paths are matched without case.
        projects: input
            .input_strs("projects")
            .into_iter()
            .map(str::to_lowercase)
            .collect(),
        branches: input.input_strs("branches"),
        labels: input.input_strs("labels"),
        users: input.input_strs("users"),
    };
    let kind = request.header("x-gitlab-event").unwrap_or_default();
    let Some(events) = events(kind, &request.body, &filters) else {
        return Output::reject("the body is not JSON as GitLab sends it");
    };
    let delivery = request
        .header("webhook-id")
        .or_else(|| request.header("idempotency-key"))
        .unwrap_or_default();
    let events = events
        .into_iter()
        .map(|event| {
            let key = format!("{delivery}/{}", event.name);
            if delivery.is_empty() || key.len() > MAX_DEDUP_KEY {
                event
            } else {
                event.dedup_key(key)
            }
        })
        .collect();
    Output::accept(events)
}

/// The registration's inputs that narrow what fires.
#[derive(Debug)]
struct Filters<'a> {
    projects: Vec<String>,
    branches: Vec<&'a str>,
    labels: Vec<&'a str>,
    users: Vec<&'a str>,
}

impl Filters<'_> {
    /// Whether `project`, and `user` when the event has one, are watched.
    fn watch(&self, project: &Project, user: Option<&str>) -> bool {
        watched(&project.path_with_namespace.to_lowercase(), &self.projects)
            && user.is_none_or(|user| self.users.is_empty() || self.users.contains(&user))
    }

    /// Whether the branch `name` is watched; a tag only when every branch is.
    fn branch(&self, name: &str, tag: bool) -> bool {
        if tag {
            self.branches.is_empty()
        } else {
            watched(name, &self.branches)
        }
    }
}

/// The events of a delivery of the kind `kind` (`X-Gitlab-Event`); `None`
/// when its body cannot be read.
fn events(kind: &str, body: &[u8], filters: &Filters<'_>) -> Option<Vec<EventOut>> {
    Some(match kind {
        "Pipeline Hook" => pipeline(&read(body)?, filters).into_iter().collect(),
        "Job Hook" => job(&read(body)?, filters).into_iter().collect(),
        "Merge Request Hook" => merge_request(&read(body)?, filters),
        "Issue Hook" => issue(&read(body)?, filters).into_iter().collect(),
        "Release Hook" => release(&read(body)?, filters).into_iter().collect(),
        "Push Hook" => push(&read(body)?, filters).into_iter().collect(),
        // Comments, tags, wikis, deployments and the rest: nothing to do,
        // once the body is JSON.
        _ => {
            read::<IgnoredAny>(body)?;
            Vec::new()
        }
    })
}

/// `body` as `T`.
fn read<T: DeserializeOwned>(body: &[u8]) -> Option<T> {
    serde_json::from_slice(body).ok()
}

/// A pipeline that failed or succeeded.
fn pipeline(p: &Pipeline, filters: &Filters<'_>) -> Option<EventOut> {
    let a = &p.object_attributes;
    let (name, verb) = match a.status.as_str() {
        "failed" => ("pipeline.failed", "failed"),
        "success" => ("pipeline.succeeded", "succeeded"),
        _ => return None,
    };
    if !filters.watch(&p.project, Some(&p.user.username)) || !filters.branch(&a.r#ref, a.tag) {
        return None;
    }
    let repo = &p.project.path_with_namespace;
    let title = if a.name.is_empty() {
        format!("Pipeline #{}", a.id)
    } else {
        format!("Pipeline #{} `{}`", a.id, a.name)
    };
    let mut payload = format!(
        "{title} {verb} on `{}` @ {} in {repo}\nPipeline: {}\nCommit: {} ({})",
        a.r#ref,
        short(&a.sha),
        a.url,
        p.commit.title,
        p.commit.author.name,
    );
    for build in p.builds.iter().filter(|build| build.status == "failed") {
        payload.push_str("\nFailed job: ");
        payload.push_str(&build.name);
        payload.push_str(" (");
        payload.push_str(&build.stage);
        payload.push(')');
        if !build.failure_reason.is_empty() {
            payload.push_str(", ");
            payload.push_str(&build.failure_reason);
        }
        if build.allow_failure {
            payload.push_str(", allowed to fail");
        }
    }
    Some(
        EventOut::new(name, Value::String(payload))
            .subject(&format!("GitLab pipeline {verb} on {}: {repo}", a.r#ref))
            .faq("Which project?", repo.as_str())
            .faq("Which branch?", a.r#ref.as_str())
            .faq("Which commit?", a.sha.as_str())
            .faq("Where is the pipeline?", a.url.as_str()),
    )
}

/// A job that failed and was not allowed to: one allowed to fail does not
/// fail its pipeline.
fn job(j: &Job, filters: &Filters<'_>) -> Option<EventOut> {
    if j.build_status != "failed"
        || j.build_allow_failure
        || !filters.watch(&j.project, Some(&j.user.username))
        || !filters.branch(&j.r#ref, j.tag)
    {
        return None;
    }
    let repo = &j.project.path_with_namespace;
    let payload = format!(
        "Job `{}` (stage {}) failed on `{}` @ {} in {repo}: {}\nJob id {}, pipeline id {}\nProject: {}",
        j.build_name,
        j.build_stage,
        j.r#ref,
        short(&j.sha),
        j.build_failure_reason,
        j.build_id,
        j.pipeline_id,
        j.project.web_url,
    );
    Some(
        EventOut::new("job.failed", Value::String(payload))
            .subject(&format!(
                "GitLab job {} failed on {}: {repo}",
                j.build_name, j.r#ref
            ))
            .faq("Which project?", repo.as_str())
            .faq("Which branch?", j.r#ref.as_str())
            .faq("Which commit?", j.sha.as_str())
            .faq("What is the job id?", j.build_id.to_string())
            .faq("Why did it fail?", j.build_failure_reason.as_str()),
    )
}

/// A merge request opened, or one a review was asked on or a label added to.
fn merge_request(m: &MergeRequest, filters: &Filters<'_>) -> Vec<EventOut> {
    let a = &m.object_attributes;
    if !filters.watch(&m.project, Some(&m.user.username))
        || !filters.branch(&a.target_branch, false)
    {
        return Vec::new();
    }
    let repo = &m.project.path_with_namespace;
    let event = |name: &str, what: &str, more: &str| {
        let payload = format!(
            "Merge request !{} {what} in {repo}: {}\n`{}` → `{}`{more}\n{}",
            a.iid, a.title, a.source_branch, a.target_branch, a.url
        );
        EventOut::new(name, Value::String(payload))
            .subject(&format!("GL !{}: {}", a.iid, a.title))
            .faq("Which project?", repo.as_str())
            .faq("Which merge request?", a.url.as_str())
    };
    match a.action.as_str() {
        "open" => {
            let reviewers = names(m.reviewers.iter().map(|r| r.username.as_str()));
            let mut more = String::new();
            if a.draft {
                more.push_str("\nDraft");
            }
            if !reviewers.is_empty() {
                more.push_str("\nReviewers: ");
                more.push_str(&reviewers);
            }
            vec![event(
                "mr.opened",
                &format!("opened by {}", m.user.username),
                &more,
            )]
        }
        "update" => {
            let mut events = Vec::new();
            let reviewers = &m.changes.reviewers;
            let requested = names(
                reviewers
                    .current
                    .iter()
                    .filter(|r| {
                        r.re_requested
                            || !reviewers.previous.iter().any(|p| p.username == r.username)
                    })
                    .map(|r| r.username.as_str()),
            );
            if !requested.is_empty() {
                events.push(
                    event(
                        "mr.review_requested",
                        &format!("review requested from {requested}"),
                        "",
                    )
                    .faq("Who is asked to review?", requested.as_str()),
                );
            }
            let labels = &m.changes.labels;
            let added: Vec<&str> = labels
                .current
                .iter()
                .map(|l| l.title.as_str())
                .filter(|title| !labels.previous.iter().any(|p| p.title == *title))
                .collect();
            if !added.is_empty()
                && (filters.labels.is_empty()
                    || added.iter().any(|title| filters.labels.contains(title)))
            {
                let added = names(added.into_iter());
                events.push(
                    event("mr.labeled", &format!("labeled {added}"), "")
                        .faq("Which labels were added?", added.as_str()),
                );
            }
            events
        }
        _ => Vec::new(),
    }
}

/// An issue opened. Other work items (tasks, incidents, epics…) are
/// `work_item`s, not issues.
fn issue(i: &Issue, filters: &Filters<'_>) -> Option<EventOut> {
    let a = &i.object_attributes;
    if i.object_kind != "issue"
        || a.action != "open"
        || !filters.watch(&i.project, Some(&i.user.username))
    {
        return None;
    }
    let repo = &i.project.path_with_namespace;
    let payload = format!(
        "Issue #{} opened by {} in {repo}: {}\n{}",
        a.iid, i.user.username, a.title, a.url
    );
    Some(
        EventOut::new("issue.opened", Value::String(payload))
            .subject(&format!("GL #{}: {}", a.iid, a.title))
            .faq("Which project?", repo.as_str())
            .faq("Which issue?", a.url.as_str()),
    )
}

/// A release created. Its payload names no user.
fn release(r: &Release, filters: &Filters<'_>) -> Option<EventOut> {
    if r.action != "create" || !filters.watch(&r.project, None) {
        return None;
    }
    let repo = &r.project.path_with_namespace;
    let payload = format!(
        "Release {} ({}) created in {repo}\nCommit: {} {}\n{}",
        r.tag,
        r.name,
        short(&r.commit.id),
        r.commit.title,
        r.url
    );
    Some(
        EventOut::new("release.created", Value::String(payload))
            .subject(&format!("GitLab release {} in {repo}", r.tag))
            .faq("Which project?", repo.as_str())
            .faq("Which tag?", r.tag.as_str())
            .faq("Where is the release?", r.url.as_str()),
    )
}

/// Commits pushed to a watched branch.
fn push(p: &Push, filters: &Filters<'_>) -> Option<EventOut> {
    let branch = p.r#ref.strip_prefix("refs/heads/")?;
    if p.commits.is_empty()
        || !filters.watch(&p.project, Some(&p.user_username))
        || !filters.branch(branch, false)
    {
        return None;
    }
    let repo = &p.project.path_with_namespace;
    // `commits` holds the newest 20; the count is all of them.
    let count = p
        .total_commits_count
        .max(i64::try_from(p.commits.len()).unwrap_or(i64::MAX));
    let mut payload = format!(
        "{} pushed {count} commit(s) to `{branch}` in {repo}\n{}",
        p.user_name, p.project.web_url
    );
    for commit in &p.commits {
        payload.push_str("\n- ");
        payload.push_str(short(&commit.id));
        payload.push(' ');
        payload.push_str(&commit.title);
    }
    Some(
        EventOut::new("push", Value::String(payload))
            .subject(&format!("Push to {branch} in {repo}"))
            .faq("Which project?", repo.as_str())
            .faq("Which branch?", branch),
    )
}

/// `items` as `a, b, c`, each once.
fn names<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for item in items {
        if !item.is_empty() && !seen.contains(&item) {
            seen.push(item);
        }
    }
    seen.join(", ")
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched<S: AsRef<str>>(name: &str, globs: &[S]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob.as_ref(), name))
}

/// The first eight characters of a commit id.
fn short(sha: &str) -> &str {
    sha.char_indices()
        .nth(8)
        .map_or(sha, |(end, _)| &sha[..end])
}

#[cfg(test)]
mod tests;
