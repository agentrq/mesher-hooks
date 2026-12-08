// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Azure DevOps hook, for a service hook subscription with the Web Hooks
//! consumer
//! (<https://learn.microsoft.com/en-us/azure/devops/service-hooks/services/webhooks?view=azure-devops>,
//! <https://learn.microsoft.com/en-us/azure/devops/service-hooks/consumers?view=azure-devops#webhooks>).
//! It checks the subscription's basic authentication and writes events an
//! agent can act on, not Azure DevOps' payloads as they come
//! (<https://learn.microsoft.com/en-us/azure/devops/service-hooks/events?view=azure-devops>):
//!
//! - `build.complete` → `build.failed`, `build.partially_succeeded`,
//!   `build.succeeded`;
//! - `ms.vss-pipelines.stage-state-changed-event`, completed and failed →
//!   `stage.failed`;
//! - `git.pullrequest.created` → `pr.created`;
//! - `ms.vss-code.git-pullrequest-comment-event` → `pr.commented` (not for
//!   system comments,
//!   <https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-request-thread-comments/get?view=azure-devops-rest-7.1#commenttype>);
//! - `workitem.created` → `workitem.created`.
//!
//! Optional inputs narrow them by project and repository. The same `.wasm`
//! runs on mesher.sh and `AgentRQ`.

mod auth;
mod glob;
mod payload;

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::de::DeserializeOwned;
use serde_json::Value;

use payload::{Build, CommentEvent, PullRequest, StageEvent, Webhook, WorkItem};

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("azure-devops", env!("CARGO_PKG_VERSION"))
        .description(
            "Azure DevOps builds and failed pipeline stages, new pull requests and comments, and new work items. Checks the subscription's basic authentication.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "username",
                "Username (the Web Hooks subscription's basic authentication username)",
            )
            .required(),
        )
        .input(
            Input::string(
                "password",
                "Password (the Web Hooks subscription's basic authentication password)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Projects, as name globs such as Fabrikam* (empty is every project; events that name no project, such as pipeline stages, are not narrowed)",
                InputType::String,
            )
            .placeholder("Fabrikam"),
        )
        .input(
            Input::array(
                "repositories",
                "Repositories, as name globs (empty is every repository; events that name no repository, such as work items, are not narrowed)",
                InputType::String,
            )
            .placeholder("web, api-*"),
        )
        .event("build.failed", "A build completed failed")
        .event(
            "build.partially_succeeded",
            "A build completed partially succeeded",
        )
        .event("build.succeeded", "A build completed succeeded")
        .event("stage.failed", "A pipeline run stage completed failed")
        .event("pr.created", "A pull request was created")
        .event("pr.commented", "A pull request was commented on")
        .event("workitem.created", "A work item was created")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let username = input.input_str("username").unwrap_or_default();
    let password = input.input_str("password").unwrap_or_default();
    if let Err(reason) = auth::check(username, password, request) {
        return Output::reject(reason);
    }
    let webhook = match serde_json::from_slice::<Webhook>(&request.body) {
        Ok(webhook) => webhook,
        Err(error) if error.is_data() => return Output::ignore(NOT_AN_EVENT),
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let filters = Filters {
        projects: input.input_strs("projects"),
        repositories: input.input_strs("repositories"),
    };
    let resource = webhook.resource;
    let event = match webhook.event_type.as_str() {
        "build.complete" => parse(resource).map(|build| build_completed(&build, &filters)),
        "ms.vss-pipelines.stage-state-changed-event" => parse(resource).map(|e| stage_failed(&e)),
        "git.pullrequest.created" => parse(resource).map(|pr| pr_created(&pr, &filters)),
        "ms.vss-code.git-pullrequest-comment-event" => {
            parse(resource).map(|e| pr_commented(&e, &filters))
        }
        "workitem.created" => parse(resource).map(|item| work_item_created(&item, &filters)),
        _ => Ok(None),
    };
    match event {
        Ok(event) => Output::accept(event.into_iter().collect()),
        Err(output) => output,
    }
}

const NOT_AN_EVENT: &str = "the body is not an Azure DevOps service hook event";

/// The resource as `T`, else the delivery ignored.
fn parse<T: DeserializeOwned>(resource: Value) -> Result<T, Output> {
    serde_json::from_value(resource).map_err(|_| Output::ignore(NOT_AN_EVENT))
}

/// The registration's project and repository globs.
struct Filters<'a> {
    projects: Vec<&'a str>,
    repositories: Vec<&'a str>,
}

impl Filters<'_> {
    /// Whether an event in `project` and `repository` (either empty when the
    /// event does not name it) is watched.
    fn watch(&self, project: &str, repository: &str) -> bool {
        watched(project, &self.projects) && watched(repository, &self.repositories)
    }
}

/// A completed build that failed, partially succeeded or succeeded.
fn build_completed(build: &Build, filters: &Filters) -> Option<EventOut> {
    if !filters.watch(&build.project.name, &build.repository.name) {
        return None;
    }
    let (name, verb) = match build.result.as_str() {
        "failed" => ("build.failed", "failed"),
        "partiallySucceeded" => ("build.partially_succeeded", "partially succeeded"),
        "succeeded" => ("build.succeeded", "succeeded"),
        _ => return None,
    };
    let page = build.links.page(&build.url);
    let branch = branch(&build.source_branch);
    let mut payload = format!(
        "Build {} of {} {verb} in {}\n{page}",
        build.number, build.definition.name, build.project.name,
    );
    if !branch.is_empty() {
        payload.extend(["\nBranch: ", branch, " @ ", short(&build.source_version)]);
    }
    if !build.repository.name.is_empty() {
        payload.extend(["\nRepository: ", build.repository.name.as_str()]);
    }
    if !build.requested_for.display_name.is_empty() {
        payload.extend([
            "\nRequested for ",
            build.requested_for.display_name.as_str(),
        ]);
    }
    Some(
        EventOut::new(name, Value::String(payload))
            .subject(&format!(
                "Azure DevOps {} {} {verb}",
                build.definition.name, build.number
            ))
            .faq("Which project?", &build.project.name)
            .faq("Which repository?", &build.repository.name)
            .faq("Which branch?", branch)
            .faq("Which commit?", &build.source_version)
            .faq("Where is the build?", page)
            .dedup_key(format!("build/{}/{}", build.id, build.result)),
    )
}

/// A pipeline run stage that completed failed. The event names neither a
/// project nor a repository: the filters do not narrow it.
fn stage_failed(event: &StageEvent) -> Option<EventOut> {
    let stage = &event.stage;
    if stage.state != "completed" || stage.result != "failed" {
        return None;
    }
    let name = if stage.display_name.is_empty() {
        &stage.name
    } else {
        &stage.display_name
    };
    let page = stage.links.page("");
    let payload = format!(
        "Stage `{name}` failed in run {} of {}\n{page}",
        event.run.name, event.pipeline.name
    );
    Some(
        EventOut::new("stage.failed", Value::String(payload))
            .subject(&format!(
                "Azure DevOps {} run {}: stage {name} failed",
                event.pipeline.name, event.run.name
            ))
            .faq("Which pipeline?", &event.pipeline.name)
            .faq("Which stage?", name)
            .faq("Where is the run?", page)
            .dedup_key(format!("stage/{}/{}/failed", event.run.id, stage.id)),
    )
}

/// A new pull request.
fn pr_created(pr: &PullRequest, filters: &Filters) -> Option<EventOut> {
    if !watch_pr(pr, filters) {
        return None;
    }
    let mut payload = format!(
        "{} created pull request {} in {}: {}\n`{}` → `{}`\n{}",
        pr.created_by.display_name,
        pr.id,
        pr.repository.name,
        pr.title,
        branch(&pr.source_ref_name),
        branch(&pr.target_ref_name),
        pr.links.page(&pr.url),
    );
    let description = pr.description.trim();
    if !description.is_empty() {
        payload.extend(["\n\n", description]);
    }
    Some(
        with_pr_faq(EventOut::new("pr.created", Value::String(payload)), pr)
            .subject(&pr_subject(pr, "created"))
            .dedup_key(format!("pr/{}/{}/created", pr.repository.id, pr.id)),
    )
}

/// A comment on a pull request, new or edited, unless the system wrote it.
fn pr_commented(event: &CommentEvent, filters: &Filters) -> Option<EventOut> {
    let (comment, pr) = (&event.comment, &event.pull_request);
    if comment.kind == "system" || !watch_pr(pr, filters) {
        return None;
    }
    let verb = if !comment.last_content_updated_date.is_empty()
        && comment.last_content_updated_date != comment.published_date
    {
        "edited a comment"
    } else {
        "commented"
    };
    let payload = format!(
        "{} {verb} on pull request {} in {}: {}\n{}\n\n{}",
        comment.author.display_name,
        pr.id,
        pr.repository.name,
        pr.title,
        pr.links.page(&pr.url),
        comment.content.trim(),
    );
    Some(
        with_pr_faq(EventOut::new("pr.commented", Value::String(payload)), pr)
            .subject(&pr_subject(pr, "comment"))
            .faq("Who commented?", &comment.author.display_name)
            .dedup_key(format!(
                "pr/{}/{}/comment/{}/{}",
                pr.repository.id, pr.id, comment.id, comment.last_content_updated_date
            )),
    )
}

/// Whether the filters watch `pr`'s project and repository.
fn watch_pr(pr: &PullRequest, filters: &Filters) -> bool {
    filters.watch(&pr.repository.project.name, &pr.repository.name)
}

/// `event` answering which project, repository and branches.
fn with_pr_faq(event: EventOut, pr: &PullRequest) -> EventOut {
    event
        .faq("Which project?", &pr.repository.project.name)
        .faq("Which repository?", &pr.repository.name)
        .faq("Which branch?", branch(&pr.source_ref_name))
        .faq("Into which branch?", branch(&pr.target_ref_name))
        .faq("Where is the pull request?", pr.links.page(&pr.url))
}

fn pr_subject(pr: &PullRequest, what: &str) -> String {
    format!(
        "Azure DevOps {} PR {} {what}: {}",
        pr.repository.name, pr.id, pr.title
    )
}

/// A new work item. It names no repository: that filter does not narrow it.
fn work_item_created(item: &WorkItem, filters: &Filters) -> Option<EventOut> {
    let project = item.field("System.TeamProject");
    if !filters.watch(&project, "") {
        return None;
    }
    let kind = item.field("System.WorkItemType");
    let title = item.field("System.Title");
    let page = item.links.page(&item.url);
    let mut payload = format!(
        "{kind} {} created by {} in {project}: {title}\n{page}",
        item.id,
        item.field("System.CreatedBy"),
    );
    for (label, field) in [
        ("State", "System.State"),
        ("Area", "System.AreaPath"),
        ("Iteration", "System.IterationPath"),
    ] {
        let value = item.field(field);
        if !value.is_empty() {
            payload.extend(["\n", label, ": ", &value]);
        }
    }
    Some(
        EventOut::new("workitem.created", Value::String(payload))
            .subject(&format!("Azure DevOps {kind} {}: {title}", item.id))
            .faq("Which project?", &project)
            .faq("Which type?", &kind)
            .faq("Where is the work item?", page)
            .dedup_key(format!("workitem/{}/created", item.id)),
    )
}

/// Whether `name` matches one of `globs`, ignoring case; no globs, or no
/// name, watches it.
fn watched(name: &str, globs: &[&str]) -> bool {
    let name = name.to_lowercase();
    name.is_empty()
        || globs.is_empty()
        || globs
            .iter()
            .any(|glob| glob::matches(&glob.to_lowercase(), &name))
}

/// A branch's name from its ref, `refs/heads/main` → `main`.
fn branch(reference: &str) -> &str {
    reference.strip_prefix("refs/heads/").unwrap_or(reference)
}

/// The first seven characters of a commit.
fn short(commit: &str) -> &str {
    commit
        .char_indices()
        .nth(7)
        .map_or(commit, |(end, _)| &commit[..end])
}

#[cfg(test)]
mod tests;
