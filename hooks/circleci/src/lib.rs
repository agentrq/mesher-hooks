// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The CircleCI hook, for a CircleCI outbound webhook
//! (<https://circleci.com/docs/guides/integration/outbound-webhooks/>). It
//! checks `circleci-signature` (its `v1`, the HMAC-SHA256 of the body under
//! the webhook's secret token) and writes events an agent can act on, not
//! CircleCI's payloads as they come: `workflow.failed`,
//! `workflow.succeeded`, `workflow.errored` and `workflow.canceled` from
//! `workflow-completed`, and `job.failed` from `job-completed`
//! (<https://circleci.com/docs/reference/outbound-webhooks-reference/>).
//! Optional inputs narrow them by project and branch. The same `.wasm` runs
//! on mesher.sh and `AgentRQ`.

mod auth;
mod glob;
mod payload;

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

use payload::{Body, Job};

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("circleci", env!("CARGO_PKG_VERSION"))
        .description(
            "CircleCI workflows that failed, succeeded, errored or were canceled, and failed jobs. Checks circleci-signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret token (the webhook's Secret token in CircleCI, which signs circleci-signature)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Projects, as globs on the slug such as github/my-org/* or on the name (empty is every project)",
                InputType::String,
            )
            .placeholder("github/my-org/my-project"),
        )
        .input(
            Input::array(
                "branches",
                "Branches, as globs such as release/* (empty is every branch; a tag's pipeline has none)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .event("workflow.failed", "A workflow completed failed")
        .event("workflow.succeeded", "A workflow completed successfully")
        .event("workflow.errored", "A workflow completed with an error")
        .event("workflow.canceled", "A workflow was canceled")
        .event("job.failed", "A job completed failed")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request) {
        return Output::reject(reason);
    }
    let body = match serde_json::from_slice::<Body>(&request.body) {
        Ok(body) => body,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a CircleCI outbound webhook");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let project = &body.project;
    let projects = input.input_strs("projects");
    if !(watched(&project.slug, &projects) || watched(&project.name, &projects))
        || !watched(body.pipeline.branch(), &input.input_strs("branches"))
    {
        return Output::accept(Vec::new());
    }
    // A ping, a status that needs nothing or another event fires nothing.
    let event = match body.kind.as_str() {
        "workflow-completed" => workflow_completed(&body),
        "job-completed" => body.job.as_ref().and_then(|job| job_failed(job, &body)),
        _ => None,
    };
    Output::accept(event.into_iter().collect())
}

/// A workflow that completed failed, successfully, with an error or
/// canceled.
fn workflow_completed(body: &Body) -> Option<EventOut> {
    let workflow = &body.workflow;
    let (name, verb) = match workflow.status.as_str() {
        "failed" => ("workflow.failed", "failed"),
        "success" => ("workflow.succeeded", "succeeded"),
        "error" => ("workflow.errored", "errored"),
        "canceled" => ("workflow.canceled", "was canceled"),
        _ => return None,
    };
    let payload = format!(
        "Workflow `{}` {verb} in {}{}{}\n{}",
        workflow.name,
        body.project.name,
        built(body),
        commit(body),
        workflow.url,
    );
    Some(
        with_faq(EventOut::new(name, Value::String(payload)), body)
            .subject(&format!(
                "CircleCI {} {} {verb}{}",
                body.project.name,
                workflow.name,
                on(body)
            ))
            .dedup_key(dedup_key(body, "workflow", &workflow.id, &workflow.status)),
    )
}

/// A job that completed failed.
fn job_failed(job: &Job, body: &Body) -> Option<EventOut> {
    if job.status != "failed" {
        return None;
    }
    let payload = format!(
        "Job `{}` (#{}) failed in workflow `{}` of {}{}{}\n{}",
        job.name,
        job.number,
        body.workflow.name,
        body.project.name,
        built(body),
        commit(body),
        body.workflow.url,
    );
    Some(
        with_faq(EventOut::new("job.failed", Value::String(payload)), body)
            .subject(&format!(
                "CircleCI {}: {} failed{}",
                body.project.name,
                job.name,
                on(body)
            ))
            .faq("Which job?", &job.name)
            .dedup_key(dedup_key(body, "job", &job.id, &job.status)),
    )
}

/// `event` answering which project, branch and commit, and where the
/// workflow is.
fn with_faq(event: EventOut, body: &Body) -> EventOut {
    let pipeline = &body.pipeline;
    let event = event.faq("Which project?", &body.project.slug);
    // A pipeline builds a branch or a tag.
    let event = if pipeline.tag().is_empty() {
        event.faq("Which branch?", pipeline.branch())
    } else {
        event.faq("Which tag?", pipeline.tag())
    };
    event
        .faq("Which commit?", pipeline.commit())
        .faq("Where is the workflow?", &body.workflow.url)
}

/// The event's id, which the docs give to deduplicate requests, else what
/// it is about and its status.
fn dedup_key(body: &Body, what: &str, id: &str, status: &str) -> String {
    if body.id.is_empty() {
        format!("{what} {id} {status}")
    } else {
        body.id.clone()
    }
}

/// `, pipeline #<n> on `<branch or tag>` @ <commit>`, as far as it is
/// known.
fn built(body: &Body) -> String {
    let pipeline = &body.pipeline;
    let mut text = format!(", pipeline #{}", pipeline.number);
    if !pipeline.branch().is_empty() {
        text.extend([" on `", pipeline.branch(), "`"]);
    } else if !pipeline.tag().is_empty() {
        text.extend([" on tag `", pipeline.tag(), "`"]);
    }
    if !pipeline.commit().is_empty() {
        text.extend([" @ ", short(pipeline.commit())]);
    }
    text
}

/// `: <commit subject>` and `\nCommitted by <author>`, as far as they are
/// known.
fn commit(body: &Body) -> String {
    let pipeline = &body.pipeline;
    let mut text = String::new();
    if !pipeline.commit_subject().is_empty() {
        text.extend([": ", pipeline.commit_subject()]);
    }
    if !pipeline.author().is_empty() {
        text.extend(["\nCommitted by ", pipeline.author()]);
    }
    text
}

/// ` on <branch or tag>`, when the pipeline names one.
fn on(body: &Body) -> String {
    let pipeline = &body.pipeline;
    let name = if pipeline.branch().is_empty() {
        pipeline.tag()
    } else {
        pipeline.branch()
    };
    if name.is_empty() {
        String::new()
    } else {
        format!(" on {name}")
    }
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched(name: &str, globs: &[&str]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob, name))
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
