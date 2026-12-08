// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Buildkite hook, for a Buildkite Pipelines webhook
//! (<https://buildkite.com/docs/apis/webhooks/pipelines.md>). It checks
//! `X-Buildkite-Signature` (an HMAC-SHA256 of a timestamp and the body,
//! within five minutes) or `X-Buildkite-Token`, whichever the webhook
//! sends, and writes events an agent can act on, not Buildkite's payloads
//! as they come: `build.failed`, `build.passed` and `build.canceled` from
//! `build.finished`
//! (<https://buildkite.com/docs/apis/webhooks/pipelines/build-events.md>),
//! and `job.failed` from `job.finished`
//! (<https://buildkite.com/docs/apis/webhooks/pipelines/job-events.md>).
//! Optional inputs narrow them by pipeline and branch. The same `.wasm` runs
//! on mesher.sh and `AgentRQ`.

mod auth;
mod glob;
mod payload;

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

use payload::{Build, Job, Pipeline, Webhook};

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("buildkite", env!("CARGO_PKG_VERSION"))
        .description(
            "Buildkite builds that failed, passed or were canceled, and failed jobs. Checks X-Buildkite-Signature or X-Buildkite-Token.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Webhook token (the webhook's Token in Buildkite, sent as X-Buildkite-Signature or X-Buildkite-Token)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "pipelines",
                "Pipelines, as slug globs such as deploy-* (empty is every pipeline)",
                InputType::String,
            )
            .placeholder("my-pipeline"),
        )
        .input(
            Input::array(
                "branches",
                "Branches, as globs such as release/* (empty is every branch)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .event("build.failed", "A build finished failed")
        .event("build.passed", "A build finished passed")
        .event("build.canceled", "A build finished canceled")
        .event("job.failed", "A job finished failed or timed out")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let token = input.input_str("token").unwrap_or_default();
    if let Err(reason) = auth::check(token, request, &input.now) {
        return Output::reject(reason);
    }
    let webhook = match serde_json::from_slice::<Webhook>(&request.body) {
        Ok(webhook) => webhook,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a Buildkite pipelines webhook");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let (build, pipeline) = (&webhook.build, &webhook.pipeline);
    if !watched(&pipeline.slug, &input.input_strs("pipelines"))
        || !watched(&build.branch, &input.input_strs("branches"))
    {
        return Output::accept(Vec::new());
    }
    // A ping, a build or job not finished, or one that needs nothing,
    // fires nothing.
    let event = match webhook.event.as_str() {
        "build.finished" => finished(build, pipeline),
        "job.finished" => webhook
            .job
            .as_ref()
            .and_then(|job| job_failed(job, build, pipeline)),
        _ => None,
    };
    Output::accept(event.into_iter().collect())
}

/// A build that finished passed, failed or canceled. A build waiting on a
/// block step also finishes, `blocked`, keeping its last state: it fires
/// nothing.
fn finished(build: &Build, pipeline: &Pipeline) -> Option<EventOut> {
    if build.blocked {
        return None;
    }
    let (name, verb) = match build.state.as_str() {
        "failed" => ("build.failed", "failed"),
        "passed" => ("build.passed", "passed"),
        "canceled" => ("build.canceled", "was canceled"),
        _ => return None,
    };
    let mut payload = format!(
        "Build #{} {verb} on `{}` @ {} in {}: {}\n{}",
        build.number,
        build.branch,
        short(&build.commit),
        pipeline.name,
        first_line(&build.message),
        build.web_url,
    );
    if !build.cancel_reason.is_empty() {
        payload.extend(["\nCancel reason: ", build.cancel_reason.as_str()]);
    }
    if !build.creator.name.is_empty() {
        payload.extend(["\nCreated by ", build.creator.name.as_str()]);
    }
    Some(
        with_faq(EventOut::new(name, Value::String(payload)), build, pipeline)
            .subject(&format!(
                "Buildkite {} #{} {verb} on {}",
                pipeline.name, build.number, build.branch
            ))
            .faq("Where is the build?", &build.web_url)
            .dedup_key(format!("build {} {}", build.id, build.state)),
    )
}

/// A job that finished failed or timed out, unless its step lets it fail
/// (`soft_failed`).
fn job_failed(job: &Job, build: &Build, pipeline: &Pipeline) -> Option<EventOut> {
    let verb = match job.state.as_str() {
        "failed" => "failed",
        "timed_out" => "timed out",
        _ => return None,
    };
    if job.soft_failed {
        return None;
    }
    let exit = job
        .exit_status
        .map_or_default(|status| format!(" with exit status {status}"));
    let label = job.label();
    let payload = format!(
        "Job `{label}` {verb}{exit} in build #{} on `{}` @ {} in {}\n{}\nRaw log (REST API): {}",
        build.number,
        build.branch,
        short(&build.commit),
        pipeline.name,
        job.web_url,
        job.raw_log_url,
    );
    Some(
        with_faq(
            EventOut::new("job.failed", Value::String(payload)),
            build,
            pipeline,
        )
        .subject(&format!(
            "Buildkite {} #{}: {label} {verb}",
            pipeline.name, build.number
        ))
        .faq("Which step?", &job.step_key)
        .faq("Where are the logs?", &job.web_url)
        .dedup_key(format!("job {} {}", job.id, job.state)),
    )
}

/// `event` answering which pipeline, branch and commit.
fn with_faq(event: EventOut, build: &Build, pipeline: &Pipeline) -> EventOut {
    event
        .faq("Which pipeline?", &pipeline.slug)
        .faq("Which branch?", &build.branch)
        .faq("Which commit?", &build.commit)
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

/// The first line of `text`.
fn first_line(text: &str) -> &str {
    text.split('\n').next().unwrap_or_default()
}

#[cfg(test)]
mod tests;
