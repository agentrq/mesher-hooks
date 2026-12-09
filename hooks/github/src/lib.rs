// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The GitHub hook, for a repository's or an organisation's webhook. It
//! checks `X-Hub-Signature-256` against the registration's webhook secret
//! and writes events an agent can act on, not GitHub's payloads as they
//! come: `ci.failed`, `ci.succeeded`, `pr.opened`, `pr.review_requested`,
//! `pr.labeled`, `issue.opened`, `release.published`, `push` and
//! `dependabot.alert`, as `AgentRQ`'s Go hook writes them, and since 1.5.0
//! `pr.merged`, `pr.closed`, `pr.approved`, `pr.changes_requested`,
//! `pr.commented`, `issue.closed`, `issue.reopened`, `comment.created`,
//! `deploy.succeeded`, `deploy.failed`, `tag.created` and `security.alert`
//! (named as the GitLab and Bitbucket hooks name the same events). Optional
//! inputs narrow them by repository, branch, label and author. The same
//! `.wasm` runs on mesher.sh and `AgentRQ`.
//!
//! The events and the payload fields read are those of
//! <https://docs.github.com/en/webhooks/webhook-events-and-payloads>, as
//! GitHub's `OpenAPI` description (`x-webhooks` in
//! <https://github.com/github/rest-api-description>) details them.

mod glob;

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// The most characters of a comment or review a payload quotes.
const MAX_QUOTE: usize = 500;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("github", env!("CARGO_PKG_VERSION"))
        .description(
            "CI runs, pull requests and reviews, issues, comments, deployments, releases, tags, pushes and security alerts. Checks X-Hub-Signature-256.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("webhookSecret", "Webhook secret")
                .secret()
                .required(),
        )
        .input(
            Input::array(
                "branches",
                "Branches, as globs such as release/*: pushed to, run on, or targeted by a pull request (empty is every branch; comments on a pull request's conversation, tags, deployments and alerts name none and always pass)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .input(
            Input::array(
                "repositories",
                "Repositories, as globs such as agentrq/* (empty is all)",
                InputType::String,
            )
            .placeholder("agentrq/agentrq"),
        )
        .input(
            Input::array(
                "labels",
                "Labels for pr.labeled (empty is any label)",
                InputType::String,
            )
            .placeholder("code-review"),
        )
        .input(
            Input::array(
                "authors",
                "Pull request authors for pr.labeled and pr.merged, pr.closed, pr.approved, pr.changes_requested, pr.commented, as GitHub logins (empty is anyone)",
                InputType::String,
            )
            .placeholder("octocat"),
        )
        .event(
            "ci.failed",
            "A GitHub Actions workflow run finished with failure or timed out",
        )
        .event(
            "ci.succeeded",
            "A GitHub Actions workflow run finished with success",
        )
        .event("pr.opened", "A pull request was opened")
        .event(
            "pr.review_requested",
            "A review was requested on a pull request",
        )
        .event("pr.labeled", "A label was added to a pull request")
        .event("issue.opened", "An issue was opened")
        .event("release.published", "A release was published")
        .event("push", "Commits were pushed to a branch")
        .event(
            "dependabot.alert",
            "A Dependabot alert was opened, reopened or reintroduced",
        )
        .event("pr.merged", "A pull request was merged")
        .event("pr.closed", "A pull request was closed without being merged")
        .event("pr.approved", "A review approved a pull request")
        .event(
            "pr.changes_requested",
            "A review requested changes on a pull request",
        )
        .event(
            "pr.commented",
            "A pull request was commented on: in its conversation, in a review's summary or on a line of its diff",
        )
        .event("issue.closed", "An issue was closed")
        .event("issue.reopened", "An issue was reopened")
        .event("comment.created", "A comment was added to an issue")
        .event("deploy.succeeded", "A deployment status is success")
        .event("deploy.failed", "A deployment status is failure or error")
        .event("tag.created", "A tag was created")
        .event(
            "security.alert",
            "A code scanning or secret scanning alert was opened or reopened, or a secret was found public",
        )
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("webhookSecret").unwrap_or_default();
    let signed = request
        .header("x-hub-signature-256")
        .and_then(|header| header.strip_prefix("sha256="))
        .is_some_and(|signature| valid_hmac_sha256(secret.as_bytes(), &request.body, signature));
    if !signed {
        return Output::reject("X-Hub-Signature-256 does not match the webhook secret");
    }
    let Ok(payload) = serde_json::from_slice::<Payload>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    // GitHub repository names are case-insensitive.
    let repositories: Vec<String> = input
        .input_strs("repositories")
        .into_iter()
        .map(str::to_lowercase)
        .collect();
    if !watched(&payload.repository.full_name.to_lowercase(), &repositories) {
        return Output::accept(Vec::new());
    }
    let filters = Filters {
        branches: input.input_strs("branches"),
        labels: input.input_strs("labels"),
        authors: input.input_strs("authors"),
    };
    let kind = request.header("x-github-event").unwrap_or_default();
    let delivery = request.header("x-github-delivery").unwrap_or_default();
    // A ping, an action of no interest, or a branch, label or author not
    // watched, fires nothing.
    let events = event(kind, &payload, &filters)
        .map(|event| event.dedup_key(delivery))
        .into_iter()
        .collect();
    Output::accept(events)
}

/// The registration's inputs that narrow what fires.
#[derive(Debug)]
struct Filters<'a> {
    branches: Vec<&'a str>,
    labels: Vec<&'a str>,
    authors: Vec<&'a str>,
}

impl Filters<'_> {
    /// Whether the pull request's target branch and author are watched.
    fn pull_request(&self, pr: &PullRequest) -> bool {
        watched(&pr.base.r#ref, &self.branches) && any_or_fold(&self.authors, &pr.user.login)
    }
}

/// The event a delivery of the kind `kind` stands for, if any.
fn event(kind: &str, p: &Payload, filters: &Filters<'_>) -> Option<EventOut> {
    let repo = p.repository.full_name.as_str();
    match (kind, p.action.as_str()) {
        ("workflow_run", "completed") => workflow_run(repo, p.workflow_run.as_ref()?, filters),
        ("pull_request", "opened" | "review_requested") => {
            pull_request(repo, p, p.pull_request.as_ref()?, filters)
        }
        ("pull_request", "labeled") => labeled(repo, p, p.pull_request.as_ref()?, filters),
        ("issues", "opened") => Some(issue(repo, p.issue.as_ref()?)),
        ("release", "published") => Some(release(repo, p.release.as_ref()?)),
        ("push", _) => push(repo, p, filters),
        (
            "dependabot_alert",
            action @ ("created" | "reopened" | "auto_reopened" | "reintroduced"),
        ) => Some(dependabot_alert(repo, action, &read(p.alert.as_ref()?)?)),
        ("pull_request", "closed") => closed(repo, p, p.pull_request.as_ref()?, filters),
        ("pull_request_review", "submitted") => review(repo, p, filters),
        ("pull_request_review_comment", "created") => review_comment(repo, p, filters),
        ("issue_comment", "created") => issue_comment(repo, p, filters),
        ("issues", "closed" | "reopened") => Some(issue_state(repo, p, p.issue.as_ref()?)),
        ("deployment_status", "created") => deployment(repo, p),
        ("create", _) if p.ref_type == "tag" => Some(tag(repo, p)),
        ("code_scanning_alert", action @ ("created" | "reopened" | "reopened_by_user")) => Some(
            code_scanning_alert(repo, action, &p.r#ref, &read(p.alert.as_ref()?)?),
        ),
        ("secret_scanning_alert", action @ ("created" | "reopened" | "publicly_leaked")) => Some(
            secret_scanning_alert(repo, action, &read(p.alert.as_ref()?)?),
        ),
        _ => None,
    }
}

/// A finished workflow run that failed, timed out or succeeded.
fn workflow_run(repo: &str, run: &WorkflowRun, filters: &Filters<'_>) -> Option<EventOut> {
    if !watched(&run.head_branch, &filters.branches) {
        return None;
    }
    let (name, verb) = match run.conclusion.as_str() {
        "failure" => ("ci.failed", "failed"),
        "timed_out" => ("ci.failed", "timed out"),
        "success" => ("ci.succeeded", "succeeded"),
        _ => return None,
    };
    let payload = format!(
        "Workflow `{}` {verb} on `{}` @ {} in {repo}\nRun: {}\nCommit: {} ({})",
        run.name,
        run.head_branch,
        short(&run.head_sha),
        run.html_url,
        first_line(&run.head_commit.message),
        run.head_commit.author.name,
    );
    Some(
        EventOut::new(name, Value::String(payload))
            .subject(&format!("CI {verb} on {}: {}", run.head_branch, run.name))
            .faq("Which repository?", repo)
            .faq("Which branch?", &run.head_branch)
            .faq("Which commit?", &run.head_sha)
            .faq("Where are the logs?", &run.html_url),
    )
}

/// A pull request opened, or one a review was asked on.
fn pull_request(
    repo: &str,
    p: &Payload,
    pr: &PullRequest,
    filters: &Filters<'_>,
) -> Option<EventOut> {
    if !watched(&pr.base.r#ref, &filters.branches) {
        return None;
    }
    let (name, what) = if p.action == "review_requested" {
        let from = p
            .requested_reviewer
            .as_ref()
            .map_or_default(|reviewer| format!(" from {}", reviewer.login));
        ("pr.review_requested", format!("review requested{from}"))
    } else {
        ("pr.opened", format!("opened by {}", pr.user.login))
    };
    let payload = format!(
        "Pull request #{} {what} in {repo}: {}\n`{}` → `{}`\n{}",
        pr.number, pr.title, pr.head.r#ref, pr.base.r#ref, pr.html_url
    );
    Some(
        EventOut::new(name, Value::String(payload))
            .subject(&format!("GH P#{}: {}", pr.number, pr.title))
            .faq("Which repository?", repo)
            .faq("Which pull request?", &pr.html_url),
    )
}

/// A label added to a pull request, when its label and author are watched.
fn labeled(repo: &str, p: &Payload, pr: &PullRequest, filters: &Filters<'_>) -> Option<EventOut> {
    let label = p.label.name.as_str();
    if !watched(&pr.base.r#ref, &filters.branches)
        || !any_or_fold(&filters.labels, label)
        || !any_or_fold(&filters.authors, &pr.user.login)
    {
        return None;
    }
    let payload = format!(
        "Pull request #{} by {} labeled `{label}` in {repo}: {}\n`{}` → `{}`\n{}",
        pr.number, pr.user.login, pr.title, pr.head.r#ref, pr.base.r#ref, pr.html_url
    );
    Some(
        EventOut::new("pr.labeled", Value::String(payload))
            .subject(&format!("GH P#{}: {}", pr.number, pr.title))
            .faq("Which repository?", repo)
            .faq("Which pull request?", &pr.html_url)
            .faq("Which label?", label),
    )
}

/// An issue opened.
fn issue(repo: &str, issue: &Issue) -> EventOut {
    let payload = format!(
        "Issue #{} opened by {} in {repo}: {}\n{}",
        issue.number, issue.user.login, issue.title, issue.html_url
    );
    EventOut::new("issue.opened", Value::String(payload))
        .subject(&format!("GH I#{}: {}", issue.number, issue.title))
        .faq("Which repository?", repo)
        .faq("Which issue?", &issue.html_url)
}

/// A release published.
fn release(repo: &str, release: &Release) -> EventOut {
    let payload = format!(
        "Release {} ({}) published in {repo}\n{}",
        release.tag_name, release.name, release.html_url
    );
    EventOut::new("release.published", Value::String(payload))
        .subject(&format!("GitHub release {}", release.tag_name))
        .faq("Which repository?", repo)
        .faq("Which tag?", &release.tag_name)
}

/// Commits pushed to a watched branch.
fn push(repo: &str, p: &Payload, filters: &Filters<'_>) -> Option<EventOut> {
    let branch = p.r#ref.strip_prefix("refs/heads/")?;
    if p.commits.is_empty() || !watched(branch, &filters.branches) {
        return None;
    }
    let mut payload = format!(
        "{} pushed {} commit(s) to `{branch}` in {repo}\n{}",
        p.pusher.name,
        p.commits.len(),
        p.compare
    );
    for commit in &p.commits {
        payload.push_str("\n- ");
        payload.push_str(short(&commit.id));
        payload.push(' ');
        payload.push_str(first_line(&commit.message));
    }
    Some(
        EventOut::new("push", Value::String(payload))
            .subject(&format!("Push to {branch} in {repo}"))
            .faq("Which repository?", repo)
            .faq("Which branch?", branch),
    )
}

/// An alert that became open: fixed, dismissed, withdrawn and reassigned
/// ones need no action.
fn dependabot_alert(repo: &str, action: &str, alert: &Alert) -> EventOut {
    let verb = opened(action);
    let package = &alert.dependency.package;
    let advisory = &alert.security_advisory;
    let vulnerability = &alert.security_vulnerability;
    let mut ids = advisory.ghsa_id.clone();
    if !advisory.cve_id.is_empty() {
        ids.push_str(", ");
        ids.push_str(&advisory.cve_id);
    }
    let patched = vulnerability
        .first_patched_version
        .as_ref()
        .map(|version| version.identifier.as_str())
        .filter(|identifier| !identifier.is_empty())
        .unwrap_or("none yet");
    let payload = format!(
        "Dependabot alert #{} {verb} in {repo}: {}\nSeverity: {}\nPackage: {} ({}) in {}\nVulnerable: {}; patched in {patched}\nAdvisory: {ids}\n{}",
        alert.number,
        advisory.summary,
        vulnerability.severity,
        package.name,
        package.ecosystem,
        alert.dependency.manifest_path,
        vulnerability.vulnerable_version_range,
        alert.html_url,
    );
    EventOut::new("dependabot.alert", Value::String(payload))
        .subject(&format!("GH D#{}: {}", alert.number, advisory.summary))
        .faq("Which repository?", repo)
        .faq("Which package?", &package.name)
        .faq("Which advisory?", &advisory.ghsa_id)
        .faq("Where is the alert?", &alert.html_url)
}

/// A pull request closed: merged, or closed without merging.
fn closed(repo: &str, p: &Payload, pr: &PullRequest, filters: &Filters<'_>) -> Option<EventOut> {
    if !filters.pull_request(pr) {
        return None;
    }
    let (name, lead) = if pr.merged {
        let by = pr.merged_by.as_ref().map_or(&p.sender, |user| user);
        ("pr.merged", format!("merged by {}", by.login))
    } else {
        (
            "pr.closed",
            format!("closed without merging by {}", p.sender.login),
        )
    };
    let lead = format!("Pull request #{} by {} {lead}", pr.number, pr.user.login);
    Some(pr_event(name, repo, pr, &lead, ""))
}

/// A review that approved or requested changes, or one that only comments
/// with a summary. A comment review without one is a single line comment:
/// it comes as `pull_request_review_comment`, its own event.
fn review(repo: &str, p: &Payload, filters: &Filters<'_>) -> Option<EventOut> {
    let (pr, review) = (p.pull_request.as_ref()?, p.review.as_ref()?);
    // `review.state` is lowercase in webhooks (the enum of
    // `pull_request_review.dismissed`); the REST API spells it in capitals.
    let (name, verb) = match review.state.to_ascii_lowercase().as_str() {
        "approved" => ("pr.approved", "approved"),
        "changes_requested" => ("pr.changes_requested", "requested changes on"),
        "commented" if !review.body.trim().is_empty() => ("pr.commented", "reviewed"),
        _ => return None,
    };
    if !filters.pull_request(pr) {
        return None;
    }
    let lead = format!(
        "{} {verb} pull request #{} by {}",
        review.user.login, pr.number, pr.user.login
    );
    let more = format!("{}\n{}", quote(&review.body), review.html_url);
    Some(pr_event(name, repo, pr, &lead, &more).faq("Who reviewed?", &review.user.login))
}

/// A comment on a line of a pull request's diff.
fn review_comment(repo: &str, p: &Payload, filters: &Filters<'_>) -> Option<EventOut> {
    let (pr, comment) = (p.pull_request.as_ref()?, p.comment.as_ref()?);
    if !filters.pull_request(pr) {
        return None;
    }
    let lead = format!(
        "{} commented on pull request #{} by {}",
        comment.user.login, pr.number, pr.user.login
    );
    let mut more = format!("\nOn `{}`", comment.path);
    if let Some(line) = comment.line {
        more.extend([" line ", &line.to_string()]);
    }
    more.extend([quote(&comment.body).as_str(), "\n", &comment.html_url]);
    Some(pr_event("pr.commented", repo, pr, &lead, &more))
}

/// A comment in an issue's or a pull request's conversation: both come as
/// `issue_comment`, a pull request's with `issue.pull_request`. Its payload
/// names no branch.
fn issue_comment(repo: &str, p: &Payload, filters: &Filters<'_>) -> Option<EventOut> {
    let (issue, comment) = (p.issue.as_ref()?, p.comment.as_ref()?);
    let (name, what, subject) = if issue.pull_request.is_some() {
        if !any_or_fold(&filters.authors, &issue.user.login) {
            return None;
        }
        ("pr.commented", "pull request", "P")
    } else {
        ("comment.created", "issue", "I")
    };
    let payload = format!(
        "{} commented on {what} #{} by {} in {repo}: {}{}\n{}",
        comment.user.login,
        issue.number,
        issue.user.login,
        issue.title,
        quote(&comment.body),
        comment.html_url
    );
    Some(
        EventOut::new(name, Value::String(payload))
            .subject(&format!("GH {subject}#{}: {}", issue.number, issue.title))
            .faq("Which repository?", repo)
            .faq(format!("Which {what}?"), &issue.html_url)
            .faq("Where is the comment?", &comment.html_url),
    )
}

/// An issue closed or reopened.
fn issue_state(repo: &str, p: &Payload, issue: &Issue) -> EventOut {
    let (name, mut verb) = if p.action == "closed" {
        ("issue.closed", "closed".to_owned())
    } else {
        ("issue.reopened", "reopened".to_owned())
    };
    // Why it was closed: `completed`, `not_planned`, `duplicate`.
    if name == "issue.closed" && !issue.state_reason.is_empty() {
        verb.extend([" as ", &issue.state_reason.replace('_', " ")]);
    }
    let payload = format!(
        "Issue #{} by {} {verb} by {} in {repo}: {}\n{}",
        issue.number, issue.user.login, p.sender.login, issue.title, issue.html_url
    );
    EventOut::new(name, Value::String(payload))
        .subject(&format!("GH I#{}: {}", issue.number, issue.title))
        .faq("Which repository?", repo)
        .faq("Which issue?", &issue.html_url)
}

/// A deployment status that succeeded, failed or errored; `pending` and
/// the rest fire nothing.
fn deployment(repo: &str, p: &Payload) -> Option<EventOut> {
    let (deployment, status) = (p.deployment.as_ref()?, p.deployment_status.as_ref()?);
    let (name, verb) = match status.state.as_str() {
        "success" => ("deploy.succeeded", "succeeded"),
        "failure" => ("deploy.failed", "failed"),
        "error" => ("deploy.failed", "errored"),
        _ => return None,
    };
    let environment = if status.environment.is_empty() {
        &deployment.environment
    } else {
        &status.environment
    };
    let mut payload = format!(
        "Deployment to `{environment}` {verb} in {repo}: `{}` @ {}",
        deployment.r#ref,
        short(&deployment.sha)
    );
    if !status.description.is_empty() {
        payload.extend(["\n", status.description.as_str()]);
    }
    if !status.environment_url.is_empty() {
        payload.extend(["\nEnvironment: ", status.environment_url.as_str()]);
    }
    let logs = [&status.log_url, &status.target_url]
        .into_iter()
        .find(|url| !url.is_empty());
    if let Some(logs) = logs {
        payload.extend(["\nLogs: ", logs.as_str()]);
    }
    let mut event = EventOut::new(name, Value::String(payload))
        .subject(&format!("Deploy {verb} to {environment} in {repo}"))
        .faq("Which repository?", repo)
        .faq("Which environment?", environment)
        .faq("Which commit?", &deployment.sha);
    if let Some(logs) = logs {
        event = event.faq("Where are the logs?", logs);
    }
    Some(event)
}

/// A tag created.
fn tag(repo: &str, p: &Payload) -> EventOut {
    let tag = p.r#ref.as_str();
    let payload = format!(
        "Tag `{tag}` created by {} in {repo}\n{}",
        p.sender.login, p.repository.html_url
    );
    EventOut::new("tag.created", Value::String(payload))
        .subject(&format!("GitHub tag {tag} in {repo}"))
        .faq("Which repository?", repo)
        .faq("Which tag?", tag)
}

/// A code scanning alert opened or reopened.
fn code_scanning_alert(
    repo: &str,
    action: &str,
    r#ref: &str,
    alert: &CodeScanningAlert,
) -> EventOut {
    let verb = opened(action);
    let rule = &alert.rule;
    let summary = if rule.description.is_empty() {
        &rule.id
    } else {
        &rule.description
    };
    // The rule's `severity` (`none`, `note`, `warning`, `error`): the
    // webhook's rule has no `security_severity_level`, unlike the REST API's.
    let mut payload = format!(
        "Code scanning alert #{} {verb} in {repo}: {summary}\nRule: {} ({})\nSeverity: {}",
        alert.number, rule.id, alert.tool.name, rule.severity
    );
    if !r#ref.is_empty() {
        payload.extend(["\nRef: ", r#ref]);
    }
    payload.extend(["\n", alert.html_url.as_str()]);
    EventOut::new("security.alert", Value::String(payload))
        .subject(&format!("GH C#{}: {summary}", alert.number))
        .faq("Which repository?", repo)
        .faq("Which rule?", &rule.id)
        .faq("Where is the alert?", &alert.html_url)
}

/// A secret scanning alert opened, reopened or found public. The payload
/// names the kind of secret, never the secret.
fn secret_scanning_alert(repo: &str, action: &str, alert: &SecretScanningAlert) -> EventOut {
    let verb = if action == "publicly_leaked" {
        "found leaked in public".to_owned()
    } else {
        opened(action)
    };
    let mut payload = format!(
        "Secret scanning alert #{} {verb} in {repo}: {}",
        alert.number, alert.secret_type_display_name
    );
    if !alert.validity.is_empty() {
        payload.extend(["\nValidity: ", alert.validity.as_str()]);
    }
    payload.extend(["\n", alert.html_url.as_str()]);
    EventOut::new("security.alert", Value::String(payload))
        .subject(&format!(
            "GH S#{}: {}",
            alert.number, alert.secret_type_display_name
        ))
        .faq("Which repository?", repo)
        .faq("Which kind of secret?", &alert.secret_type_display_name)
        .faq("Where is the alert?", &alert.html_url)
}

/// A pull request event: `lead`, the title, the branches, `more`, the link.
fn pr_event(name: &str, repo: &str, pr: &PullRequest, lead: &str, more: &str) -> EventOut {
    let payload = format!(
        "{lead} in {repo}: {}\n`{}` → `{}`{more}\n{}",
        pr.title, pr.head.r#ref, pr.base.r#ref, pr.html_url
    );
    EventOut::new(name, Value::String(payload))
        .subject(&format!("GH P#{}: {}", pr.number, pr.title))
        .faq("Which repository?", repo)
        .faq("Which pull request?", &pr.html_url)
}

/// `created` as `opened`, the rest as they read.
fn opened(action: &str) -> String {
    if action == "created" {
        "opened".to_owned()
    } else {
        action.replace('_', " ")
    }
}

/// `text` quoted on lines of its own, cut at [`MAX_QUOTE`] characters;
/// empty for no text.
fn quote(text: &str) -> String {
    let text = text.trim();
    let cut = text.char_indices().nth(MAX_QUOTE).map(|(end, _)| end);
    let mut out = String::new();
    for line in text[..cut.unwrap_or(text.len())].lines() {
        out.extend(["\n> ", line]);
    }
    if cut.is_some() {
        out.push('…');
    }
    out
}

/// `value` as `T`.
fn read<T: Default + for<'de> Deserialize<'de>>(value: &Value) -> Option<T> {
    T::deserialize(value).ok()
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched<S: AsRef<str>>(name: &str, globs: &[S]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob.as_ref(), name))
}

/// Whether `value` is in `list`, ignoring case; an empty list takes
/// anything. GitHub logins and label names are case-insensitive.
fn any_or_fold(list: &[&str], value: &str) -> bool {
    let value = value.to_lowercase();
    list.is_empty() || list.iter().any(|item| item.to_lowercase() == value)
}

/// The first seven characters of a commit id.
fn short(sha: &str) -> &str {
    sha.char_indices()
        .nth(7)
        .map_or(sha, |(end, _)| &sha[..end])
}

/// The first line of `text`.
fn first_line(text: &str) -> &str {
    text.split('\n').next().unwrap_or_default()
}

/// `null` read as the type's zero value, as Go's `encoding/json` does.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}

/// The parts of a GitHub delivery the hook reads. Every field is read the
/// way Go's `encoding/json` reads it: missing or `null` is the zero value.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Payload {
    #[serde(deserialize_with = "nullable")]
    action: String,
    #[serde(deserialize_with = "nullable")]
    repository: Repository,
    workflow_run: Option<WorkflowRun>,
    pull_request: Option<PullRequest>,
    requested_reviewer: Option<User>,
    #[serde(deserialize_with = "nullable")]
    label: Named,
    issue: Option<Issue>,
    release: Option<Release>,
    #[serde(deserialize_with = "nullable")]
    r#ref: String,
    #[serde(deserialize_with = "nullable")]
    compare: String,
    #[serde(deserialize_with = "nullable")]
    pusher: Named,
    #[serde(deserialize_with = "nullable")]
    commits: Vec<Commit>,
    /// A Dependabot, code scanning or secret scanning alert, read once the
    /// event says which.
    alert: Option<Value>,
    #[serde(deserialize_with = "nullable")]
    sender: User,
    review: Option<Review>,
    comment: Option<Comment>,
    deployment: Option<Deployment>,
    deployment_status: Option<DeploymentStatus>,
    #[serde(deserialize_with = "nullable")]
    ref_type: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Repository {
    #[serde(deserialize_with = "nullable")]
    full_name: String,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct User {
    #[serde(deserialize_with = "nullable")]
    login: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Named {
    #[serde(deserialize_with = "nullable")]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WorkflowRun {
    #[serde(deserialize_with = "nullable")]
    name: String,
    #[serde(deserialize_with = "nullable")]
    head_branch: String,
    #[serde(deserialize_with = "nullable")]
    head_sha: String,
    #[serde(deserialize_with = "nullable")]
    conclusion: String,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
    #[serde(deserialize_with = "nullable")]
    head_commit: HeadCommit,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HeadCommit {
    #[serde(deserialize_with = "nullable")]
    message: String,
    #[serde(deserialize_with = "nullable")]
    author: Named,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PullRequest {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    title: String,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
    #[serde(deserialize_with = "nullable")]
    user: User,
    #[serde(deserialize_with = "nullable")]
    base: GitRef,
    #[serde(deserialize_with = "nullable")]
    head: GitRef,
    #[serde(deserialize_with = "nullable")]
    merged: bool,
    merged_by: Option<User>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GitRef {
    #[serde(deserialize_with = "nullable")]
    r#ref: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Issue {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    title: String,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
    #[serde(deserialize_with = "nullable")]
    user: User,
    #[serde(deserialize_with = "nullable")]
    state_reason: String,
    /// Set when the issue is a pull request.
    pull_request: Option<IgnoredAny>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Review {
    #[serde(deserialize_with = "nullable")]
    state: String,
    #[serde(deserialize_with = "nullable")]
    body: String,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
    #[serde(deserialize_with = "nullable")]
    user: User,
}

/// An issue comment, or a pull request review comment (with `path` and
/// `line`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Comment {
    #[serde(deserialize_with = "nullable")]
    body: String,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
    #[serde(deserialize_with = "nullable")]
    user: User,
    #[serde(deserialize_with = "nullable")]
    path: String,
    line: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Deployment {
    #[serde(deserialize_with = "nullable")]
    r#ref: String,
    #[serde(deserialize_with = "nullable")]
    sha: String,
    #[serde(deserialize_with = "nullable")]
    environment: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DeploymentStatus {
    #[serde(deserialize_with = "nullable")]
    state: String,
    #[serde(deserialize_with = "nullable")]
    description: String,
    #[serde(deserialize_with = "nullable")]
    environment: String,
    #[serde(deserialize_with = "nullable")]
    environment_url: String,
    #[serde(deserialize_with = "nullable")]
    log_url: String,
    #[serde(deserialize_with = "nullable")]
    target_url: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CodeScanningAlert {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
    #[serde(deserialize_with = "nullable")]
    rule: Rule,
    #[serde(deserialize_with = "nullable")]
    tool: Named,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Rule {
    #[serde(deserialize_with = "nullable")]
    id: String,
    #[serde(deserialize_with = "nullable")]
    description: String,
    #[serde(deserialize_with = "nullable")]
    severity: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SecretScanningAlert {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
    #[serde(deserialize_with = "nullable")]
    secret_type_display_name: String,
    #[serde(deserialize_with = "nullable")]
    validity: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Release {
    #[serde(deserialize_with = "nullable")]
    tag_name: String,
    #[serde(deserialize_with = "nullable")]
    name: String,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Commit {
    #[serde(deserialize_with = "nullable")]
    id: String,
    #[serde(deserialize_with = "nullable")]
    message: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Alert {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    html_url: String,
    #[serde(deserialize_with = "nullable")]
    dependency: Dependency,
    #[serde(deserialize_with = "nullable")]
    security_advisory: Advisory,
    #[serde(deserialize_with = "nullable")]
    security_vulnerability: Vulnerability,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Dependency {
    #[serde(deserialize_with = "nullable")]
    package: Package,
    #[serde(deserialize_with = "nullable")]
    manifest_path: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Package {
    #[serde(deserialize_with = "nullable")]
    ecosystem: String,
    #[serde(deserialize_with = "nullable")]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Advisory {
    #[serde(deserialize_with = "nullable")]
    ghsa_id: String,
    #[serde(deserialize_with = "nullable")]
    cve_id: String,
    #[serde(deserialize_with = "nullable")]
    summary: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Vulnerability {
    #[serde(deserialize_with = "nullable")]
    severity: String,
    #[serde(deserialize_with = "nullable")]
    vulnerable_version_range: String,
    first_patched_version: Option<Version>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Version {
    #[serde(deserialize_with = "nullable")]
    identifier: String,
}

#[cfg(test)]
mod tests;
