// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The GitHub hook, for a repository's or an organisation's webhook. It
//! checks `X-Hub-Signature-256` against the registration's webhook secret
//! and writes events an agent can act on, not GitHub's payloads as they
//! come: `ci.failed`, `ci.succeeded`, `pr.opened`, `pr.review_requested`,
//! `pr.labeled`, `issue.opened`, `release.published`, `push` and
//! `dependabot.alert`. Optional inputs narrow them by repository, branch,
//! label and author. The same `.wasm` runs on mesher.sh and `AgentRQ`.

mod glob;

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("github", env!("CARGO_PKG_VERSION"))
        .description(
            "CI runs, pull requests, issues, releases, pushes and Dependabot alerts. Checks X-Hub-Signature-256.",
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
                "Branches, as globs such as release/* (empty is every branch)",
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
                "Authors for pr.labeled, as GitHub logins (empty is anyone)",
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
        ) => Some(dependabot_alert(repo, action, p.alert.as_ref()?)),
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
    let verb = if action == "created" {
        "opened".to_owned()
    } else {
        action.replace('_', " ")
    };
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
    alert: Option<Alert>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Repository {
    #[serde(deserialize_with = "nullable")]
    full_name: String,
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
