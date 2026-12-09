// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Bitbucket Cloud hook, for a repository's webhook
//! (<https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/>).
//! It checks `X-Hub-Signature` (`sha256=` and the hex HMAC-SHA256 of the
//! body under the webhook's secret) and writes events an agent can act on,
//! not Bitbucket's payloads as they come. It reads the event key in
//! `X-Event-Key` and the payloads
//! <https://support.atlassian.com/bitbucket-cloud/docs/event-payloads/>
//! documents: `ci.failed` and `ci.succeeded` (a build status on a commit,
//! Bitbucket Pipelines' or another tool's), `pr.opened`,
//! `pr.changes_requested`, `pr.commented` and `push`, and since 1.1.0
//! `pr.merged`, `pr.closed`, `pr.approved`, `issue.opened`, `issue.closed`,
//! `issue.reopened`, `comment.created` and `tag.created`, named as the GitHub
//! and GitLab hooks name the same events. Optional inputs narrow them by
//! repository, branch and author. The same `.wasm` runs on mesher.sh and
//! `AgentRQ`.

mod glob;
mod payload;

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

use payload::{Account, Change, CommitStatus, Issue, PullRequest, Webhook};

/// The most events one answer may carry.
const MAX_EVENTS: usize = 32;
/// The most characters of a comment a payload quotes.
const MAX_QUOTE: usize = 500;
/// An issue's states that are closed; the rest (`submitted`, `new`,
/// `open`, `on hold`) are open.
const CLOSED: [&str; 5] = ["resolved", "duplicate", "invalid", "wontfix", "closed"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("bitbucket", env!("CARGO_PKG_VERSION"))
        .description(
            "Bitbucket Cloud build statuses, pull requests and reviews, issues, comments, pushes and tags. Checks X-Hub-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Webhook secret (the webhook's Secret in Bitbucket)")
                .secret()
                .required(),
        )
        .input(
            Input::array(
                "repositories",
                "Repositories, as globs such as my-workspace/* (empty is all)",
                InputType::String,
            )
            .placeholder("my-workspace/my-repo"),
        )
        .input(
            Input::array(
                "branches",
                "Branches pushed to or pull requests target, as globs such as release/* (empty is every branch; build statuses, issues and tags name no branch)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .input(
            Input::array(
                "authors",
                "Pull request authors, and who pushed commits or a tag, as Bitbucket nicknames (empty is anyone; issues pass)",
                InputType::String,
            )
            .placeholder("user_name"),
        )
        .event("ci.failed", "A build status on a commit is FAILED")
        .event("ci.succeeded", "A build status on a commit is SUCCESSFUL")
        .event("pr.opened", "A pull request was created")
        .event("pr.changes_requested", "Changes were requested on a pull request")
        .event("pr.commented", "A pull request was commented on")
        .event("push", "Commits were pushed to a branch")
        .event("pr.merged", "A pull request was merged")
        .event("pr.closed", "A pull request was declined")
        .event("pr.approved", "A pull request was approved")
        .event("issue.opened", "An issue was created")
        .event(
            "issue.closed",
            "An issue's status changed from an open one to resolved, duplicate, invalid, wontfix or closed",
        )
        .event(
            "issue.reopened",
            "An issue's status changed from a closed one to an open one",
        )
        .event("comment.created", "A comment was added to an issue")
        .event("tag.created", "A tag was pushed")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    // `method=signature`: Bitbucket signs with sha256 only, for now.
    let signed = request
        .header("x-hub-signature")
        .and_then(|header| header.strip_prefix("sha256="))
        .is_some_and(|signature| valid_hmac_sha256(secret.as_bytes(), &request.body, signature));
    if !signed {
        return Output::reject("X-Hub-Signature is not sha256= the body's HMAC under the secret");
    }
    let webhook = match serde_json::from_slice::<Webhook>(&request.body) {
        Ok(webhook) => webhook,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a Bitbucket Cloud event payload");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let repo = webhook.repository.full_name.as_str();
    let repositories: Vec<String> = input
        .input_strs("repositories")
        .into_iter()
        .map(str::to_lowercase)
        .collect();
    if !watched(&repo.to_lowercase(), &repositories) {
        return Output::accept(Vec::new());
    }
    let filters = Filters {
        branches: input.input_strs("branches"),
        authors: input.input_strs("authors"),
    };
    let kind = request.header("x-event-key").unwrap_or_default();
    // Another event key, or a state, branch or author not watched, fires
    // nothing.
    let events = match kind {
        "repo:commit_status_created" | "repo:commit_status_updated" => webhook
            .commit_status
            .as_ref()
            .and_then(|status| build(repo, status))
            .into_iter()
            .collect(),
        "pullrequest:created"
        | "pullrequest:changes_request_created"
        | "pullrequest:comment_created"
        | "pullrequest:fulfilled"
        | "pullrequest:rejected"
        | "pullrequest:approved" => pull_request(kind, repo, &webhook, &filters)
            .into_iter()
            .collect(),
        "issue:created" | "issue:updated" | "issue:comment_created" => {
            issue(kind, repo, &webhook).into_iter().collect()
        }
        "repo:push" => push(repo, &webhook, &filters),
        _ => Vec::new(),
    };
    Output::accept(events)
}

/// The registration's inputs that narrow what fires.
#[derive(Debug)]
struct Filters<'a> {
    branches: Vec<&'a str>,
    authors: Vec<&'a str>,
}

impl Filters<'_> {
    /// Whether `branch` is watched and `who` is one of the authors.
    fn take(&self, branch: &str, who: &Account) -> bool {
        watched(branch, &self.branches) && any_or_fold(&self.authors, &who.nickname)
    }
}

/// A build status that failed or succeeded.
fn build(repo: &str, status: &CommitStatus) -> Option<EventOut> {
    let (name, verb) = match status.state.as_str() {
        "FAILED" => ("ci.failed", "failed"),
        "SUCCESSFUL" => ("ci.succeeded", "succeeded"),
        _ => return None,
    };
    let commit = status.commit();
    let mut payload = format!(
        "Build `{}` {verb} on {} in {repo}",
        status.name,
        short(commit)
    );
    if !status.description.is_empty() {
        payload.extend([": ", status.description.as_str()]);
    }
    payload.extend(["\n", status.url.as_str()]);
    // A status is one per commit and key; each change of it has its own
    // `updated_on`.
    let key = format!(
        "{} {} {}",
        status.links.api.href, status.state, status.updated_on
    );
    Some(
        EventOut::new(name, Value::String(payload))
            .subject(&format!("CI {verb} on {}: {}", short(commit), status.name))
            .faq("Which repository?", repo)
            .faq("Which commit?", commit)
            .faq("Which build?", &status.key)
            .faq("Where are the logs?", &status.url)
            .dedup_key(key),
    )
}

/// A pull request created, changes asked on one, or a comment on one, when
/// its target branch and author are watched.
fn pull_request(
    kind: &str,
    repo: &str,
    webhook: &Webhook,
    filters: &Filters<'_>,
) -> Option<EventOut> {
    let pr = webhook.pullrequest.as_ref()?;
    if !filters.take(&pr.destination.branch.name, &pr.author) {
        return None;
    }
    let id = pr.id;
    let (name, lead, more, key) = match kind {
        "pullrequest:created" => {
            let reviewers: Vec<&str> = pr.reviewers.iter().map(Account::name).collect();
            let more = if reviewers.is_empty() {
                String::new()
            } else {
                format!("\nReviewers: {}", reviewers.join(", "))
            };
            let lead = format!("Pull request #{id} opened by {}", pr.author.name());
            ("pr.opened", lead, more, "opened".to_owned())
        }
        "pullrequest:changes_request_created" => {
            let request = webhook.changes_request.as_ref()?;
            let lead = format!(
                "Changes requested by {} on pull request #{id} by {}",
                request.user.name(),
                pr.author.name()
            );
            let key = format!("{} {}", request.user.uuid, request.date);
            ("pr.changes_requested", lead, String::new(), key)
        }
        "pullrequest:approved" => {
            let approval = webhook.approval.as_ref()?;
            let lead = format!(
                "{} approved pull request #{id} by {}",
                approval.user.name(),
                pr.author.name()
            );
            let key = format!("{} {}", approval.user.uuid, approval.date);
            ("pr.approved", lead, String::new(), key)
        }
        // A pull request is merged or declined once: declined is final.
        "pullrequest:fulfilled" => {
            let lead = format!(
                "Pull request #{id} by {} merged by {}",
                pr.author.name(),
                webhook.actor.name()
            );
            ("pr.merged", lead, String::new(), String::new())
        }
        "pullrequest:rejected" => {
            let lead = format!(
                "Pull request #{id} by {} declined by {}",
                pr.author.name(),
                webhook.actor.name()
            );
            ("pr.closed", lead, quote(&pr.reason), String::new())
        }
        _ => {
            let comment = webhook.comment.as_ref()?;
            let lead = format!(
                "{} commented on pull request #{id} by {}",
                webhook.actor.name(),
                pr.author.name()
            );
            let mut more = String::new();
            if let Some(inline) = &comment.inline {
                more.extend(["\nOn `", inline.path.as_str(), "`"]);
                if let Some(line) = inline.to {
                    more.extend([" line ", &line.to_string()]);
                }
            }
            more.extend([
                quote(&comment.content.raw).as_str(),
                "\n",
                comment.links.html.href.as_str(),
            ]);
            ("pr.commented", lead, more, comment.id.to_string())
        }
    };
    let key = format!("{kind} {repo}#{id} {key}");
    Some(pr_event(name, repo, pr, &lead, &more).dedup_key(key.trim_end()))
}

/// A pull request event: `lead`, the title, the branches, `more`, the link.
fn pr_event(name: &str, repo: &str, pr: &PullRequest, lead: &str, more: &str) -> EventOut {
    let url = pr.links.html.href.as_str();
    let (from, to) = (&pr.source.branch.name, &pr.destination.branch.name);
    let payload = format!(
        "{lead} in {repo}: {}\n`{from}` → `{to}`{more}\n{url}",
        pr.title
    );
    EventOut::new(name, Value::String(payload))
        .subject(&format!("BB P#{}: {}", pr.id, pr.title))
        .faq("Which repository?", repo)
        .faq("Which pull request?", url)
        .faq("Which branch does it target?", to)
}

/// One event per watched branch the push added commits to; deleted
/// branches and tags fire nothing.
fn push(repo: &str, webhook: &Webhook, filters: &Filters<'_>) -> Vec<EventOut> {
    webhook
        .push
        .changes
        .iter()
        .filter_map(|change| {
            pushed(repo, &webhook.actor, change, filters)
                .or_else(|| tagged(repo, &webhook.actor, change, filters))
        })
        .take(MAX_EVENTS)
        .collect()
}

fn pushed(repo: &str, actor: &Account, change: &Change, filters: &Filters<'_>) -> Option<EventOut> {
    let new = change.new.as_ref().filter(|new| new.kind == "branch")?;
    let branch = new.name.as_str();
    if change.commits.is_empty() || !filters.take(branch, actor) {
        return None;
    }
    let forced = if change.forced { " (forced)" } else { "" };
    let mut payload = format!(
        "{} pushed to `{branch}`{forced} in {repo}\n{}",
        actor.name(),
        change.links.html.href
    );
    for commit in &change.commits {
        payload.extend([
            "\n- ",
            short(&commit.hash),
            " ",
            first_line(&commit.message),
        ]);
    }
    if change.truncated {
        payload.push_str("\n- … older commits");
    }
    let old = change
        .old
        .as_ref()
        .map_or_default(|old| old.target.hash.as_str());
    Some(
        EventOut::new("push", Value::String(payload))
            .subject(&format!("Push to {branch} in {repo}"))
            .faq("Which repository?", repo)
            .faq("Which branch?", branch)
            .faq("Which commit is the newest?", &new.target.hash)
            .dedup_key(format!(
                "repo:push {repo} {branch} {old}..{}",
                new.target.hash
            )),
    )
}

/// A tag created by a push, when its pusher is watched; a tag names no
/// branch.
fn tagged(repo: &str, actor: &Account, change: &Change, filters: &Filters<'_>) -> Option<EventOut> {
    let new = change.new.as_ref().filter(|new| new.kind == "tag")?;
    if change.old.is_some() || !any_or_fold(&filters.authors, &actor.nickname) {
        return None;
    }
    let tag = new.name.as_str();
    let payload = format!(
        "Tag `{tag}` pushed by {} in {repo} @ {}: {}\n{}",
        actor.name(),
        short(&new.target.hash),
        first_line(&new.target.message),
        change.links.html.href
    );
    Some(
        EventOut::new("tag.created", Value::String(payload))
            .subject(&format!("Bitbucket tag {tag} in {repo}"))
            .faq("Which repository?", repo)
            .faq("Which tag?", tag)
            .faq("Which commit?", &new.target.hash)
            .dedup_key(format!("repo:push {repo} tag {tag} {}", new.target.hash)),
    )
}

/// An issue created, commented on, or whose status went from open to
/// closed or back; another update fires nothing.
fn issue(kind: &str, repo: &str, webhook: &Webhook) -> Option<EventOut> {
    let issue = webhook.issue.as_ref()?;
    let id = issue.id;
    let who = webhook.actor.name();
    let (name, lead, more, key) = match kind {
        "issue:created" => (
            "issue.opened",
            format!("Issue #{id} created by {who}"),
            String::new(),
            String::new(),
        ),
        "issue:updated" => {
            let status = webhook.changes.status.as_ref()?;
            let name = match (closed(&status.old), closed(&status.new)) {
                (false, true) => "issue.closed",
                (true, false) => "issue.reopened",
                _ => return None,
            };
            let lead = format!("Issue #{id} {} → {} by {who}", status.old, status.new);
            let comment = webhook.comment.as_ref().map_or(0, |c| c.id);
            (
                name,
                lead,
                String::new(),
                format!("{} {comment}", status.new),
            )
        }
        _ => {
            let comment = webhook.comment.as_ref()?;
            let lead = format!("{who} commented on issue #{id}");
            let more = format!(
                "{}\n{}",
                quote(&comment.content.raw),
                comment.links.html.href
            );
            ("comment.created", lead, more, comment.id.to_string())
        }
    };
    let key = format!("{kind} {repo}#{id} {key}");
    Some(issue_event(name, repo, issue, &lead, &more).dedup_key(key.trim_end()))
}

/// An issue event: `lead`, the title, `more`, the link.
fn issue_event(name: &str, repo: &str, issue: &Issue, lead: &str, more: &str) -> EventOut {
    let url = issue.links.html.href.as_str();
    let payload = format!("{lead} in {repo}: {}{more}\n{url}", issue.title);
    EventOut::new(name, Value::String(payload))
        .subject(&format!("BB I#{}: {}", issue.id, issue.title))
        .faq("Which repository?", repo)
        .faq("Which issue?", url)
}

/// Whether an issue's `state` is a closed one.
fn closed(state: &str) -> bool {
    CLOSED.contains(&state)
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

/// Whether `name` matches one of `globs`; none watches everything.
fn watched<S: AsRef<str>>(name: &str, globs: &[S]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob.as_ref(), name))
}

/// Whether `value` is in `list`, ignoring case; an empty list takes
/// anything.
fn any_or_fold(list: &[&str], value: &str) -> bool {
    let value = value.to_lowercase();
    list.is_empty() || list.iter().any(|item| item.to_lowercase() == value)
}

/// The first seven characters of a commit hash.
fn short(hash: &str) -> &str {
    hash.char_indices()
        .nth(7)
        .map_or(hash, |(end, _)| &hash[..end])
}

/// The first line of `text`.
fn first_line(text: &str) -> &str {
    text.split('\n').next().unwrap_or_default()
}

#[cfg(test)]
mod tests;
