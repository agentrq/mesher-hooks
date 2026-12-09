// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Sentry hook: for a Sentry integration's webhooks. It takes a request
//! whose `Sentry-Hook-Signature` is the HMAC-SHA256 of its body under the
//! integration's client secret, and writes the events an agent can act on,
//! not Sentry's payload as it came: an issue created, unresolved (and then
//! also regressed or escalating, when its substatus says so), assigned,
//! resolved or archived; an error; an issue alert or an activity alert
//! fired; a metric alert gone critical, to warning or resolved; a comment on
//! an issue added or edited; or a Seer run that found a root cause, proposed
//! a fix, opened pull requests, stopped or failed. Each says what happened
//! in a few lines, has a subject and answers the questions an agent asks
//! first; `Request-ID` keeps a delivery sent twice from firing twice. A
//! registration may watch some projects only; anything else is accepted and
//! writes nothing.
//!
//! It began as a port of `AgentRQ`'s Go hook and reads a body exactly as
//! Go's `encoding/json` did; the events past the Go hook's (regressed,
//! escalating, comment edited, activity alerts and Seer) and the cut of a
//! long comment are this hook's own. Everything they read is in Sentry's
//! docs, <https://docs.sentry.io/organization/integrations/integration-platform/webhooks/>:
//! `issues` (`substatus`), `comments` (`updated`), `activity-alerts`
//! (`data.issue`, `data.activity.type`, `data.activity.details`,
//! `data.alert`) and `seer` (`run_id`, `group_id`, `root_cause`, `solution`,
//! `pull_requests`, `stop`, `failure_reason`).

use std::borrow::Cow;

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

use payload::{Assignee, Data, Event, Issue, Payload};

mod payload;
mod printable;
mod quote;

/// The most bytes of a comment, an activity's summary or a Seer run's text
/// an event carries.
const MAX_TEXT: usize = 4 << 10;
/// What a text that was cut ends with.
const CUT: &str = "\n… (cut; the rest is in Sentry)";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("sentry", env!("CARGO_PKG_VERSION"))
        .description(
            "Issues, errors, issue, metric and activity alerts, comments and Seer runs. Checks \
             Sentry-Hook-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("clientSecret", "Client secret of the Sentry integration")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project slugs (empty is every project; Seer runs name none, so a registration \
                 with projects takes none)",
                InputType::String,
            )
            .placeholder("backend, web"),
        )
        .event("issue.created", "A new issue was created")
        .event("issue.unresolved", "A resolved or archived issue came back")
        .event(
            "issue.regressed",
            "A resolved issue came back (also sent as issue.unresolved)",
        )
        .event(
            "issue.escalating",
            "An archived issue is escalating (also sent as issue.unresolved)",
        )
        .event("issue.assigned", "An issue was assigned")
        .event("issue.resolved", "An issue was resolved")
        .event("issue.archived", "An issue was archived")
        .event("error.created", "An error event was received")
        .event("alert.triggered", "An issue alert rule fired")
        .event("metric_alert.critical", "A metric alert went critical")
        .event("metric_alert.warning", "A metric alert went to warning")
        .event("metric_alert.resolved", "A metric alert was resolved")
        .event("comment.created", "A comment was added to an issue")
        .event("comment.updated", "A comment on an issue was edited")
        .event(
            "activity_alert.triggered",
            "An alert on issue activity fired, such as Seer finding a root cause",
        )
        .event(
            "seer.root_cause_completed",
            "Seer found the root cause of an issue",
        )
        .event(
            "seer.solution_completed",
            "Seer proposed a fix for an issue",
        )
        .event("seer.pr_created", "Seer opened pull requests with a fix")
        .event(
            "seer.stopped",
            "A Seer run stopped early, saying what to do about it",
        )
        .event("seer.errored", "A Seer run failed")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("clientSecret").unwrap_or_default();
    let signature = request.header("sentry-hook-signature").unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &request.body, signature) {
        return Output::reject("Sentry-Hook-Signature does not match the client secret");
    }
    let (payload, ok) = gojson::unmarshal::<Payload>(&gojson::lossy(&request.body));
    if !ok {
        return Output::reject("the body is not JSON");
    }
    let resource = request.header("sentry-hook-resource").unwrap_or_default();
    let id = request.header("request-id").unwrap_or_default();
    let projects = projects(input);
    // None for an installation, an action of no interest, or a project not
    // watched.
    let Some(event) = to_event(resource, &payload, &projects) else {
        return Output::accept(Vec::new());
    };
    let mut events = vec![event.dedup_key(id)];
    if let Some(event) = came_back(resource, &payload, &projects) {
        // Without a Request-ID, `/issue.regressed` would be every such
        // event's key, and the host would keep only the first.
        let key = if id.is_empty() {
            String::new()
        } else {
            format!("{id}/{}", event.name)
        };
        events.push(event.dedup_key(key));
    }
    Output::accept(events)
}

/// The projects a registration watches, as Go reads a `[]string`: an item
/// that is not a string is empty.
fn projects(input: &HandleInput) -> Vec<&str> {
    match input.inputs.get("projects") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().unwrap_or_default())
            .collect(),
        _ => Vec::new(),
    }
}

/// The event the delivery of `resource` stands for, if any.
fn to_event(resource: &str, p: &Payload, projects: &[&str]) -> Option<EventOut> {
    let d = &p.data;
    if resource == "issue"
        && let Some(issue) = &d.issue
    {
        return issue_event(&p.action, issue, projects);
    }
    if resource == "error"
        && p.action == "created"
        && let Some(e) = &d.error
    {
        if !watched(projects, &[e.project()]) {
            return None;
        }
        let head = format!("Sentry error in {}", e.project());
        let event = EventOut::new("error.created", describe(e, &head))
            .subject(&format!("Sentry error: {}", e.title));
        return Some(event_faq(event, e));
    }
    if resource == "event_alert"
        && p.action == "triggered"
        && let Some(e) = &d.event
    {
        if !watched(projects, &[e.project()]) {
            return None;
        }
        let rule = &d.triggered_rule;
        let head = format!(
            "Sentry alert {} fired in {}",
            quote::quote(rule),
            e.project()
        );
        let event = EventOut::new("alert.triggered", describe(e, &head))
            .subject(&format!("Sentry alert {rule}: {}", e.title));
        return Some(event_faq(event, e).faq("Which alert rule?", rule.as_str()));
    }
    if resource == "metric_alert"
        && let Some(alert) = &d.metric_alert
        && matches!(p.action.as_str(), "critical" | "warning" | "resolved")
    {
        let rule = &alert.alert_rule;
        let rule_projects = rule.projects.as_slice();
        if !watched(projects, rule_projects) {
            return None;
        }
        let joined = rule_projects.join(", ");
        let payload = format!(
            "{}\n{}\nProjects: {joined}\n{}",
            d.description_title, d.description_text, d.web_url
        );
        let event = EventOut::new(format!("metric_alert.{}", p.action), Value::String(payload))
            .subject(&format!("Sentry metric alert {}: {}", p.action, rule.name))
            .faq("Which alert rule?", rule.name.as_str())
            .faq("Which projects?", joined)
            .faq("Where is the alert?", d.web_url.as_str());
        return Some(event);
    }
    if resource == "comment"
        && matches!(p.action.as_str(), "created" | "updated")
        && let Some(comment) = &d.comment
    {
        let slug = &d.project_slug;
        if !watched(projects, &[slug.as_str()]) {
            return None;
        }
        let who = if p.actor.name.is_empty() {
            "Someone"
        } else {
            &p.actor.name
        };
        let issue = &d.issue_id;
        let comment = cut(comment);
        let (verb, edited) = if p.action == "created" {
            ("commented on", "")
        } else {
            ("edited a comment on", " edited")
        };
        let payload = format!("{who} {verb} Sentry issue {issue} in {slug}:\n{comment}");
        let event = EventOut::new(format!("comment.{}", p.action), Value::String(payload))
            .subject(&format!("Sentry comment{edited} on {slug} issue {issue}"))
            .faq("Which project?", slug.as_str())
            .faq("What is the issue id?", issue.as_str());
        return Some(event);
    }
    if resource == "activity_alert" && p.action == "triggered" {
        return activity_event(d, projects);
    }
    // A Seer run names no project: a registration narrowed to some cannot
    // tell it is one of theirs.
    if resource == "seer" && projects.is_empty() {
        return seer_event(&p.action, d);
    }
    None
}

/// The second event of an issue unresolved because it regressed or is
/// escalating, which the docs tell apart by its `substatus`.
fn came_back(resource: &str, p: &Payload, projects: &[&str]) -> Option<EventOut> {
    let issue = p.data.issue.as_ref()?;
    let substatus = issue.substatus.as_str();
    if resource != "issue"
        || p.action != "unresolved"
        || !matches!(substatus, "regressed" | "escalating")
        || !watched(projects, &[issue.project.slug.as_str()])
    {
        return None;
    }
    let payload = describe_issue(substatus, &issue.project.slug, issue);
    let event = EventOut::new(format!("issue.{substatus}"), Value::String(payload)).subject(
        &format!("Sentry {} {substatus}: {}", issue.short_id, issue.title),
    );
    Some(issue_faq(event, issue))
}

/// The event of an alert on issue activity, such as a Seer step done.
fn activity_event(d: &Data, projects: &[&str]) -> Option<EventOut> {
    let (issue, activity) = (d.issue.as_ref()?, d.activity.as_ref()?);
    let slug = &issue.project.slug;
    if !watched(projects, &[slug.as_str()]) {
        return None;
    }
    let (title, link) = d.alert.as_ref().map_or_default(|alert| {
        // The docs name the alert's page `web_url`; their example sends it
        // as `url`.
        let link = if alert.web_url.is_empty() {
            &alert.url
        } else {
            &alert.web_url
        };
        (alert.title.as_str(), link.as_str())
    });
    let kind = &activity.kind;
    let rule = if title.is_empty() {
        String::new()
    } else {
        format!(" {}", quote::quote(title))
    };
    let mut payload = format!(
        "Sentry activity alert{rule} fired in {slug}: {kind}\nIssue {}: {}",
        issue.short_id, issue.title
    );
    let details = &activity.details;
    if !details.summary.is_empty() {
        payload.push('\n');
        payload.push_str(&cut(&details.summary));
    }
    for pr in details.pull_requests.as_slice() {
        if !pr.url.is_empty() {
            let at = [pr.repo_name.as_str(), &pr.url].join(" ");
            line(&mut payload, "Pull request: ", at.trim_start());
        }
    }
    line(&mut payload, "", &issue.web_url);
    line(&mut payload, "Alert: ", link);
    let event = EventOut::new("activity_alert.triggered", Value::String(payload)).subject(
        &format!("Sentry {} {kind}: {}", issue.short_id, issue.title),
    );
    let mut event = issue_faq(event, issue);
    if !title.is_empty() {
        event = event.faq("Which alert rule?", title);
    }
    let event = event.faq("What happened?", kind.as_str());
    Some(event)
}

/// The event of a Seer run's `action`, if it is one of interest. Its
/// payload names the issue by id only, and no project.
fn seer_event(action: &str, d: &Data) -> Option<EventOut> {
    let issue = &d.group_id;
    let mut lines = String::new();
    let head = match action {
        "root_cause_completed" => {
            let cause = d.root_cause.as_ref()?;
            line(&mut lines, "Root cause: ", &cause.one_line_description);
            line(&mut lines, "Repository: ", &cause.relevant_repo);
            "found the root cause of"
        }
        "solution_completed" => {
            let solution = d.solution.as_ref()?;
            line(&mut lines, "Fix: ", &solution.one_line_summary);
            for (n, step) in solution.steps.as_slice().iter().enumerate() {
                line(&mut lines, &format!("{}. ", n + 1), &step.title);
            }
            "proposed a fix for"
        }
        "pr_created" => {
            for pr in d.pull_requests.as_slice() {
                let url = &pr.pull_request.pr_url;
                if !url.is_empty() {
                    let at = [pr.repo_name.as_str(), url].join(" ");
                    line(&mut lines, "Pull request: ", at.trim_start());
                }
            }
            "opened pull requests for"
        }
        "stopped" => {
            let stop = d.stop.as_ref()?;
            line(&mut lines, "Reason: ", &stop.reason);
            line(&mut lines, "Suggestion: ", &stop.suggestion);
            "stopped early on"
        }
        "errored" => {
            let reason = match d.failure_reason.as_str() {
                "" => "unknown",
                reason => reason,
            };
            line(&mut lines, "Reason: ", reason);
            "failed on"
        }
        // Started, coding done (whole diffs), ready for review, iterations.
        _ => return None,
    };
    let head = format!("Sentry Seer {head} issue {issue}");
    let mut payload = head.clone();
    payload.push_str(&cut(&lines));
    line(&mut payload, "Seer run: ", &d.run_id);
    let mut event = EventOut::new(format!("seer.{action}"), Value::String(payload))
        .subject(&head)
        .faq("What is the issue id?", issue.as_str())
        .faq("Which Seer run?", d.run_id.as_str());
    let prs: Vec<&str> = d
        .pull_requests
        .as_slice()
        .iter()
        .map(|pr| pr.pull_request.pr_url.as_str())
        .filter(|url| !url.is_empty())
        .collect();
    if !prs.is_empty() {
        event = event.faq("Which pull requests?", prs.join(", "));
    }
    Some(event)
}

/// The event of an issue's `action`, if it is one of interest.
fn issue_event(action: &str, issue: &Issue, projects: &[&str]) -> Option<EventOut> {
    let slug = &issue.project.slug;
    if !watched(projects, &[slug.as_str()]) {
        return None;
    }
    // What an older Sentry calls archiving an issue.
    let action = if action == "ignored" {
        "archived"
    } else {
        action
    };
    let verb: Cow<'_, str> = match action {
        "created" | "resolved" | "archived" => action.into(),
        "unresolved" => "unresolved again".into(),
        "assigned" => match assignee(&issue.assigned_to) {
            to if to.is_empty() => "assigned".into(),
            to => format!("assigned to {to}").into(),
        },
        _ => return None,
    };
    let payload = describe_issue(&verb, slug, issue);
    let event = EventOut::new(format!("issue.{action}"), Value::String(payload))
        .subject(&format!("Sentry {}: {}", issue.short_id, issue.title));
    Some(issue_faq(event, issue))
}

/// The payload of an issue that was `verb` in project `slug`.
fn describe_issue(verb: &str, slug: &str, issue: &Issue) -> String {
    format!(
        "Sentry issue {} {verb} in {slug}: {}\nCulprit: {}\nLevel: {}, {} event(s), {} user(s)\n{}",
        issue.short_id,
        issue.title,
        issue.culprit,
        issue.level,
        issue.count,
        issue.user_count,
        issue.web_url,
    )
}

/// `event` with the questions about `issue` answered.
fn issue_faq(event: EventOut, issue: &Issue) -> EventOut {
    event
        .faq("Which project?", issue.project.slug.as_str())
        .faq("Which issue?", issue.web_url.as_str())
        .faq("What is the issue id?", issue.id.as_str())
}

/// `text`, cut to at most [`MAX_TEXT`] bytes at a character boundary.
fn cut(text: &str) -> Cow<'_, str> {
    if text.len() <= MAX_TEXT {
        return text.into();
    }
    let mut end = MAX_TEXT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{CUT}", &text[..end]).into()
}

/// `text` with a line of `label` and `value` when there is a value.
fn line(text: &mut String, label: &str, value: &str) {
    if !value.is_empty() {
        text.push('\n');
        text.push_str(label);
        text.push_str(value);
    }
}

/// The payload of an error event: `head`, then the event.
fn describe(e: &Event, head: &str) -> Value {
    Value::String(format!(
        "{head}: {}\nCulprit: {}\nLevel: {}\n{}",
        e.title, e.culprit, e.level, e.web_url
    ))
}

/// `event` with the questions about the error event `e` answered.
fn event_faq(event: EventOut, e: &Event) -> EventOut {
    event
        .faq("Which project?", e.project())
        .faq("Which event?", e.web_url.as_str())
        .faq("What is the issue id?", e.issue_id.as_str())
        .faq("What is the event id?", e.id.as_str())
}

/// Whom an issue is assigned to, from its JSON as it was sent: a user or a
/// team, by name, else a user's email; empty when it is neither.
fn assignee(json: &str) -> String {
    let (to, _) = gojson::unmarshal::<Assignee>(json);
    if to.name.is_empty() {
        to.email
    } else {
        to.name
    }
}

/// Whether one of `projects` is in `list`; an empty list watches every
/// project.
fn watched<S: AsRef<str>>(list: &[&str], projects: &[S]) -> bool {
    list.is_empty()
        || projects
            .iter()
            .any(|project| list.contains(&project.as_ref()))
}

#[cfg(test)]
mod tests;
