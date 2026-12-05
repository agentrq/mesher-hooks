// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Sentry hook: for a Sentry integration's webhooks. It takes a request
//! whose `Sentry-Hook-Signature` is the HMAC-SHA256 of its body under the
//! integration's client secret, and writes one event an agent can act on,
//! not Sentry's payload as it came: an issue created, unresolved, assigned,
//! resolved or archived; an error; an issue alert fired; a metric alert gone
//! critical, to warning or resolved; or a comment on an issue. Each says
//! what happened in a few lines, has a subject and answers the questions an
//! agent asks first; `Request-ID` keeps a delivery sent twice from firing
//! twice. A registration may watch some projects only; anything else is
//! accepted and writes nothing.
//!
//! It is a port of `AgentRQ`'s Go hook and reads a body exactly as Go's
//! `encoding/json` did.

use std::borrow::Cow;

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

use payload::{Assignee, Event, Issue, Payload};

mod gojson;
mod payload;
mod printable;
mod quote;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("sentry", env!("CARGO_PKG_VERSION"))
        .description(
            "Issues, errors, issue and metric alerts, and comments. Checks Sentry-Hook-Signature.",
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
                "Project slugs (empty is every project)",
                InputType::String,
            )
            .placeholder("backend, web"),
        )
        .event("issue.created", "A new issue was created")
        .event("issue.unresolved", "A resolved or archived issue came back")
        .event("issue.assigned", "An issue was assigned")
        .event("issue.resolved", "An issue was resolved")
        .event("issue.archived", "An issue was archived")
        .event("error.created", "An error event was received")
        .event("alert.triggered", "An issue alert rule fired")
        .event("metric_alert.critical", "A metric alert went critical")
        .event("metric_alert.warning", "A metric alert went to warning")
        .event("metric_alert.resolved", "A metric alert was resolved")
        .event("comment.created", "A comment was added to an issue")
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
    match to_event(resource, &payload, &projects(input)) {
        Some(event) => Output::accept(vec![
            event.dedup_key(request.header("request-id").unwrap_or_default()),
        ]),
        // An installation, an action of no interest, or a project not watched.
        None => Output::accept(Vec::new()),
    }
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
        && p.action == "created"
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
        let payload = format!("{who} commented on Sentry issue {issue} in {slug}:\n{comment}");
        let event = EventOut::new("comment.created", Value::String(payload))
            .subject(&format!("Sentry comment on {slug} issue {issue}"))
            .faq("Which project?", slug.as_str())
            .faq("What is the issue id?", issue.as_str());
        return Some(event);
    }
    None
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
    let payload = format!(
        "Sentry issue {} {verb} in {slug}: {}\nCulprit: {}\nLevel: {}, {} event(s), {} user(s)\n{}",
        issue.short_id,
        issue.title,
        issue.culprit,
        issue.level,
        issue.count,
        issue.user_count,
        issue.web_url,
    );
    let event = EventOut::new(format!("issue.{action}"), Value::String(payload))
        .subject(&format!("Sentry {}: {}", issue.short_id, issue.title))
        .faq("Which project?", slug.as_str())
        .faq("Which issue?", issue.web_url.as_str())
        .faq("What is the issue id?", issue.id.as_str());
    Some(event)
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
