// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Linear hook: for a Linear webhook. It takes a request whose
//! `Linear-Signature` is the hex HMAC-SHA256 of the body under the webhook's
//! signing secret and whose `webhookTimestamp` is within a minute of now, and
//! writes the events an agent acts on, not Linear's payload as it came: an
//! issue created, assigned, moved to another status, given another priority,
//! added to a cycle, given a label or deleted; an issue's SLA at high risk or
//! breached; a comment on an issue added or edited; and a project update
//! posted. One update can change several of these at once and then writes
//! one event for each. Each says what happened in a few lines, has a subject
//! and answers the questions an agent asks first. A registration may take
//! only some teams, assignees and labels, only comments with a keyword, and
//! may ignore the changes of some users (such as the agent's own); anything
//! else (other changes, comment removals, projects, cycles, any other
//! entity) is accepted and writes nothing.
//!
//! Set up a webhook (Settings → API → New webhook, or the `webhookCreate`
//! mutation) with the hook's URL, the data change events `Issues`,
//! `Issue comments` and `Project updates` and the `Issue SLA` events, and
//! paste the webhook's signing secret, shown on its detail page.
//!
//! Everything it reads is in Linear's documentation:
//! - <https://linear.app/developers/webhooks.md>: setting a webhook up, the
//!   headers, the data change payload (`action`, `type`, `actor`, `data`,
//!   `url`, `updatedFrom`, `webhookTimestamp`), its example (a comment
//!   created), the other events' payload (`Issue SLA`: its actions `set`,
//!   `highRisk` and `breached`, and `issueData`) and securing webhooks
//!   (`Linear-Signature`, the one-minute window)
//! - the Webhooks schema that page points to, which Linear publishes in its
//!   SDK: <https://github.com/linear/linear/blob/master/packages/sdk/src/schema.graphql>
//!   (`IssueWebhookPayload`, `CommentWebhookPayload`,
//!   `ProjectUpdateWebhookPayload`, `IssueSlaWebhookPayload`, the child and
//!   actor types they hold, and `ProjectUpdateHealthType`), and the event
//!   types its webhook client names (`IssueSLA`, `ProjectUpdate`):
//!   <https://github.com/linear/linear/blob/master/packages/sdk/src/webhooks/types.ts>

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::de::DeserializeOwned;
use serde_json::Value;

use payload::{Comment, Issue, Label, ProjectUpdate, Webhook};

mod auth;
mod payload;

/// An issue was created.
pub const ISSUE_CREATED: &str = "issue.created";
/// An issue was assigned to someone.
pub const ISSUE_ASSIGNED: &str = "issue.assigned";
/// An issue moved to another workflow state.
pub const ISSUE_STATUS_CHANGED: &str = "issue.status_changed";
/// An issue was given a label.
pub const ISSUE_LABELED: &str = "issue.labeled";
/// An issue was given another priority.
pub const ISSUE_PRIORITY_CHANGED: &str = "issue.priority_changed";
/// An issue was added to a cycle, or moved to another.
pub const ISSUE_CYCLE_CHANGED: &str = "issue.cycle_changed";
/// An issue was deleted.
pub const ISSUE_DELETED: &str = "issue.deleted";
/// An issue's SLA is at high risk of being breached.
pub const ISSUE_SLA_HIGH_RISK: &str = "issue.sla_high_risk";
/// An issue's SLA was breached.
pub const ISSUE_SLA_BREACHED: &str = "issue.sla_breached";
/// A comment was added to an issue.
pub const COMMENT_CREATED: &str = "comment.created";
/// A comment on an issue was edited.
pub const COMMENT_UPDATED: &str = "comment.updated";
/// A project update was posted.
pub const PROJECT_UPDATE_CREATED: &str = "project_update.created";

/// The most bytes of an issue's description an event carries.
const MAX_DESCRIPTION: usize = 4 << 10;
/// The most bytes of a comment or a project update an event carries.
const MAX_COMMENT: usize = 4 << 10;
/// What a description or comment that was cut ends with.
const CUT: &str = "\n… (cut; the rest is in Linear)";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("linear", env!("CARGO_PKG_VERSION"))
        .description(
            "Issues created, assigned, moved, reprioritized, added to a cycle, labeled and \
             deleted, SLAs at risk or breached, comments on issues and project updates. Checks \
             Linear-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Signing secret of the Linear webhook")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "teams",
                "Team keys, such as ENG (empty is every team; project updates are not narrowed)",
                InputType::String,
            )
            .placeholder("ENG, OPS"),
        )
        .input(
            Input::array(
                "assignees",
                "Assignees: Linear user ids or emails; an issue event's issue must be assigned \
                 to one (empty is any issue; comments and project updates are not narrowed)",
                InputType::String,
            )
            .placeholder("agent@example.com"),
        )
        .input(
            Input::array(
                "labels",
                "Labels; an issue event's issue must have one, a labeled event must add one \
                 (empty is any issue; comments and project updates are not narrowed)",
                InputType::String,
            )
            .placeholder("agent, bug"),
        )
        .input(
            Input::array(
                "commentKeywords",
                "Comment keywords; a comment added or edited must contain one (empty is any \
                 comment)",
                InputType::String,
            )
            .placeholder("/agent"),
        )
        .input(
            Input::array(
                "ignore",
                "Ignore: Linear user ids or emails whose own changes and comments never fire, \
                 such as the agent's",
                InputType::String,
            )
            .placeholder("agent@example.com"),
        )
        .event(ISSUE_CREATED, "An issue was created")
        .event(ISSUE_ASSIGNED, "An issue was assigned to someone")
        .event(
            ISSUE_STATUS_CHANGED,
            "An issue moved to another status, such as In Progress or Done",
        )
        .event(ISSUE_LABELED, "An issue was given a label")
        .event(
            ISSUE_PRIORITY_CHANGED,
            "An issue was given another priority, such as Urgent",
        )
        .event(
            ISSUE_CYCLE_CHANGED,
            "An issue was added to a cycle, or moved to another",
        )
        .event(ISSUE_DELETED, "An issue was deleted")
        .event(
            ISSUE_SLA_HIGH_RISK,
            "An issue's SLA is at high risk of being breached",
        )
        .event(ISSUE_SLA_BREACHED, "An issue's SLA was breached")
        .event(COMMENT_CREATED, "A comment was added to an issue")
        .event(COMMENT_UPDATED, "A comment on an issue was edited")
        .event(
            PROJECT_UPDATE_CREATED,
            "A project update was posted, with the project's health",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request) {
        return Output::reject(reason);
    }
    let webhook = match serde_json::from_slice::<Webhook>(&request.body) {
        Ok(webhook) => webhook,
        Err(error) if error.is_data() => {
            return Output::ignore("the body is not a Linear webhook event");
        }
        Err(_) => return Output::reject("the body is not JSON"),
    };
    if let Err(reason) = auth::fresh(webhook.sent, &input.now) {
        return Output::reject(reason);
    }
    let ignore = input.input_strs("ignore");
    let actor = &webhook.actor;
    if [&actor.id, &actor.email]
        .into_iter()
        .any(|id| contains_fold(&ignore, id))
    {
        return Output::accept(Vec::new());
    }
    let events = match (webhook.kind.as_str(), webhook.action.as_str()) {
        ("Issue", "create" | "update" | "remove") => {
            match data::<Issue>(&webhook, "data", &webhook.data, "issue") {
                Ok(issue) => issue_events(input, &webhook, &issue),
                Err(output) => return output,
            }
        }
        ("IssueSLA", action @ ("highRisk" | "breached")) => {
            match data::<Issue>(&webhook, "issueData", &webhook.issue_data, "issue") {
                Ok(issue) => sla_event(input, &webhook, &issue, action)
                    .into_iter()
                    .collect(),
                Err(output) => return output,
            }
        }
        ("Comment", "create" | "update") => {
            match data(&webhook, "data", &webhook.data, "comment") {
                Ok(comment) => comment_event(input, &webhook, &comment)
                    .into_iter()
                    .collect(),
                Err(output) => return output,
            }
        }
        ("ProjectUpdate", "create") => {
            match data(&webhook, "data", &webhook.data, "project update") {
                Ok(update) => vec![project_update_event(&webhook, &update)],
                Err(output) => return output,
            }
        }
        // A comment removed, an SLA set, or another entity: projects,
        // cycles, labels, reactions.
        _ => Vec::new(),
    };
    Output::accept(events)
}

/// The delivery's `field` (`data`, or an SLA event's `issueData`) as `T`,
/// a Linear `what`, or what to answer when it is not one.
fn data<T: DeserializeOwned>(
    webhook: &Webhook,
    field: &str,
    value: &Value,
    what: &str,
) -> Result<T, Output> {
    T::deserialize(value).map_err(|_| {
        Output::ignore(format!(
            "the {field} of the {} webhook is not a Linear {what}",
            webhook.kind
        ))
    })
}

/// Whether the registration watches `issue`'s team and assignee; its labels
/// are [`labeled`]'s.
fn watches(input: &HandleInput, issue: &Issue) -> bool {
    let teams = input.input_strs("teams");
    let assignees = input.input_strs("assignees");
    let assignee = &issue.assignee;
    (teams.is_empty() || contains_fold(&teams, &issue.team.key))
        && (assignees.is_empty()
            || [&assignee.id, &assignee.email]
                .into_iter()
                .any(|id| contains_fold(&assignees, id)))
}

/// Whether one of `set` is one of the registration's labels, or it names
/// none.
fn labeled(input: &HandleInput, set: &[&Label]) -> bool {
    let labels = input.input_strs("labels");
    labels.is_empty() || set.iter().any(|l| contains_fold(&labels, &l.name))
}

/// The events of an issue created, updated or deleted, for the issues the
/// registration watches.
fn issue_events(input: &HandleInput, webhook: &Webhook, issue: &Issue) -> Vec<EventOut> {
    let all: Vec<&Label> = issue.labels.iter().collect();
    if !watches(input, issue) {
        return Vec::new();
    }
    let has_label = labeled(input, &all);
    let mut events = Vec::new();
    match webhook.action.as_str() {
        "create" if has_label => {
            events.push(issue_event(ISSUE_CREATED, "created", webhook, issue, &[]));
        }
        "remove" if has_label => {
            events.push(issue_event(ISSUE_DELETED, "deleted", webhook, issue, &[]));
        }
        "update" => update_events(input, webhook, issue, has_label, &mut events),
        _ => {}
    }
    events
}

/// The events of what an update changed, onto `events`.
fn update_events(
    input: &HandleInput,
    webhook: &Webhook,
    issue: &Issue,
    has_label: bool,
    events: &mut Vec<EventOut>,
) {
    let changed = &webhook.updated_from;
    let assignee = &issue.assignee;
    if has_label && changed.contains_key("assigneeId") && !assignee.id.is_empty() {
        let verb = words(&["assigned to", assignee.name()]);
        events.push(issue_event(ISSUE_ASSIGNED, &verb, webhook, issue, &[]));
    }
    if has_label && changed.contains_key("stateId") && !issue.state.name.is_empty() {
        let verb = format!("moved to {}", issue.state.name);
        events.push(issue_event(
            ISSUE_STATUS_CHANGED,
            &verb,
            webhook,
            issue,
            &[],
        ));
    }
    if has_label && changed.contains_key("priority") {
        let verb = match issue.priority_label.as_str() {
            "" => "given another priority".to_owned(),
            label => format!("set to priority {label}"),
        };
        events.push(issue_event(
            ISSUE_PRIORITY_CHANGED,
            &verb,
            webhook,
            issue,
            &[],
        ));
    }
    let cycle = issue.cycle.label();
    if has_label && changed.contains_key("cycleId") && !cycle.is_empty() {
        let verb = format!("added to {cycle}");
        events.push(issue_event(ISSUE_CYCLE_CHANGED, &verb, webhook, issue, &[]));
    }
    if let Some(before) = changed.get("labelIds") {
        let before: Vec<&str> = before
            .as_array()
            .map_or_default(|ids| ids.iter().filter_map(Value::as_str).collect());
        let added: Vec<&Label> = issue
            .labels
            .iter()
            .filter(|l| !before.contains(&l.id.as_str()))
            .collect();
        if !added.is_empty() && labeled(input, &added) {
            let verb = format!("labeled {}", names(&added));
            events.push(issue_event(ISSUE_LABELED, &verb, webhook, issue, &added));
        }
    }
}

/// The event of an issue's SLA `action` (`highRisk` or `breached`), for an
/// issue the registration watches.
fn sla_event(
    input: &HandleInput,
    webhook: &Webhook,
    issue: &Issue,
    action: &str,
) -> Option<EventOut> {
    let all: Vec<&Label> = issue.labels.iter().collect();
    if !watches(input, issue) || !labeled(input, &all) {
        return None;
    }
    let (name, verb) = if action == "breached" {
        (ISSUE_SLA_BREACHED, "SLA breached")
    } else {
        (ISSUE_SLA_HIGH_RISK, "SLA at high risk")
    };
    Some(issue_event(name, verb, webhook, issue, &[]))
}

/// The event `name` of an issue that was `verb` (`created`, `moved to Done`),
/// with the labels just `added`, if any.
fn issue_event(
    name: &str,
    verb: &str,
    webhook: &Webhook,
    issue: &Issue,
    added: &[&Label],
) -> EventOut {
    let link = if issue.url.is_empty() {
        &webhook.url
    } else {
        &issue.url
    };
    let all: Vec<&Label> = issue.labels.iter().collect();
    let by = webhook.actor.name();
    let team = &issue.team;
    let team_name = match (team.name.as_str(), team.key.as_str()) {
        ("", key) | (key, "") => key.to_owned(),
        (name, key) => format!("{name} ({key})"),
    };
    let state = match (issue.state.name.as_str(), issue.state.kind.as_str()) {
        ("", kind) | (kind, "") => kind.to_owned(),
        (name, kind) => format!("{name} ({kind})"),
    };
    let mut text = titled(
        &words(&["Linear issue", &issue.identifier, verb]),
        &issue.title,
    );
    line(&mut text, "Team: ", &team_name);
    line(&mut text, "Status: ", &state);
    line(&mut text, "Priority: ", &issue.priority_label);
    line(&mut text, "Cycle: ", &issue.cycle.label());
    line(&mut text, "Assignee: ", issue.assignee.name());
    line(&mut text, "Labels: ", &names(&all));
    line(&mut text, "Added labels: ", &names(added));
    if name == ISSUE_SLA_HIGH_RISK || name == ISSUE_SLA_BREACHED {
        // How the SLA's days are counted, as the schema's `slaType` says.
        let days = match issue.sla_type.as_str() {
            "all" => "calendar days",
            "onlyBusinessDays" => "business days only",
            other => other,
        };
        line(&mut text, "SLA counts: ", days);
        line(&mut text, "SLA breaches at: ", &issue.sla_breaches_at);
    }
    line(
        &mut text,
        if verb == "created" {
            "Created by: "
        } else {
            "Changed by: "
        },
        by,
    );
    line(&mut text, "", link);
    if !issue.description.is_empty() {
        text.push_str("\n\n");
        text.push_str(&cut(&issue.description, MAX_DESCRIPTION));
    }
    let key = match name {
        ISSUE_CREATED => format!("issue/{}/created", issue.id),
        ISSUE_DELETED => format!("issue/{}/deleted", issue.id),
        // One SLA can be at risk and breached once per deadline; without
        // one, no key rather than one every such event of the issue shares.
        ISSUE_SLA_HIGH_RISK | ISSUE_SLA_BREACHED if issue.sla_breaches_at.is_empty() => {
            String::new()
        }
        ISSUE_SLA_HIGH_RISK | ISSUE_SLA_BREACHED => {
            format!("issue/{}/{name}/{}", issue.id, issue.sla_breaches_at)
        }
        _ => format!("issue/{}/{}/{name}", issue.id, issue.updated_at),
    };
    let out = EventOut::new(name, Value::String(text))
        .subject(&titled(
            &words(&["Linear", &issue.identifier, verb]),
            &issue.title,
        ))
        .dedup_key(key);
    let out = faq(out, "Which issue?", link);
    let out = faq(out, "What is the issue id?", &issue.identifier);
    let out = faq(out, "What is its status?", &issue.state.name);
    let out = faq(out, "Who is it assigned to?", issue.assignee.name());
    faq(out, "Who made the change?", by)
}

/// The event of a comment added to an issue or edited, unless the
/// registration does not watch its team or it has none of the keywords.
fn comment_event(input: &HandleInput, webhook: &Webhook, comment: &Comment) -> Option<EventOut> {
    let created = webhook.action == "create";
    // A comment on a project update, an initiative update or a document; or
    // an update that left the text as it was, such as the thread resolved.
    if comment.issue_id.is_empty() || !created && !webhook.updated_from.contains_key("body") {
        return None;
    }
    let issue = &comment.issue;
    let teams = input.input_strs("teams");
    if !teams.is_empty() && !contains_fold(&teams, &issue.team.key) {
        return None;
    }
    let keywords = input.input_strs("commentKeywords");
    let body = comment.body.to_lowercase();
    if !keywords.is_empty()
        && !keywords
            .iter()
            .any(|k| !k.is_empty() && body.contains(&k.to_lowercase()))
    {
        return None;
    }
    let by = if comment.user.name().is_empty() {
        webhook.actor.name()
    } else {
        comment.user.name()
    };
    let on = if issue.identifier.is_empty() {
        "an issue"
    } else {
        &issue.identifier
    };
    let (name, edited, key) = if created {
        (
            COMMENT_CREATED,
            "",
            format!("comment/{}/created", comment.id),
        )
    } else {
        let at = &comment.updated_at;
        // Without its time, no key rather than one every edit shares.
        let key = if at.is_empty() {
            String::new()
        } else {
            format!("comment/{}/{at}/edited", comment.id)
        };
        (COMMENT_UPDATED, "edited", key)
    };
    let mut text = titled(
        &words(&[
            "Linear comment on",
            on,
            edited,
            if by.is_empty() { "" } else { "by" },
            by,
        ]),
        &issue.title,
    );
    line(&mut text, "", &webhook.url);
    text.push_str("\n\n");
    text.push_str(&cut(&comment.body, MAX_COMMENT));
    let out = EventOut::new(name, Value::String(text))
        .subject(&titled(
            &words(&["Linear comment on", on, edited]),
            &issue.title,
        ))
        .dedup_key(key);
    let out = faq(out, "Which issue?", &issue.url);
    let out = faq(out, "What is the issue id?", &issue.identifier);
    let out = faq(out, "Where is the comment?", &webhook.url);
    Some(faq(out, "Who commented?", by))
}

/// The event of a project update posted. Its project names no team, so
/// every registration takes it.
fn project_update_event(webhook: &Webhook, update: &ProjectUpdate) -> EventOut {
    let project = &update.project;
    let link = if update.url.is_empty() {
        &webhook.url
    } else {
        &update.url
    };
    let by = if update.user.name().is_empty() {
        webhook.actor.name()
    } else {
        update.user.name()
    };
    let health = match update.health.as_str() {
        "onTrack" => "On track",
        "atRisk" => "At risk",
        "offTrack" => "Off track",
        other => other,
    };
    let head = words(&["Linear project update on", &project.name]);
    let head = if health.is_empty() {
        head
    } else {
        format!("{head}: {health}")
    };
    let mut text = head.clone();
    line(&mut text, "Posted by: ", by);
    line(&mut text, "Project: ", &project.url);
    line(&mut text, "", link);
    if !update.body.is_empty() {
        text.push_str("\n\n");
        text.push_str(&cut(&update.body, MAX_COMMENT));
    }
    let out = EventOut::new(PROJECT_UPDATE_CREATED, Value::String(text))
        .subject(&head)
        .dedup_key(format!("project_update/{}/created", update.id));
    let out = faq(out, "Which project?", &project.url);
    let out = faq(out, "Where is the update?", link);
    let out = faq(out, "How is the project doing?", health);
    faq(out, "Who posted it?", by)
}

/// Whether `list` has `value`, in any case; never for an empty value.
fn contains_fold(list: &[&str], value: &str) -> bool {
    !value.is_empty() && {
        let value = value.to_lowercase();
        list.iter().any(|item| item.to_lowercase() == value)
    }
}

/// The labels' names, separated by commas.
fn names(labels: &[&Label]) -> String {
    labels
        .iter()
        .map(|l| l.name.as_str())
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `text`, cut to at most `max` bytes at a character boundary.
fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{CUT}", &text[..end])
}

/// The words that are not empty, separated by spaces.
fn words(words: &[&str]) -> String {
    words
        .iter()
        .filter(|word| !word.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

/// `head`, then `: ` and `title` when there is one.
fn titled(head: &str, title: &str) -> String {
    if title.is_empty() {
        head.to_owned()
    } else {
        format!("{head}: {title}")
    }
}

/// `text` with a line of `label` and `value` when there is a value.
fn line(text: &mut String, label: &str, value: &str) {
    if !value.is_empty() {
        text.push('\n');
        text.push_str(label);
        text.push_str(value);
    }
}

/// `out` with the question `q` answered `a`, when there is an answer.
fn faq(out: EventOut, q: &str, a: &str) -> EventOut {
    if a.is_empty() { out } else { out.faq(q, a) }
}

#[cfg(test)]
mod tests;
