// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The BugSnag hook: for a project's Webhook data forwarding (Project
//! Settings → Data forwarding → Webhook), with the hook's token in the URL
//! as the `token` query parameter. It writes the events an agent can act
//! on: an error is new, reopened (automatically or by a collaborator),
//! fixed, snoozed or ignored, occurring frequently or at a milestone, or
//! commented on; the project is spiking; a release was created. Each says
//! what happened in a few lines, has a subject and answers the questions an
//! agent asks first. A registration may watch some projects or release
//! stages only; anything else ("Every time an error occurs", the rate-limit
//! triggers) is accepted and writes nothing.
//!
//! BugSnag's webhook documentation describes no way to authenticate a
//! request: no signature, no header, no credentials; only the addresses it
//! sends from. The URL is the only thing a person sets, so the hook's URL
//! ends with `&token=<token>`, and a request whose `token` is not the
//! registration's token is refused.
//!
//! Everything it reads is in BugSnag's documentation:
//!
//! - <https://docs.bugsnag.com/product/integrations/data-forwarding/webhook/>:
//!   the triggers (their names in the settings and their `trigger.type`)
//!   and "JSON payload": `account`, `project` (`id`, `name`, `url`),
//!   `trigger` (`type`, `message`, `rate`, `stateChange` with its values
//!   `fixed`, `reopened`, `snoozed`, `snoozeCancelled`, `ignored`,
//!   `unignored`), `user` (`id`, `name`), `error` (`id`, `errorId`,
//!   `exceptionClass`, `message`, `context`, `url`, `severity`, `status`,
//!   `assignedUserEmail`, `requestUrl`, `app.releaseStage`, `app.version`)
//!   and `release` (`id`, `version`, `releaseStage`, `url`, `releasedBy`,
//!   `sourceControl.revision`, `sourceControl.revisionUrl`). The example
//!   there is annotated JavaScript, not JSON: the fixture is that example
//!   with its comments and `...` dropped, its keys quoted and three missing
//!   commas or brackets put in (see `tests/fixtures/README.md`).
//! - <https://docs.bugsnag.com/product/integrations/data-forwarding/>:
//!   where the Webhook is set up.
//!
//! The `comment` object is shown empty (`{}`), so a comment's text is not
//! read. BugSnag names no delivery id and no time of the trigger: dedup
//! keys are made of the error's event id (`error.id`) and the trigger;
//! a project spike and a comment carry no such id and get none.

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;

/// Why a request is refused when its URL does not carry the token.
const NO_TOKEN: &str = "the hook URL's token parameter is not the hook's token";
/// Why a request is refused when its body is not JSON.
const NOT_JSON: &str = "the body is not JSON";

/// The events the hook writes, and what each means.
const EVENTS: [(&str, &str); 10] = [
    (
        "issue.created",
        "A new error: its first event (per release stage)",
    ),
    (
        "issue.unresolved",
        "An error is open again: reopened by a collaborator, or automatically (with issue.regressed)",
    ),
    (
        "issue.regressed",
        "A fixed or snoozed error got an event and was reopened",
    ),
    ("issue.resolved", "A collaborator marked an error fixed"),
    (
        "issue.archived",
        "A collaborator snoozed or ignored an error",
    ),
    (
        "issue.spiking",
        "An error got x events, or affected x users, in y hours",
    ),
    (
        "issue.milestone",
        "An error occurred 10, 100, 1000 times, then each 1000 more",
    ),
    ("comment.created", "A collaborator commented on an error"),
    ("project.spiking", "The project has a spike in errors"),
    ("release.created", "A new release was created"),
];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("bugsnag", env!("CARGO_PKG_VERSION"))
        .description(
            "Errors new, reopened, fixed, frequent or at a milestone, comments, spikes and releases. Checks the token in the URL.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the Webhook URL in BugSnag is the hook URL ending with &token=<token>",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project names or ids (empty is every project)",
                InputType::String,
            )
            .placeholder("My Test Project"),
        )
        .input(
            Input::array(
                "releaseStages",
                "Release stages (empty is every stage; a project spike names none and passes)",
                InputType::String,
            )
            .placeholder("production"),
        );
    for (name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.query("token").unwrap_or_default();
    // An empty token never matches.
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject(NO_TOKEN);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject(NOT_JSON);
    };
    let trigger = text(&body, "/trigger/type");
    let names: &[&str] = match (trigger, text(&body, "/trigger/stateChange")) {
        ("firstException", _) => &["issue.created"],
        ("reopened", _) => &["issue.unresolved", "issue.regressed"],
        ("errorStateManualChange", "fixed") => &["issue.resolved"],
        ("errorStateManualChange", "reopened") => &["issue.unresolved"],
        ("errorStateManualChange", "snoozed" | "ignored") => &["issue.archived"],
        ("errorEventFrequency", _) => &["issue.spiking"],
        ("powerTen", _) => &["issue.milestone"],
        ("comment", _) => &["comment.created"],
        ("projectSpiking", _) => &["project.spiking"],
        ("release", _) => &["release.created"],
        // Every time an error occurs, the rate limits, a snooze cancelled
        // or an error unignored: nothing.
        _ => &[],
    };
    let project_id = text(&body, "/project/id");
    let project = text(&body, "/project/name");
    let projects = input.input_strs("projects");
    // The stage of what the event shows: the release's for a release, the
    // error's otherwise; a project spike names none.
    let stage = match trigger {
        "release" => text(&body, "/release/releaseStage"),
        _ => text(&body, "/error/app/releaseStage"),
    };
    let stages = input.input_strs("releaseStages");
    if names.is_empty()
        || !(projects.is_empty() || projects.contains(&project) || projects.contains(&project_id))
        || !(stages.is_empty() || trigger == "projectSpiking" || stages.contains(&stage))
    {
        return Output::accept(Vec::new());
    }
    let built = match trigger {
        "projectSpiking" => Some(project_event(&body)),
        "release" => body
            .get("release")
            .filter(|r| r.is_object())
            .map(|release| release_event(&body, release)),
        _ => body
            .get("error")
            .filter(|e| e.is_object())
            .map(|error| error_event(&body, error)),
    };
    // A body without the error or release its trigger needs: nothing.
    let Some(built) = built else {
        return Output::accept(Vec::new());
    };
    Output::accept(names.iter().map(|&name| built.to(name)).collect())
}

/// An event's parts, before it is given a name.
#[derive(Debug)]
struct Built {
    /// What happened, in a line: the subject and the payload's first line.
    what: String,
    /// The payload's other lines, label and value.
    lines: Vec<(&'static str, String)>,
    /// The dedup key, without the event's name; none when empty.
    key: String,
    /// Questions and their answers.
    faq: Vec<(&'static str, String)>,
}

impl Built {
    /// The event `name` of these parts.
    fn to(&self, name: &str) -> EventOut {
        let mut payload = self.what.clone();
        for (label, value) in &self.lines {
            if !value.is_empty() {
                payload.extend(["\n", label, ": ", value]);
            }
        }
        let mut event = EventOut::new(name, Value::String(payload)).subject(&self.what);
        if !self.key.is_empty() {
            // One delivery, two events (reopened): a key each.
            event = event.dedup_key(format!("{}/{name}", self.key));
        }
        for (q, a) in &self.faq {
            if !a.is_empty() {
                event = event.faq(*q, a.as_str());
            }
        }
        event
    }
}

/// The parts of an error's event.
fn error_event(body: &Value, error: &Value) -> Built {
    let trigger = text(body, "/trigger/type");
    let class = text(error, "/exceptionClass");
    let message = text(error, "/message");
    let title = match (class, message) {
        ("", message) => message.to_owned(),
        (class, "") => class.to_owned(),
        (class, message) => format!("{class}: {message}"),
    };
    let state = text(body, "/trigger/stateChange");
    let what = match (trigger, state) {
        ("firstException", _) => format!("New BugSnag error: {title}"),
        ("reopened" | "errorStateManualChange", "reopened") => {
            format!("BugSnag error reopened: {title}")
        }
        ("reopened", _) => format!("BugSnag error reopened automatically: {title}"),
        ("errorStateManualChange", "fixed") => format!("BugSnag error marked fixed: {title}"),
        ("errorStateManualChange", state) => format!("BugSnag error {state}: {title}"),
        ("errorEventFrequency", _) => format!("BugSnag error occurring frequently: {title}"),
        ("powerTen", _) => format!("BugSnag error milestone: {title}"),
        _ => format!("New BugSnag comment: {title}"),
    };
    let event_id = text(error, "/id");
    let error_id = text(error, "/errorId");
    let key = match trigger {
        // Nothing in the docs' payload tells one comment or one manual
        // change from the next (the same user may fix, reopen and fix an
        // error again): no key.
        "comment" | "errorStateManualChange" => String::new(),
        "firstException" => format!("{trigger}/{error_id}/{}", text(error, "/app/releaseStage")),
        _ => format!("{trigger}/{error_id}/{event_id}"),
    };
    let user = text(body, "/user/name");
    Built {
        lines: vec![
            ("Project", text(body, "/project/name").to_owned()),
            ("Error", title.clone()),
            ("Context", text(error, "/context").to_owned()),
            ("Severity", text(error, "/severity").to_owned()),
            ("Status", text(error, "/status").to_owned()),
            ("Release stage", text(error, "/app/releaseStage").to_owned()),
            ("App version", text(error, "/app/version").to_owned()),
            ("Trigger", text(body, "/trigger/message").to_owned()),
            ("By", user.to_owned()),
            ("URL", text(error, "/url").to_owned()),
        ],
        faq: vec![
            ("Which project?", text(body, "/project/name").to_owned()),
            ("What was the exception?", title),
            ("What is the error id?", error_id.to_owned()),
            ("What is the event id?", event_id.to_owned()),
            (
                "Where in the app did it happen?",
                text(error, "/context").to_owned(),
            ),
            ("Which request URL?", text(error, "/requestUrl").to_owned()),
            (
                "Which release stage?",
                text(error, "/app/releaseStage").to_owned(),
            ),
            ("Which app version?", text(error, "/app/version").to_owned()),
            (
                "Who is it assigned to?",
                text(error, "/assignedUserEmail").to_owned(),
            ),
            ("Who did it?", user.to_owned()),
            ("Where is it?", text(error, "/url").to_owned()),
        ],
        what,
        key,
    }
}

/// The parts of a project spike.
fn project_event(body: &Value) -> Built {
    let project = text(body, "/project/name");
    Built {
        what: format!("BugSnag project {project} is spiking"),
        lines: vec![
            ("Events", scalar(body, "/trigger/rate")),
            ("Trigger", text(body, "/trigger/message").to_owned()),
            ("URL", text(body, "/project/url").to_owned()),
        ],
        key: String::new(),
        faq: vec![
            ("Which project?", project.to_owned()),
            (
                "What is the project id?",
                text(body, "/project/id").to_owned(),
            ),
            ("Where is it?", text(body, "/project/url").to_owned()),
        ],
    }
}

/// The parts of a new release.
fn release_event(body: &Value, release: &Value) -> Built {
    let version = text(release, "/version");
    let stage = text(release, "/releaseStage");
    let what = match stage {
        "" => format!("BugSnag release {version}"),
        stage => format!("BugSnag release {version} to {stage}"),
    };
    let revision = text(release, "/sourceControl/revision");
    Built {
        lines: vec![
            ("Project", text(body, "/project/name").to_owned()),
            ("Version", version.to_owned()),
            ("Release stage", stage.to_owned()),
            ("Released by", text(release, "/releasedBy").to_owned()),
            ("Revision", revision.to_owned()),
            ("URL", text(release, "/url").to_owned()),
        ],
        key: format!("release/{}", text(release, "/id")),
        faq: vec![
            ("Which project?", text(body, "/project/name").to_owned()),
            ("Which version?", version.to_owned()),
            ("Which release stage?", stage.to_owned()),
            ("What is the release id?", text(release, "/id").to_owned()),
            ("Who released it?", text(release, "/releasedBy").to_owned()),
            ("Which revision?", revision.to_owned()),
            (
                "Where is the revision?",
                text(release, "/sourceControl/revisionUrl").to_owned(),
            ),
            ("Where is it?", text(release, "/url").to_owned()),
        ],
        what,
    }
}

/// The string at `pointer` in `value`; empty when it is missing or not a
/// string.
fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The string or number at `pointer` in `value`, as text; empty when it is
/// missing or something else.
fn scalar(value: &Value, pointer: &str) -> String {
    match value.pointer(pointer) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests;
