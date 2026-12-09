// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Rollbar hook: for a project's Webhook notifications (Settings →
//! Notifications → Webhook), with the hook's token in the URL as the `auth`
//! query parameter. It writes one event an agent can act on: an item (an
//! error or message) is new, reactivated, reopened, resolved, at a high
//! occurrence rate or at its 10th, 100th, 1,000th, … occurrence, or a deploy
//! was reported. Each says what happened in a few lines, has a subject and
//! answers the questions an agent asks first. A registration may watch some
//! environments only; anything else (an "Every occurrence" rule, say) is
//! accepted and writes nothing.
//!
//! Rollbar signs nothing: its docs recommend a token of your own "into your
//! URI like `https://hook.yoursite.com/poke?auth=abc123seekrettttt`" that the
//! server checks each time. So the hook's URL ends with `&auth=<token>`, and
//! a request whose `auth` is not the registration's token is refused.
//!
//! Everything it reads is in Rollbar's documentation:
//!
//! - <https://docs.rollbar.com/docs/webhooks>: the triggers and their
//!   `event_name` (`new_item`, `reactivated_item`, `reopened_item`,
//!   `resolved_item`, `item_velocity`, `exp_repeat_item`, `deploy`;
//!   `occurrence` is not written), the body `{event_name, data}` with
//!   `data.item` or `data.deploy` ("the same data returned by our Read
//!   API"), `data.url`, `data.occurrences` and `data.trigger`
//!   (`window_size_description`, `threshold`), the JSON examples (the
//!   fixtures), JSON as the default format (XML is chosen per rule), and
//!   "Security": the token in the URI.
//! - <https://docs.rollbar.com/reference/get-an-item-by-id>: the item's
//!   `id`, `counter`, `project_id`, `environment`, `title`, `level`,
//!   `total_occurrences`, `last_activated_timestamp`,
//!   `last_resolved_timestamp`, `last_muted_timestamp`,
//!   `activating_occurrence_id` and `last_occurrence_id`. The webhook
//!   examples carry `level` as a number (40) where the Read API says a
//!   name, so the level is read from `last_occurrence.level` (`"error"` in
//!   every example) and from `level` only when it is a name.
//! - <https://docs.rollbar.com/docs/notifications>: what each trigger means
//!   ("Item Reopened": "An error/message is marked Active by a user", "Item
//!   Reactivated": "occurs again after being marked Resolved").
//!
//! An item reactivated is also unresolved, as with the Sentry hook: it
//! writes `issue.unresolved` and `issue.regressed`, so a route on
//! `issue.unresolved` hears of every item active again.
//!
//! Rollbar's docs name no delivery or event id: each dedup key is made of
//! the event and the item's or deploy's fields that change when the same
//! thing happens again.

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;

/// Why a request is refused when its URL does not carry the token.
const NO_TOKEN: &str = "the hook URL's auth parameter is not the hook's token";
/// Why a request is refused when its body is not JSON.
const NOT_JSON: &str = "the body is not JSON: set the webhook rule's format to JSON";

/// The events: Rollbar's `event_name`, the event it becomes and what that
/// means. `reactivated_item` also writes `issue.unresolved` first.
const EVENTS: [(&str, &str, &str); 7] = [
    (
        "new_item",
        "issue.created",
        "A new item: an error or message seen for the first time",
    ),
    (
        "reopened_item",
        "issue.unresolved",
        "An item is active again: marked active by a user, or reactivated (with issue.regressed)",
    ),
    (
        "reactivated_item",
        "issue.regressed",
        "An item occurred again after it was resolved",
    ),
    ("resolved_item", "issue.resolved", "An item was resolved"),
    (
        "item_velocity",
        "issue.spiking",
        "An item reached a high occurrence rate",
    ),
    (
        "exp_repeat_item",
        "issue.milestone",
        "An item reached its 10th, 100th, 1,000th, … occurrence",
    ),
    ("deploy", "deploy.reported", "A deploy was reported"),
];

/// The most of a free text (an exception, a message) an event carries:
/// Rollbar takes reports up to 1 MB, and a host refuses an event whose
/// payload and FAQ pass 64 KiB.
const MAX_TEXT: usize = 4 << 10;
/// What a text that was cut ends with.
const CUT: &str = "\n… (cut; the rest is in Rollbar)";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("rollbar", env!("CARGO_PKG_VERSION"))
        .description(
            "Items new, reactivated, reopened, resolved or at a high rate, and deploys. Checks the auth token in the URL.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token (letters and digits only): the webhook URL in Rollbar is the hook URL ending with &auth=<token>",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "environments",
                "Environments (empty is every environment)",
                InputType::String,
            )
            .placeholder("production"),
        );
    for (_, name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.query("auth").unwrap_or_default();
    // An empty token never matches.
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject(NO_TOKEN);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject(NOT_JSON);
    };
    let rollbar_event = text(&body, "/event_name");
    let Some(&(_, name, _)) = EVENTS.iter().find(|(e, _, _)| *e == rollbar_event) else {
        // Every occurrence, or a trigger this hook does not write.
        return Output::accept(Vec::new());
    };
    let data = body.get("data").unwrap_or(&Value::Null);
    // Nothing for an environment not watched, or a body without its item
    // or deploy.
    let events = if rollbar_event == "deploy" {
        data.get("deploy")
            .filter(|d| d.is_object())
            .and_then(|deploy| deploy_event(input, deploy))
            .into_iter()
            .collect()
    } else {
        data.get("item")
            .filter(|i| i.is_object())
            .map_or_default(|item| {
                let names = if rollbar_event == "reactivated_item" {
                    vec!["issue.unresolved", name]
                } else {
                    vec![name]
                };
                item_events(input, rollbar_event, &names, data, item)
            })
    };
    Output::accept(events)
}

/// Whether the registration watches `environment`.
fn watched(input: &HandleInput, environment: &str) -> bool {
    let environments = input.input_strs("environments");
    environments.is_empty() || environments.contains(&environment)
}

/// The events `names` of an item's notification, if its environment is
/// watched.
fn item_events(
    input: &HandleInput,
    rollbar_event: &str,
    names: &[&str],
    data: &Value,
    item: &Value,
) -> Vec<EventOut> {
    let environment = text(item, "/environment");
    if !watched(input, environment) {
        return Vec::new();
    }
    let title = text(item, "/title");
    let id = scalar(item, "/id");
    let counter = scalar(item, "/counter");
    let occurrences = scalar(data, "/occurrences");
    let number = match counter.as_str() {
        "" => String::new(),
        counter => format!("#{counter}"),
    };
    let what = match rollbar_event {
        "new_item" => format!("New Rollbar item: {title}"),
        "reactivated_item" => format!("Rollbar item reactivated: {title}"),
        "reopened_item" => format!("Rollbar item reopened: {title}"),
        "resolved_item" => format!("Rollbar item resolved: {title}"),
        "item_velocity" => format!("Rollbar item at a high occurrence rate: {title}"),
        _ => format!("Rollbar item reached {occurrences} occurrences: {title}"),
    };
    let level = first_name(item, &["/last_occurrence/level", "/level"]);
    let total = scalar(item, "/total_occurrences");
    let rate = match (
        scalar(data, "/trigger/threshold"),
        text(data, "/trigger/window_size_description"),
    ) {
        (threshold, window) if !threshold.is_empty() && !window.is_empty() => {
            format!("{threshold} occurrences in {window}")
        }
        _ => String::new(),
    };
    let exception = exception(item);
    let message = cut(text(item, "/last_occurrence/body/message/body"));
    let url = text(data, "/url");
    let mut payload = what.clone();
    for (label, value) in [
        ("Item", number.as_str()),
        ("Environment", environment),
        ("Level", level),
        ("Occurrences", total.as_str()),
        ("Rate", rate.as_str()),
        ("Exception", exception.as_str()),
        ("Message", message.as_str()),
        ("URL", url),
    ] {
        if !value.is_empty() {
            payload.extend(["\n", label, ": ", value]);
        }
    }
    let key = item_key(rollbar_event, &id, data, item);
    let project = scalar(item, "/project_id");
    let mut faq = Vec::new();
    for (q, a) in [
        ("What is the item?", title),
        (
            "What is the item's counter (its number in Rollbar)?",
            counter.as_str(),
        ),
        ("What is the item id?", id.as_str()),
        ("What is the project id?", project.as_str()),
        ("Which environment?", environment),
        ("What level?", level),
        ("How many times has it occurred?", total.as_str()),
        ("What was the exception?", exception.as_str()),
        (
            "What is the last occurrence's uuid?",
            text(item, "/last_occurrence/uuid"),
        ),
        ("Where is it?", url),
    ] {
        if !a.is_empty() {
            faq.push((q, a));
        }
    }
    names
        .iter()
        .map(|&name| {
            // One delivery, two events (reactivated): a key each.
            let mut event = EventOut::new(name, Value::String(payload.clone()))
                .dedup_key(format!("{key}/{name}"))
                .subject(&what);
            for &(q, a) in &faq {
                event = event.faq(q, a);
            }
            event
        })
        .collect()
}

/// The dedup key of an item's notification, from the fields that change
/// when the same thing happens again.
fn item_key(rollbar_event: &str, id: &str, data: &Value, item: &Value) -> String {
    match rollbar_event {
        "new_item" => format!("{rollbar_event}/{id}"),
        "exp_repeat_item" => format!("{rollbar_event}/{id}/{}", scalar(data, "/occurrences")),
        // Each High occurrence rate rule the occurrence passed.
        "item_velocity" => format!(
            "{rollbar_event}/{id}/{}/{}/{}",
            scalar(item, "/last_occurrence_id"),
            scalar(data, "/trigger/threshold"),
            scalar(data, "/trigger/window_size"),
        ),
        // Resolved, reopened, reactivated: each time anew.
        _ => format!(
            "{rollbar_event}/{id}/{}/{}/{}/{}",
            scalar(item, "/last_activated_timestamp"),
            scalar(item, "/last_resolved_timestamp"),
            scalar(item, "/last_muted_timestamp"),
            scalar(item, "/activating_occurrence_id"),
        ),
    }
}

/// The event of a deploy's notification, if its environment is watched.
fn deploy_event(input: &HandleInput, deploy: &Value) -> Option<EventOut> {
    let environment = text(deploy, "/environment");
    if !watched(input, environment) {
        return None;
    }
    let revision = text(deploy, "/revision");
    let what = match environment {
        "" => format!("Rollbar deploy reported: {revision}"),
        environment => format!("Rollbar deploy to {environment}: {revision}"),
    };
    let id = scalar(deploy, "/id");
    let comment = text(deploy, "/comment");
    let by = text(deploy, "/local_username");
    let mut payload = what.clone();
    for (label, value) in [
        ("Revision", revision),
        ("Environment", environment),
        ("Comment", comment),
        ("Deployed by", by),
    ] {
        if !value.is_empty() {
            payload.extend(["\n", label, ": ", value]);
        }
    }
    let mut event = EventOut::new("deploy.reported", Value::String(payload))
        .dedup_key(format!("deploy/{id}"))
        .subject(&what);
    for (q, a) in [
        ("Which revision?", revision),
        ("Which environment?", environment),
        ("What is the deploy id?", id.as_str()),
        (
            "What is the project id?",
            scalar(deploy, "/project_id").as_str(),
        ),
        ("Who deployed?", by),
        ("What does its comment say?", comment),
    ] {
        if !a.is_empty() {
            event = event.faq(q, a);
        }
    }
    Some(event)
}

/// The last occurrence's exception, as `class: message`, cut to
/// [`MAX_TEXT`].
fn exception(item: &Value) -> String {
    let class = text(item, "/last_occurrence/body/trace/exception/class");
    let message = text(item, "/last_occurrence/body/trace/exception/message");
    cut(&match (class, message) {
        ("", message) => message.to_owned(),
        (class, "") => class.to_owned(),
        (class, message) => format!("{class}: {message}"),
    })
}

/// `text`, or its first [`MAX_TEXT`] bytes (on a character boundary) and
/// [`CUT`].
fn cut(text: &str) -> String {
    if text.len() <= MAX_TEXT {
        return text.to_owned();
    }
    let mut end = MAX_TEXT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{CUT}", &text[..end])
}

/// The first of `pointers` in `value` that is a non-empty string (a
/// level's name; a number is not).
fn first_name<'a>(value: &'a Value, pointers: &[&str]) -> &'a str {
    pointers
        .iter()
        .map(|p| text(value, p))
        .find(|t| !t.is_empty())
        .unwrap_or_default()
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
/// missing or something else (`null`).
fn scalar(value: &Value, pointer: &str) -> String {
    match value.pointer(pointer) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests;
