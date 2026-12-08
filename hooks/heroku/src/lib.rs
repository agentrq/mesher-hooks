// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Heroku hook: for a Heroku app webhook subscription. It takes a
//! request whose `Heroku-Webhook-Hmac-SHA256` header is the base64
//! HMAC-SHA256 of the body under the subscription's secret, and writes one
//! event an agent can act on, not Heroku's notification as it came: a build
//! that failed or succeeded, a release that failed or succeeded (its release
//! phase, when the app has one), or a dyno that crashed. Each says what
//! happened in a few lines, has a subject and answers the questions an agent
//! asks first. A registration may watch some apps only; anything else (a
//! build or release still pending, another entity, another dyno state) is
//! accepted and writes nothing.
//!
//! Heroku sends a release's `create` and then one or two `update`s, and the
//! `create` of a release with no release phase already says `succeeded`:
//! the key against duplicates is the build or release id with its status,
//! so each fires once. A crash is keyed by the notification's `id`, signed
//! with the body.
//!
//! Subscribe (Dashboard → More → View Webhooks, `heroku webhooks:add`, or
//! the Webhook Create endpoint) to `api:build`, `api:release` and `dyno`
//! with the hook's URL, and give it a secret (`--secret`) or paste the one
//! Heroku generates. The signature signs no timestamp, so there is no
//! tolerance to enforce.
//!
//! Everything it reads is in Heroku's documentation:
//! - <https://devcenter.heroku.com/articles/app-webhooks>: subscribing, the
//!   entities, `Heroku-Webhook-Hmac-SHA256` and how it is computed, the
//!   notification's envelope
//! - <https://devcenter.heroku.com/articles/webhook-events>: an example of
//!   each entity's notification, `dyno` `crashed` among them
//! - <https://devcenter.heroku.com/articles/app-webhooks-schema>: the
//!   envelope's fields
//! - <https://devcenter.heroku.com/articles/platform-api-reference>: the
//!   statuses of a build (`failed`, `pending`, `succeeded`) and a release
//!   (also `expired`)

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::Sha256;

use payload::{App, Build, Dyno, Notification, Release};

mod payload;

/// The final statuses of a build or a release, as `<noun>.<status>` names
/// them in the events the hook writes.
const OUTCOMES: [&str; 2] = ["failed", "succeeded"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("heroku", env!("CARGO_PKG_VERSION"))
        .description(
            "Builds and releases that failed or succeeded, and crashed dynos. Checks Heroku-Webhook-Hmac-SHA256.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret of the Heroku app webhook")
                .from_provider()
                .required(),
        )
        .input(
            Input::array("apps", "App names (empty is every app)", InputType::String)
                .placeholder("example-app"),
        )
        .event("build.failed", "A build failed")
        .event("build.succeeded", "A build succeeded")
        .event(
            "release.failed",
            "A release failed (its release phase, when the app has one)",
        )
        .event("release.succeeded", "A release succeeded")
        .event("dyno.crashed", "A dyno crashed")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = request
        .header("heroku-webhook-hmac-sha256")
        .unwrap_or_default();
    if !signed(secret.as_bytes(), &request.body, signature) {
        return Output::reject(
            "Heroku-Webhook-Hmac-SHA256 is not the signature of the body under the secret",
        );
    }
    let notification = match serde_json::from_slice::<Notification>(&request.body) {
        Ok(notification) => notification,
        Err(error) if error.is_data() => return Output::ignore(NOT_A_NOTIFICATION),
        Err(_) => return Output::reject("the body is not JSON"),
    };
    let apps = input.input_strs("apps");
    let out = match notification.resource.as_str() {
        "build" => data(&notification).map(|d| build(&notification, &d, &apps)),
        "release" => data(&notification).map(|d| release(&notification, &d, &apps)),
        "dyno" => data(&notification).map(|d| dyno(&notification, &d, &apps)),
        // Another entity.
        _ => Ok(None),
    };
    match out {
        Ok(out) => Output::accept(out.into_iter().collect()),
        Err(reason) => Output::ignore(reason),
    }
}

const NOT_A_NOTIFICATION: &str = "the body is not a Heroku app webhook notification";

/// Whether `header` is the base64 HMAC-SHA256 of `body` under `secret`,
/// compared in constant time. An empty secret never matches.
fn signed(secret: &[u8], body: &[u8], header: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes a key of any length");
    mac.update(body);
    let expected = STANDARD.encode(mac.finalize().into_bytes());
    equal(expected.as_bytes(), header.as_bytes())
}

/// A notification's `data` as the resource it is about.
fn data<T: DeserializeOwned>(notification: &Notification) -> Result<T, &'static str> {
    T::deserialize(&notification.data).map_err(|_| NOT_A_NOTIFICATION)
}

/// Whether `app` is one the registration watches.
fn watched(app: &App, apps: &[&str]) -> bool {
    apps.is_empty() || apps.contains(&app.name.as_str())
}

/// The event of a build that failed or succeeded, unless its app is not
/// watched.
fn build(notification: &Notification, d: &Build, apps: &[&str]) -> Option<EventOut> {
    let status = outcome(&d.status)?;
    if !watched(&d.app, apps) {
        return None;
    }
    let release = version(d.release.version);
    let by = or(&d.user.email, &notification.actor.email);
    let mut text = words(&["Heroku build", &of("of", &d.app), status]);
    line(&mut text, "Build: ", &d.id);
    line(&mut text, "Source version: ", &d.source_blob.version);
    line(&mut text, "Stack: ", &d.stack);
    line(&mut text, "Release: ", &release);
    line(&mut text, "By: ", by);
    line(&mut text, "Output: ", &d.output_stream_url);
    let out = EventOut::new(format!("build.{status}"), Value::String(text))
        .subject(&words(&["Heroku build", status, &of("for", &d.app)]))
        .dedup_key(key("build", &d.id, status, &notification.id));
    let out = app_faq(out, &d.app);
    let out = faq(out, "What is the build id?", &d.id);
    let out = faq(out, "Where is the build output?", &d.output_stream_url);
    let out = faq(out, "Which source version?", &d.source_blob.version);
    let out = faq(out, "Which release did it make?", &release);
    Some(faq(out, "Who started it?", by))
}

/// The event of a release that failed or succeeded, unless its app is not
/// watched.
fn release(notification: &Notification, d: &Release, apps: &[&str]) -> Option<EventOut> {
    let status = outcome(&d.status)?;
    if !watched(&d.app, apps) {
        return None;
    }
    let name = version(d.version);
    let by = or(&d.user.email, &notification.actor.email);
    let what = words(&["Heroku release", &name, &of("of", &d.app), status]);
    let mut text = titled(&what, &d.description);
    line(&mut text, "Release: ", &d.id);
    line(
        &mut text,
        "Current: ",
        match d.current {
            Some(true) => "yes",
            Some(false) => "no",
            None => "",
        },
    );
    line(&mut text, "By: ", by);
    let out = EventOut::new(format!("release.{status}"), Value::String(text))
        .subject(&titled(
            &words(&["Heroku release", &name, status, &of("for", &d.app)]),
            &d.description,
        ))
        .dedup_key(key("release", &d.id, status, &notification.id));
    let out = app_faq(out, &d.app);
    let out = faq(out, "Which release?", &name);
    let out = faq(out, "What is the release id?", &d.id);
    let out = faq(out, "What does it change?", &d.description);
    Some(faq(out, "Who made it?", by))
}

/// The event of a dyno that crashed, unless its app is not watched.
fn dyno(notification: &Notification, d: &Dyno, apps: &[&str]) -> Option<EventOut> {
    if d.state != "crashed" || !watched(&d.app, apps) {
        return None;
    }
    let exit = d.exit_status.map_or_default(|code| code.to_string());
    let release = version(d.release.version);
    let mut text = words(&["Heroku dyno", &d.name, &of("of", &d.app), "crashed"]);
    line(&mut text, "Exit status: ", &exit);
    line(&mut text, "Command: ", &d.command);
    line(&mut text, "Process type: ", &d.kind);
    line(&mut text, "Size: ", &d.size);
    line(&mut text, "Release: ", &release);
    let out = EventOut::new("dyno.crashed", Value::String(text)).subject(&words(&[
        "Heroku dyno",
        &d.name,
        "crashed",
        &of("on", &d.app),
    ]));
    let out = if notification.id.is_empty() {
        out
    } else {
        out.dedup_key(&notification.id)
    };
    let out = app_faq(out, &d.app);
    let out = faq(out, "Which dyno?", &d.name);
    let out = faq(out, "What was its exit status?", &exit);
    let out = faq(out, "What command was it running?", &d.command);
    Some(faq(out, "Which release was it running?", &release))
}

/// `status` when it is a final one the hook writes an event for.
fn outcome(status: &str) -> Option<&'static str> {
    OUTCOMES.into_iter().find(|outcome| *outcome == status)
}

/// The key against duplicates of `noun` `id` reaching `status`; the
/// notification's id when the resource has none.
fn key(noun: &str, id: &str, status: &str, notification: &str) -> String {
    if id.is_empty() {
        notification.to_owned()
    } else {
        format!("{noun}/{id}/{status}")
    }
}

/// A release's name, `v<version>`, when it has a version.
fn version(version: Option<u64>) -> String {
    version.map_or_default(|v| format!("v{v}"))
}

/// `value`, else `fallback` when it is empty.
fn or<'a>(value: &'a str, fallback: &'a str) -> &'a str {
    if value.is_empty() { fallback } else { value }
}

/// `preposition` and the app's name, when it has one.
fn of(preposition: &str, app: &App) -> String {
    if app.name.is_empty() {
        String::new()
    } else {
        format!("{preposition} {}", app.name)
    }
}

/// `out` answering which app it is about.
fn app_faq(out: EventOut, app: &App) -> EventOut {
    let out = faq(out, "Which app?", &app.name);
    faq(out, "What is the app id?", &app.id)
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
        text.extend(["\n", label, value]);
    }
}

/// `out` with the question `q` answered `a`, when there is an answer.
fn faq(out: EventOut, q: &str, a: &str) -> EventOut {
    if a.is_empty() { out } else { out.faq(q, a) }
}

#[cfg(test)]
mod tests;
