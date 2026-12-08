// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Vercel hook: for a Vercel account webhook (team Settings → Webhooks)
//! or an integration's webhook. It takes a request whose
//! `x-vercel-signature` is the hex HMAC-SHA1 of its raw body under the
//! webhook's secret (an account webhook) or the integration's Integration
//! Secret, and writes one event an agent can act on: a deployment failed,
//! succeeded, built and ready for checks, canceled, or promoted to
//! production. Each says what happened in a few lines, has a subject and
//! answers the questions an agent asks first; the delivery's `id` keeps a
//! delivery sent twice from firing twice. A registration may watch some
//! projects or targets only; anything else is accepted and writes nothing.
//!
//! Everything it reads is in Vercel's documentation:
//!
//! - <https://vercel.com/docs/webhooks>: account webhooks, the secret shown
//!   when one is created, and the envelope `id`, `type`, `createdAt`,
//!   `payload`.
//! - <https://vercel.com/docs/webhooks/webhooks-api>: the event types
//!   `deployment.error`, `deployment.succeeded`, `deployment.ready`,
//!   `deployment.canceled` and `deployment.promoted`, their `payload`
//!   fields, and "Securing webhooks".
//! - <https://vercel.com/docs/headers/request-headers#x-vercel-signature>:
//!   "an HMAC-SHA1 hash of the raw request body using a secret key", in hex,
//!   compared in constant time. Vercel signs no timestamp, so there is no
//!   tolerance to enforce.

use hmac::{Hmac, KeyInit, Mac};
use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;
use sha1::Sha1;

/// Why a request is refused when its signature does not match.
const NOT_SIGNED: &str = "x-vercel-signature does not match the secret";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("vercel", env!("CARGO_PKG_VERSION"))
        .description(
            "Deployments failed, succeeded, ready, canceled and promoted. Checks x-vercel-signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret shown when the account webhook was created, or the integration's Integration Secret",
            )
            .from_provider()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project names or ids (empty is every project)",
                InputType::String,
            )
            .placeholder("my-app, prj_12HKQaOmR5t5Uy6vdcQsNIiZgHGB"),
        )
        .input(
            Input::array(
                "targets",
                "Targets: production, staging or preview, a deployment with no target (empty is every target)",
                InputType::String,
            )
            .placeholder("production"),
        )
        .event("deployment.failed", "A deployment failed")
        .event(
            "deployment.succeeded",
            "A deployment succeeded: it is ready and its blocking checks passed",
        )
        .event(
            "deployment.ready",
            "A deployment was built; the integration's checks run next",
        )
        .event("deployment.canceled", "A deployment was canceled")
        .event(
            "deployment.promoted",
            "A deployment was promoted to serve production traffic",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = request.header("x-vercel-signature").unwrap_or_default();
    if !signed(secret.as_bytes(), &request.body, signature) {
        return Output::reject(NOT_SIGNED);
    }
    let Ok(delivery) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    match to_event(input, &delivery) {
        Some(event) => Output::accept(vec![event.dedup_key(text(&delivery, "/id"))]),
        // Another event type, or a project or target not watched.
        None => Output::accept(Vec::new()),
    }
}

/// Whether `signature` is the hex HMAC-SHA1 of `body` under `secret`, in
/// any case, compared in constant time. An empty secret never matches.
fn signed(secret: &[u8], body: &[u8], signature: &str) -> bool {
    !secret.is_empty()
        && equal(
            hmac_sha1_hex(secret, body).as_bytes(),
            signature.to_ascii_lowercase().as_bytes(),
        )
}

/// The HMAC-SHA1 of `message` under `key`, in lowercase hex, as Node's
/// `createHmac('sha1', secret).update(rawBody).digest('hex')` writes it.
fn hmac_sha1_hex(key: &[u8], message: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut mac =
        <Hmac<Sha1> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(message);
    let mut hex = String::with_capacity(40);
    for byte in mac.finalize().into_bytes() {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    hex
}

/// The event a delivery stands for, if it is one of interest and its
/// project and target are watched.
fn to_event(input: &HandleInput, delivery: &Value) -> Option<EventOut> {
    let kind = text(delivery, "/type");
    let (name, verb) = match kind {
        "deployment.error" => ("deployment.failed", "failed"),
        "deployment.succeeded" => ("deployment.succeeded", "succeeded"),
        "deployment.ready" => ("deployment.ready", "is built, checks next"),
        "deployment.canceled" => ("deployment.canceled", "was canceled"),
        "deployment.promoted" => ("deployment.promoted", "was promoted"),
        _ => return None,
    };
    let p = delivery.get("payload").unwrap_or(&Value::Null);
    let project_id = text(p, "/project/id");
    // "The project name used in the deployment URL."
    let project = match text(p, "/deployment/name") {
        "" => project_id,
        name => name,
    };
    // `production`, `staging` or null, which is a preview; a promotion has
    // no target in the docs: it puts a deployment on production.
    let target = match text(p, "/target") {
        "" if kind == "deployment.promoted" => "production",
        "" => "preview",
        target => target,
    };
    let projects = input.input_strs("projects");
    let targets = input.input_strs("targets");
    if !(projects.is_empty() || projects.contains(&project) || projects.contains(&project_id))
        || !(targets.is_empty() || targets.iter().any(|t| t.eq_ignore_ascii_case(target)))
    {
        return None;
    }
    let url = text(p, "/deployment/url");
    let inspect = text(p, "/links/deployment");
    let mut payload = format!("Vercel {target} deployment of {project} {verb}");
    for (label, value) in [
        ("URL", url),
        ("Inspect", inspect),
        ("Project", text(p, "/links/project")),
    ] {
        if !value.is_empty() {
            payload.extend(["\n", label, ": ", value]);
        }
    }
    let mut event = EventOut::new(name, Value::String(payload))
        .subject(&format!("Vercel {project} {target} deployment {verb}"));
    for (q, a) in [
        ("Which project?", project),
        ("What is the project id?", project_id),
        ("Which target?", target),
        ("What is the deployment id?", text(p, "/deployment/id")),
        ("Where is the deployment?", url),
        ("Where can it be inspected?", inspect),
    ] {
        if !a.is_empty() {
            event = event.faq(q, a);
        }
    }
    Some(event)
}

/// The string at `pointer` in `value`; empty when it is missing or not a
/// string.
fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
