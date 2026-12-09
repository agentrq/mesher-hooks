// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Splunk On-Call hook: for its custom outgoing webhooks (Integrations → Outgoing Webhooks), one per incident event:
//! Incident-Triggered, Incident-Acknowledged and Incident-Resolved. Splunk
//! On-Call does not sign them; it sends the custom headers and the payload a
//! user writes, with `${{VARIABLES}}` filled in. So each webhook is set up
//! with the registration's token in a custom header, [`TOKEN_HEADER`], with
//! the payload [`TEMPLATE`], and with a hook URL ending with the event it
//! is for (`&event=incident.triggered`, say): the payload names no event.
//! The hook takes a request only when that header holds the token, and reads
//! only what the template writes.
//!
//! It writes one event an agent can act on: an incident triggered, was
//! acknowledged or resolved. Each says what happened in a few lines, has a
//! subject and answers the questions an agent asks first. A registration
//! may watch some routing keys (teams) only.
//!
//! Splunk On-Call's documentation:
//! - <https://help.splunk.com/en/splunk-observability-cloud/splunk-on-call/introduction-to-splunk-on-call/custom-outbound-webhooks-in-splunk-on-call>:
//!   setup, the events, custom headers, the content type, the payload and
//!   its variables, `${{ALERT.field_name}}` and `${{STATE.ALERT_COUNT}}`.
//! - <https://help.splunk.com/en/splunk-observability-cloud/splunk-on-call/alerts/incident-fields-glossary>:
//!   the fields the template reads: `entity_id`, `entity_display_name`,
//!   `message_type`, `state_message`, `routing_key`, `monitoring_tool`,
//!   `host_name`, `ack_author` and `VO_ALERT_RCV_TIME`.

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;

/// The custom header that carries the registration's token.
pub const TOKEN_HEADER: &str = "X-Hook-Token";

/// The payload to give each webhook, as is (content type
/// `application/json`).
pub const TEMPLATE: &str = r#"{
  "entity_id": "${{ALERT.entity_id}}",
  "entity_display_name": "${{ALERT.entity_display_name}}",
  "message_type": "${{ALERT.message_type}}",
  "state_message": "${{ALERT.state_message}}",
  "routing_key": "${{ALERT.routing_key}}",
  "monitoring_tool": "${{ALERT.monitoring_tool}}",
  "host_name": "${{ALERT.host_name}}",
  "ack_author": "${{ALERT.ack_author}}",
  "alert_count": "${{STATE.ALERT_COUNT}}",
  "received": "${{ALERT.VO_ALERT_RCV_TIME}}"
}"#;

/// Why a request is refused when its URL does not say which event it is.
const NO_EVENT: &str =
    "the hook URL needs &event=incident.triggered, incident.acknowledged or incident.resolved";

/// The most characters of the state message a payload quotes.
const MAX_MESSAGE: usize = 1000;

/// The events, by the `event` query parameter that names them, with the
/// Splunk On-Call event each webhook subscribes to.
const EVENTS: [(&str, &str, &str); 3] = [
    (
        "incident.triggered",
        "Incident-Triggered",
        "An incident was triggered",
    ),
    (
        "incident.acknowledged",
        "Incident-Acknowledged",
        "An incident was acknowledged",
    ),
    (
        "incident.resolved",
        "Incident-Resolved",
        "An incident was resolved",
    ),
];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("splunk-oncall", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents triggered, acknowledged and resolved. Checks the X-Hook-Token custom header.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: each outgoing webhook's custom header X-Hook-Token is <token>; its payload is the README's template; its To URL ends with &event=incident.triggered, incident.acknowledged or incident.resolved",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "routingKeys",
                "Routing keys (empty is every incident)",
                InputType::String,
            )
            .placeholder("database, web"),
        );
    for (name, _, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// Why a body without an entity is refused.
/// The longest dedup key a host takes, in bytes: it refuses the whole
/// answer when a key is longer.
const MAX_DEDUP_KEY: usize = 255;

pub const NO_ENTITY: &str =
    "the body has no entity_id: give the webhook the hook's payload (its README)";

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.header(TOKEN_HEADER).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("X-Hook-Token does not match the token");
    }
    let event = input.request.query("event").unwrap_or_default();
    if !EVENTS.iter().any(|(name, _, _)| *name == event) {
        return Output::reject(NO_EVENT);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject(
            "the body is not JSON: give the webhook the hook's payload, content type application/json",
        );
    };
    // Splunk On-Call fills `entity_id` in every alert ("auto-filled with a
    // random String value"): a body without it is not the hook's payload.
    if field(&body, "entity_id").is_empty() {
        return Output::reject(NO_ENTITY);
    }
    let routing_key = field(&body, "routing_key");
    let keys = input.input_strs("routingKeys");
    // "Routing keys are case insensitive".
    if !(keys.is_empty()
        || keys
            .iter()
            .any(|key| key.trim().eq_ignore_ascii_case(routing_key)))
    {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![to_event(event, &body)])
}

/// The event `name` of a filled-in [`TEMPLATE`].
fn to_event(name: &str, body: &Value) -> EventOut {
    let entity = field(body, "entity_id");
    let display = match field(body, "entity_display_name") {
        "" => entity,
        display => display,
    };
    let by = field(body, "ack_author");
    let what = match (name, by) {
        ("incident.triggered", _) => format!("Splunk On-Call incident triggered: {display}"),
        ("incident.acknowledged", "") => format!("Splunk On-Call incident acknowledged: {display}"),
        ("incident.acknowledged", by) => {
            format!("Splunk On-Call incident acknowledged by {by}: {display}")
        }
        _ => format!("Splunk On-Call incident resolved: {display}"),
    };
    let message = quote(field(body, "state_message"));
    let mut payload = what.clone();
    for (label, value) in [
        ("Entity", entity),
        ("Message type", field(body, "message_type")),
        ("Message", message.as_str()),
        ("Routing key", field(body, "routing_key")),
        ("Monitoring tool", field(body, "monitoring_tool")),
        ("Host", field(body, "host_name")),
        ("Acknowledged by", by),
        ("Alerts", field(body, "alert_count")),
    ] {
        if !value.is_empty() {
            payload.extend(["\n", label, ": ", value]);
        }
    }
    let mut event = EventOut::new(name, Value::String(payload)).subject(&what);
    let received = field(body, "received");
    let key = format!("{name}/{entity}/{received}");
    // The same entity can open another incident once this one is
    // resolved: its alert is received at another time. Without that time,
    // no key: a later incident would pass for this one. An entity id can
    // be up to 512 characters: a key over the host's 255 bytes would make
    // it refuse the whole answer, so then no key either.
    if !received.is_empty() && key.len() <= MAX_DEDUP_KEY {
        event = event.dedup_key(key);
    }
    for (q, a) in [
        ("What is the incident about?", display),
        ("What is the entity id?", entity),
        ("What does the alert say?", message.as_str()),
        ("Which routing key (team)?", field(body, "routing_key")),
        ("Which monitoring tool?", field(body, "monitoring_tool")),
        ("Which host?", field(body, "host_name")),
        ("Who acknowledged it?", by),
        ("How many alerts does it have?", field(body, "alert_count")),
    ] {
        if !a.is_empty() {
            event = event.faq(q, a);
        }
    }
    event
}

/// The template's field `key`: empty when it is missing, not a string, or
/// a variable Splunk On-Call left unfilled (`${{…}}`).
fn field<'a>(body: &'a Value, key: &str) -> &'a str {
    let value = body.get(key).and_then(Value::as_str).unwrap_or_default();
    if value.contains("${{") { "" } else { value }
}

/// `text` cut to [`MAX_MESSAGE`] characters, with `…` when cut.
fn quote(text: &str) -> String {
    match text.char_indices().nth(MAX_MESSAGE) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests;
