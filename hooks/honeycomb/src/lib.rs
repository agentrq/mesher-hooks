// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Honeycomb hook: for a webhook recipient of Honeycomb triggers and SLO
//! burn alerts. Honeycomb does not sign its webhooks; it sends the
//! integration's shared secret in [`TOKEN_HEADER`], so the webhook is set up
//! with the registration's token as its shared secret, and the hook takes a
//! request only when that header holds it. The webhook is given a custom
//! payload for each alert type ([`TRIGGER_TEMPLATE`],
//! [`BUDGET_RATE_TEMPLATE`], [`EXHAUSTION_TIME_TEMPLATE`]), Go templates of
//! Honeycomb's variables, and the hook reads only what they write.
//!
//! It writes one event an agent can act on for a trigger that fired or
//! resolved, and for an SLO burn alert that fired or recovered, with a
//! subject and the answers an agent asks first. Its dedup key is
//! [`DELIVERY_HEADER`], which stays the same across Honeycomb's retries. A
//! registration may watch some trigger or SLO names, or datasets, only;
//! anything else is accepted and writes nothing.
//!
//! Honeycomb's documentation:
//! - <https://docs.honeycomb.io/notify/webhooks/>: the webhook (shared secret,
//!   retries), the headers it always sends (`X-Honeycomb-Webhook-Token`,
//!   `X-Honeycomb-Webhook-Delivery-ID`), and a custom payload per alert type.
//! - <https://docs.honeycomb.io/notify/webhooks/variables/>: the variables of
//!   triggers, SLO budget rate and exhaustion time burn alerts (`.ID`,
//!   `.Name`, `.Description`, `.URL`, `.Environment`, `.Datasets`,
//!   `.Alert.Status`, `.Alert.Summary`, `.Alert.Description`,
//!   `.Alert.InstanceID`, `.Alert.IsTest`, `.Alert.Timestamp`, `.Result.URL`,
//!   `.SLO.URL`) and their example values.
//! - <https://docs.honeycomb.io/notify/webhooks/functions/>: `toJson`.

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;

/// The header that carries the webhook's shared secret.
pub const TOKEN_HEADER: &str = "X-Honeycomb-Webhook-Token";

/// The header that names a delivery, the same across its retries.
pub const DELIVERY_HEADER: &str = "X-Honeycomb-Webhook-Delivery-ID";

/// The webhook's Triggers payload, as is.
pub const TRIGGER_TEMPLATE: &str = r#"{
  "kind": "trigger",
  "id": {{ toJson .ID }},
  "name": {{ toJson .Name }},
  "description": {{ toJson .Description }},
  "url": {{ toJson .URL }},
  "environment": {{ toJson .Environment }},
  "datasets": {{ toJson .Datasets }},
  "status": {{ toJson .Alert.Status }},
  "summary": {{ toJson .Alert.Summary }},
  "details": {{ toJson .Alert.Description }},
  "instance_id": {{ toJson .Alert.InstanceID }},
  "is_test": {{ toJson .Alert.IsTest }},
  "timestamp": {{ toJson .Alert.Timestamp }},
  "result_url": {{ toJson .Result.URL }}
}"#;

/// The webhook's Budget Rate Burn payload, as is.
pub const BUDGET_RATE_TEMPLATE: &str = r#"{
  "kind": "slo_budget_rate",
  "id": {{ toJson .ID }},
  "name": {{ toJson .Name }},
  "description": {{ toJson .Description }},
  "url": {{ toJson .URL }},
  "environment": {{ toJson .Environment }},
  "datasets": {{ toJson .Datasets }},
  "status": {{ toJson .Alert.Status }},
  "summary": {{ toJson .Alert.Summary }},
  "details": {{ toJson .Alert.Description }},
  "instance_id": {{ toJson .Alert.InstanceID }},
  "is_test": {{ toJson .Alert.IsTest }},
  "timestamp": {{ toJson .Alert.Timestamp }},
  "slo_url": {{ toJson .SLO.URL }}
}"#;

/// The webhook's Exhaustion Time Burn Alerts payload, as is.
pub const EXHAUSTION_TIME_TEMPLATE: &str = r#"{
  "kind": "slo_exhaustion_time",
  "id": {{ toJson .ID }},
  "name": {{ toJson .Name }},
  "description": {{ toJson .Description }},
  "url": {{ toJson .URL }},
  "environment": {{ toJson .Environment }},
  "datasets": {{ toJson .Datasets }},
  "status": {{ toJson .Alert.Status }},
  "summary": {{ toJson .Alert.Summary }},
  "details": {{ toJson .Alert.Description }},
  "instance_id": {{ toJson .Alert.InstanceID }},
  "is_test": {{ toJson .Alert.IsTest }},
  "timestamp": {{ toJson .Alert.Timestamp }},
  "slo_url": {{ toJson .SLO.URL }}
}"#;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("honeycomb", env!("CARGO_PKG_VERSION"))
        .description(
            "Triggers fired and resolved, SLO burn alerts fired and recovered. Checks \
             X-Honeycomb-Webhook-Token.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("token", "Token: the webhook integration's Shared Secret")
                .secret()
                .required(),
        )
        .input(
            Input::array(
                "names",
                "Trigger or SLO names (empty is every alert)",
                InputType::String,
            )
            .placeholder("High error rate, Checkout latency"),
        )
        .input(
            Input::array(
                "datasets",
                "Datasets, one of which the alert must have (empty is every alert)",
                InputType::String,
            )
            .placeholder("production"),
        )
        .event("trigger.fired", "A trigger fired")
        .event("trigger.resolved", "A trigger resolved")
        .event("slo.burning", "An SLO burn alert fired")
        .event("slo.recovered", "An SLO burn alert recovered")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.header(TOKEN_HEADER).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("X-Honeycomb-Webhook-Token does not match the token");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON: give the webhook the hook's payloads");
    };
    let alert = Alert::read(&body);
    let Some((name, verb)) = alert.event_name() else {
        return Output::accept(Vec::new());
    };
    let names = input.input_strs("names");
    let datasets = input.input_strs("datasets");
    if !(names.is_empty() || names.iter().any(|want| want.trim() == alert.name))
        || !(datasets.is_empty()
            || alert
                .datasets
                .iter()
                .any(|have| datasets.iter().any(|want| want.trim() == have)))
    {
        return Output::accept(Vec::new());
    }
    let delivery = input.request.header(DELIVERY_HEADER).unwrap_or_default();
    Output::accept(vec![alert.event(name, verb, delivery.trim())])
}

/// The field `name` of `body` as text: a string trimmed, a number written
/// out; anything else is empty.
fn text(body: &Value, name: &str) -> String {
    match body.get(name) {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

/// What the payloads write.
#[derive(Debug, Default)]
struct Alert {
    kind: String,
    id: String,
    name: String,
    description: String,
    url: String,
    environment: String,
    datasets: Vec<String>,
    status: String,
    summary: String,
    details: String,
    instance_id: String,
    is_test: bool,
    timestamp: String,
    result_url: String,
    slo_url: String,
}

impl Alert {
    fn read(body: &Value) -> Self {
        Self {
            kind: text(body, "kind"),
            id: text(body, "id"),
            name: text(body, "name"),
            description: text(body, "description"),
            url: text(body, "url"),
            environment: text(body, "environment"),
            datasets: body
                .get("datasets")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            status: text(body, "status"),
            summary: text(body, "summary"),
            details: text(body, "details"),
            instance_id: text(body, "instance_id"),
            is_test: body.get("is_test").and_then(Value::as_bool) == Some(true),
            timestamp: text(body, "timestamp"),
            result_url: text(body, "result_url"),
            slo_url: text(body, "slo_url"),
        }
    }

    /// The event and its verb, if the alert is one of interest.
    fn event_name(&self) -> Option<(&'static str, &'static str)> {
        match (self.kind.as_str(), self.status.as_str()) {
            ("trigger", "TRIGGERED") => Some(("trigger.fired", "fired")),
            ("trigger", "OK") => Some(("trigger.resolved", "resolved")),
            ("slo_budget_rate" | "slo_exhaustion_time", "TRIGGERED") => {
                Some(("slo.burning", "is burning its error budget"))
            }
            ("slo_budget_rate" | "slo_exhaustion_time", "OK") => {
                Some(("slo.recovered", "recovered"))
            }
            _ => None,
        }
    }

    /// The event `name`: the alert `verb`; `delivery` is its dedup key.
    fn event(&self, name: &str, verb: &str, delivery: &str) -> EventOut {
        let (what, link) = match self.kind.as_str() {
            "trigger" => ("trigger", "Trigger"),
            "slo_budget_rate" => ("SLO (budget rate burn alert)", "Burn alert"),
            _ => ("SLO (exhaustion time burn alert)", "Burn alert"),
        };
        let test = if self.is_test { "Test: " } else { "" };
        let mut lines = vec![if self.name.is_empty() {
            format!("{test}A Honeycomb {what} {verb}")
        } else {
            format!("{test}Honeycomb {what} {} {verb}", self.name)
        }];
        let datasets = self.datasets.join(", ");
        for (label, value) in [
            ("Summary", self.summary.as_str()),
            ("Details", &self.details),
            ("Description", &self.description),
            ("Environment", &self.environment),
            ("Datasets", &datasets),
            ("At", &self.timestamp),
            ("Result", &self.result_url),
            (link, &self.url),
            ("SLO", &self.slo_url),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let subject = if self.name.is_empty() {
            format!("{test}Honeycomb {what} {verb}")
        } else {
            format!("{test}Honeycomb: {} {verb}", self.name)
        };
        let key = if delivery.is_empty() && !self.instance_id.is_empty() {
            format!("{}/{}", self.instance_id, self.status)
        } else {
            delivery.to_owned()
        };
        let mut event = EventOut::new(name, Value::String(lines.join("\n")))
            .subject(&subject)
            .dedup_key(key);
        for (q, a) in [
            ("Which alert?", self.name.as_str()),
            ("What is its id?", &self.id),
            ("What happened?", &self.summary),
            ("Which environment?", &self.environment),
            ("Which datasets?", &datasets),
            ("Where are the results?", &self.result_url),
            ("Where is the alert?", &self.url),
            ("Which SLO?", &self.slo_url),
            ("Which firing?", &self.instance_id),
            ("Is it a test?", if self.is_test { "yes" } else { "" }),
        ] {
            if !a.is_empty() {
                event = event.faq(q, a);
            }
        }
        event
    }
}

#[cfg(test)]
mod tests;
