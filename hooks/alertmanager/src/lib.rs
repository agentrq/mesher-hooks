// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Prometheus Alertmanager hook: for a `webhook_config` receiver of
//! Alertmanager. Alertmanager does not sign its webhooks; its `http_config`
//! can send an `Authorization` header, and its `authorization` section sends
//! `Authorization: Bearer <credentials>` by default. So the receiver is set
//! up with the registration's token as those credentials, and the hook takes
//! a request only when the header holds it.
//!
//! A notification carries a group of alerts. The hook writes one event per
//! alert that is firing or resolved: what the alert is, its summary, labels
//! and links, with a subject and the answers an agent asks first. Alertmanager
//! sends a group again when it changes and each repeat interval; the dedup
//! key, the alert's fingerprint, status and start, makes an alert fire once
//! per start and once more when it resolves. A registration may watch only
//! alerts whose labels match some `name=value` pairs; anything else is
//! accepted and writes nothing.
//!
//! Alertmanager's documentation:
//! - <https://prometheus.io/docs/alerting/latest/configuration/#webhook_config>:
//!   the `webhook_config` (`url`, `send_resolved`, `http_config`,
//!   `max_alerts`, `payload`) and the JSON it posts, version 4 (`receiver`,
//!   `status`, `externalURL`, `alerts` of `status`, `labels`, `annotations`,
//!   `startsAt`, `endsAt`, `generatorURL`, `fingerprint`).
//! - <https://prometheus.io/docs/alerting/latest/configuration/#http_config>:
//!   `authorization` (`type`, default `Bearer`; `credentials`) and
//!   `basic_auth`, which set the `Authorization` header.

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("alertmanager", env!("CARGO_PKG_VERSION"))
        .description(
            "Prometheus Alertmanager: an alert firing or resolved. Checks the Authorization \
             bearer token.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook_config's http_config.authorization.credentials",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "labels",
                "Labels the alert must have, each name=value (empty is every alert)",
                InputType::String,
            )
            .placeholder("severity=critical, team=payments"),
        )
        .event("alert.firing", "An alert is firing")
        .event("alert.resolved", "An alert was resolved")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input
        .request
        .header("Authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("Authorization is not \"Bearer <token>\" with the token");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON: leave the webhook_config's payload unset");
    };
    let matchers = input.input_strs("labels");
    let receiver = text(&body, "receiver");
    let alertmanager = text(&body, "externalURL");
    let events = body
        .get("alerts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(Alert::read)
        .filter(|alert| alert.matches(&matchers))
        .filter_map(|alert| alert.event(&receiver, &alertmanager))
        .collect();
    Output::accept(events)
}

/// The string field `name` of `object`, trimmed; empty when it is missing or
/// not a string.
fn text(object: &Value, name: &str) -> String {
    object
        .get(name)
        .and_then(Value::as_str)
        .map_or_else(String::new, |value| value.trim().to_owned())
}

/// The string values of the object field `name`, in key order; none when it
/// is missing or not an object (labels and annotations hold strings only).
fn strings(object: &Value, name: &str) -> Vec<(String, String)> {
    let mut pairs: Vec<_> = object
        .get(name)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
        .collect();
    pairs.sort_unstable();
    pairs
}

/// `pairs` as `name=value, …`.
fn joined(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.extend([key.as_str(), "=", value.as_str()]);
    }
    out
}

/// One alert of a notification.
#[derive(Debug, Default)]
struct Alert {
    status: String,
    labels: Vec<(String, String)>,
    annotations: Vec<(String, String)>,
    starts_at: String,
    ends_at: String,
    generator_url: String,
    fingerprint: String,
}

impl Alert {
    fn read(alert: &Value) -> Self {
        Self {
            status: text(alert, "status"),
            labels: strings(alert, "labels"),
            annotations: strings(alert, "annotations"),
            starts_at: text(alert, "startsAt"),
            ends_at: text(alert, "endsAt"),
            generator_url: text(alert, "generatorURL"),
            fingerprint: text(alert, "fingerprint"),
        }
    }

    /// The value of the label `name`.
    fn label(&self, name: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The value of the annotation `name`, or empty.
    fn annotation(&self, name: &str) -> &str {
        self.annotations
            .iter()
            .find(|(key, _)| key == name)
            .map_or("", |(_, value)| value.as_str())
    }

    /// Whether the alert has every `name=value` label of `matchers` (a bare
    /// `name`: has the label); no matchers take every alert.
    fn matches(&self, matchers: &[&str]) -> bool {
        matchers.iter().all(|matcher| {
            let (name, value) = matcher
                .split_once('=')
                .map_or((matcher.trim(), None), |(name, value)| {
                    (name.trim(), Some(value.trim()))
                });
            name.is_empty()
                || self
                    .label(name)
                    .is_some_and(|have| value.is_none_or(|want| have == want))
        })
    }

    /// The event for the alert, when it is firing or resolved.
    fn event(&self, receiver: &str, alertmanager: &str) -> Option<EventOut> {
        let (name, verb) = match self.status.as_str() {
            "firing" => ("alert.firing", "is firing"),
            "resolved" => ("alert.resolved", "was resolved"),
            _ => return None,
        };
        let rule = self.label("alertname").unwrap_or_default();
        let alert = if rule.is_empty() {
            "An alert".to_owned()
        } else {
            format!("Alert {rule}")
        };
        let summary = self.annotation("summary");
        let mut lines = vec![if summary.is_empty() {
            format!("{alert} {verb}")
        } else {
            format!("{alert} {verb}: {summary}")
        }];
        for (key, value) in &self.annotations {
            if key != "summary" && !value.is_empty() {
                let label = if key == "description" {
                    "Description"
                } else {
                    key
                };
                lines.push(format!("{label}: {value}"));
            }
        }
        let labels = joined(&self.labels);
        let ended = if name == "alert.resolved" {
            self.ends_at.as_str()
        } else {
            ""
        };
        for (label, value) in [
            ("Labels", labels.as_str()),
            ("Started", &self.starts_at),
            ("Ended", ended),
            ("Source", &self.generator_url),
            ("Alertmanager", alertmanager),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let subject = if rule.is_empty() {
            format!("Alertmanager: an alert {verb}")
        } else {
            format!("Alertmanager: {rule} {verb}")
        };
        let mut event = EventOut::new(name, Value::String(lines.join("\n"))).subject(&subject);
        if !self.fingerprint.is_empty() {
            event = event.dedup_key(format!(
                "{}/{}/{}",
                self.fingerprint, self.status, self.starts_at
            ));
        }
        for (q, a) in [
            ("Which alert?", rule),
            ("What happened?", summary),
            ("Which labels?", &labels),
            ("When did it start?", &self.starts_at),
            ("When did it end?", ended),
            ("What caused it?", &self.generator_url),
            ("Which receiver?", receiver),
            ("Which Alertmanager?", alertmanager),
        ] {
            if !a.is_empty() {
                event = event.faq(q, a);
            }
        }
        Some(event)
    }
}

#[cfg(test)]
mod tests;
