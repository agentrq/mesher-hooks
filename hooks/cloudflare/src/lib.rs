// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Cloudflare hook: for a generic webhook destination of Cloudflare's
//! notifications. Cloudflare does not sign its webhooks: it sends the
//! destination's **Secret** as is in [`SECRET_HEADER`] on every request, and
//! its documentation says to reject a request where that header is missing
//! or not the secret. So the destination is given the registration's secret,
//! and the hook takes a request only when that header holds it, compared in
//! constant time.
//!
//! Every notification has the same envelope (`name`, `text`, `data`, `ts`,
//! `account_id`, `policy_id`, `policy_name`, `alert_type`,
//! `alert_correlation_id`, `alert_event`); `data` differs by alert type, and
//! is documented for a few types only, so the hook writes its fields as they
//! come and reads none of them but a health check's `name`, `status` and
//! `reason` (the documented example). It writes one event an agent can act
//! on for six alert types ([`EVENTS`]), with a subject from the notification's
//! `text`, the answers an agent asks first, and a dedup key from
//! `alert_correlation_id`, `alert_event` and `ts`. Any other alert type, and
//! the test message the destination's **Save and Test** sends (only `text`),
//! is accepted and writes nothing.
//!
//! Cloudflare's documentation:
//! - <https://developers.cloudflare.com/notifications/get-started/configure-webhooks/>:
//!   creating the destination (**Alerts** > **Destinations**, the **Webhooks**
//!   card, **Name**, **URL**, **Secret**, **Save and Test**), the secret in
//!   the `cf-webhook-auth` header, and the test message.
//! - <https://developers.cloudflare.com/notifications/reference/webhook-payload-schema/>:
//!   the payload's fields, example payloads by alert type (the origin health
//!   check's `data`), `ALERT_STATE_EVENT_START` and `ALERT_STATE_EVENT_END`,
//!   and validating `cf-webhook-auth`.
//! - <https://developers.cloudflare.com/notifications/notification-available/>:
//!   the notification types as the dashboard names them, and creating one
//!   (**Alerts** > **Platform Notifications**, **Create a Notification**).
//! - <https://developers.cloudflare.com/api/resources/alerting/subresources/policies/methods/create/>:
//!   the `alert_type` values, and the filters that tie each to its product
//!   (`health_check_id` to `health_check_status_notification`, `project_id`
//!   and `event` to `pages_event_alert`, `tunnel_id` and `new_status` to
//!   `tunnel_health_event`, `new_health` and `event_source` to
//!   `load_balancing_health_alert`, `incident_impact` to `incident_alert`).
//! - <https://developers.cloudflare.com/api/resources/alerting/subresources/available_alerts/methods/list/>:
//!   `http_alert_origin_error` is the **Origin Error Rate Alert**.

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, Manifest, Output, equal, hmac_sha256_hex, svg_icon,
};
use serde_json::{Map, Value};

/// The header that carries the destination's secret.
pub const SECRET_HEADER: &str = "cf-webhook-auth";

/// `alert_event` when an alert starts.
pub const START: &str = "ALERT_STATE_EVENT_START";

/// `alert_event` when an alert ends.
pub const END: &str = "ALERT_STATE_EVENT_END";

/// The alert types the hook reads: Cloudflare's `alert_type`, the event it
/// writes, what the subject calls it, and the notification's name in the
/// dashboard.
pub const EVENTS: [(&str, &str, &str, &str); 6] = [
    (
        "health_check_status_notification",
        "health_check.changed",
        "health check",
        "Health Checks status notification",
    ),
    (
        "http_alert_origin_error",
        "origin.error_rate_high",
        "origin error rate",
        "Origin Error Rate Alert",
    ),
    (
        "load_balancing_health_alert",
        "load_balancer.health_changed",
        "load balancing health",
        "Load Balancing Health Alert",
    ),
    (
        "tunnel_health_event",
        "tunnel.health_changed",
        "tunnel health",
        "Tunnel Health Alert",
    ),
    (
        "pages_event_alert",
        "pages.project_updated",
        "Pages project",
        "Project updates",
    ),
    (
        "incident_alert",
        "cloudflare.incident_updated",
        "incident",
        "Incident Alerts",
    ),
];

/// The longest a value of `data` is written, in characters.
const MAX_VALUE: usize = 500;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("cloudflare", env!("CARGO_PKG_VERSION"))
        .description(
            "Health checks, origin error rates, load balancer and tunnel health, Pages \
             deployments and Cloudflare incidents. Checks cf-webhook-auth.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret: the webhook destination's Secret")
                .secret()
                .required(),
        )
        .event(
            "health_check.changed",
            "A health check found an origin healthy or unhealthy",
        )
        .event(
            "origin.error_rate_high",
            "A zone's origin answers with elevated 5xx errors",
        )
        .event(
            "load_balancer.health_changed",
            "A load balancing pool or origin became healthy or unhealthy",
        )
        .event(
            "tunnel.health_changed",
            "A Cloudflare Tunnel's health status changed",
        )
        .event(
            "pages.project_updated",
            "A Pages deployment started, failed or succeeded",
        )
        .event(
            "cloudflare.incident_updated",
            "A Cloudflare incident was created, updated or resolved",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    let sent = input.request.header(SECRET_HEADER).unwrap_or_default();
    if secret.is_empty() || !equal(secret.as_bytes(), sent.as_bytes()) {
        return Output::reject("cf-webhook-auth does not match the secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let alert = Alert::read(&body);
    let Some(&(_, name, label, _)) = EVENTS.iter().find(|(kind, ..)| *kind == alert.kind) else {
        return Output::accept(Vec::new());
    };
    Output::accept(vec![alert.event(name, label)])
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

/// `value` as one line: a string as is, anything else as JSON, cut to
/// [`MAX_VALUE`] characters.
fn line(value: &Value) -> String {
    let text = match value {
        Value::String(text) => text.split_whitespace().collect::<Vec<_>>().join(" "),
        other => other.to_string(),
    };
    if text.chars().count() <= MAX_VALUE {
        return text;
    }
    let mut cut: String = text.chars().take(MAX_VALUE - 1).collect();
    cut.push('…');
    cut
}

/// What a notification says.
#[derive(Debug, Default)]
struct Alert {
    kind: String,
    name: String,
    policy: String,
    policy_id: String,
    text: String,
    account: String,
    correlation: String,
    state: String,
    ts: String,
    at: String,
    data: Map<String, Value>,
}

impl Alert {
    fn read(body: &Value) -> Self {
        Self {
            kind: text(body, "alert_type"),
            name: text(body, "name"),
            policy: text(body, "policy_name"),
            policy_id: text(body, "policy_id"),
            text: text(body, "text"),
            account: text(body, "account_id"),
            correlation: text(body, "alert_correlation_id"),
            state: text(body, "alert_event"),
            ts: text(body, "ts"),
            at: body
                .get("ts")
                .and_then(Value::as_i64)
                .map_or_default(rfc3339),
            data: body
                .get("data")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// The field `name` of `data` as text.
    fn data(&self, name: &str) -> String {
        self.data.get(name).map_or_default(line)
    }

    /// Whether the alert ended (rather than started).
    fn ended(&self) -> bool {
        self.state == END
    }

    /// The event `name` for an alert the subject calls `label`.
    fn event(&self, name: &str, label: &str) -> EventOut {
        let policy = if self.policy.is_empty() {
            &self.name
        } else {
            &self.policy
        };
        let state = match self.state.as_str() {
            START => "started",
            END => "ended",
            other => other,
        };
        let ended = if self.ended() { " ended" } else { "" };
        let subject = if self.text.is_empty() {
            format!("Cloudflare {label}{ended}")
        } else {
            format!("Cloudflare {label}{ended}: {}", self.text)
        };
        let mut lines = vec![if self.text.is_empty() {
            format!("A Cloudflare {label} notification{ended}")
        } else {
            self.text.clone()
        }];
        for (label, value) in [
            ("Notification", policy.as_str()),
            ("Alert type", &self.kind),
            ("State", state),
            ("At", &self.at),
            ("Account", &self.account),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        lines.extend(
            self.data
                .iter()
                .map(|(key, value)| format!("{key}: {}", line(value))),
        );
        let mut event = EventOut::new(name, Value::String(lines.join("\n"))).subject(&subject);
        if !self.correlation.is_empty() && !self.ts.is_empty() {
            // Cloudflare sends no delivery id. One alert's notifications
            // share a correlation id and may share a second (a Pages
            // deployment started, then failed): what they say tells them
            // apart, and a notification sent twice says the same.
            event = event.dedup_key(format!(
                "{}/{}/{}/{}/{}",
                self.kind,
                self.correlation,
                self.state,
                self.ts,
                digest(&self.text)
            ));
        }
        let health_check = self.kind == EVENTS[0].0;
        let (check, status, reason) = if health_check {
            (self.data("name"), self.data("status"), self.data("reason"))
        } else {
            Default::default()
        };
        for (q, a) in [
            ("What happened?", self.text.as_str()),
            ("Which notification?", policy),
            ("Which alert type?", &self.kind),
            ("Has it ended?", if self.ended() { "yes" } else { "" }),
            ("Which health check?", &check),
            ("What is its status?", &status),
            ("Why?", &reason),
            ("Which account?", &self.account),
            ("Which notification policy id?", &self.policy_id),
            ("Which alert does it belong to?", &self.correlation),
        ] {
            if !a.is_empty() {
                event = event.faq(q, a);
            }
        }
        event
    }
}

/// Seconds since the Unix epoch as an RFC 3339 time in UTC.
fn rfc3339(seconds: i64) -> String {
    let (days, time) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time % 3600 / 60,
        time % 60
    )
}

/// The proleptic Gregorian date `days` after 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// A short digest of `text`, for a dedup key: its HMAC-SHA256 under an
/// empty key, first 16 hex digits.
fn digest(text: &str) -> String {
    hmac_sha256_hex(b"", text.as_bytes())[..16].to_owned()
}

#[cfg(test)]
mod tests;
