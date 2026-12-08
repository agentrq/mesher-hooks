// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Checkly hook: for a **Webhook alert channel** of Checkly, which posts
//! a body the user writes, a Handlebars template whose event variables
//! (`{{ALERT_TYPE}}`, `{{CHECK_NAME}}`, …) Checkly fills in for each alert.
//! So the channel is set up with the body [`TEMPLATE`], and the hook reads
//! only what that template writes. With a webhook secret, Checkly signs each
//! request: [`SIGNATURE_HEADER`] holds the hex HMAC-SHA256 of the raw body,
//! keyed with the secret. The hook takes a request only when that signature
//! matches, compared in constant time.
//!
//! It writes one event an agent can act on for each alert, from its
//! `ALERT_TYPE`: a check that failed (`ALERT_FAILURE`), degraded
//! (`ALERT_DEGRADED`) or recovered (`ALERT_RECOVERY`,
//! `ALERT_DEGRADED_RECOVERY`), and an SSL certificate about to expire
//! (`ALERT_SSL`). Each event says what happened in a few lines, has a
//! subject and answers the questions an agent asks first. The documented
//! notification key, `CHECK_RESULT_ID`, `ALERT_TYPE` and
//! `REMINDER_SEQUENCE`, keeps a retried request from firing twice. A
//! reminder (`IS_REMINDER` `true`) writes nothing unless the registration
//! asks for reminders; any other alert type is accepted and writes nothing.
//! A registration may watch some checks only, by name, group or tag.
//!
//! The `x-checkly-timestamp` header is not read: it is not signed, and the
//! docs do not give its format.
//!
//! Checkly's documentation:
//! - <https://www.checklyhq.com/docs/integrations/alerts/webhooks/>: the
//!   Webhook alert channel, its variables (and which are filled per check
//!   type), how they are escaped, the body format, the `TAGS` array, webhook
//!   secrets (`x-checkly-signature`), retries, the `ALERT_TYPE` of each
//!   state change, reminders and how to deduplicate notifications.
//! - <https://www.checklyhq.com/docs/constructs/webhook-alert-channel/>: the
//!   same channel as code (`WebhookAlertChannel`, `template`,
//!   `webhookSecret`).

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

/// The header that carries the signature of the body.
pub const SIGNATURE_HEADER: &str = "x-checkly-signature";

/// The body template to give the alert channel, as is. Triple brackets
/// insert a value as is (escaped for JSON by Checkly); `CHECK_ERROR_MESSAGE`
/// is HTML-escaped whatever the brackets, so it has two, and the hook
/// unescapes it. Every value is a string, but `tags`, the check's `TAGS`.
pub const TEMPLATE: &str = r#"{
  "alertType": "{{{ALERT_TYPE}}}",
  "title": "{{{ALERT_TITLE}}}",
  "check": "{{{CHECK_NAME}}}",
  "checkId": "{{{CHECK_ID}}}",
  "type": "{{{CHECK_TYPE}}}",
  "group": "{{{GROUP_NAME}}}",
  "tags": [{{#each TAGS}}"{{{this}}}"{{#unless @last}},{{/unless}}{{/each}}],
  "resultId": "{{{CHECK_RESULT_ID}}}",
  "resultLink": "{{{RESULT_LINK}}}",
  "isReminder": "{{{IS_REMINDER}}}",
  "reminderSequence": "{{{REMINDER_SEQUENCE}}}",
  "startedAt": "{{{STARTED_AT}}}",
  "state": "{{{STATE}}}",
  "location": "{{{RUN_LOCATION}}}",
  "region": "{{{REGION}}}",
  "responseTime": "{{{RESPONSE_TIME}}}",
  "error": "{{CHECK_ERROR_MESSAGE}}",
  "requestMethod": "{{{API_CHECK_REQUEST_METHOD}}}",
  "requestUrl": "{{{API_CHECK_REQUEST_URL}}}",
  "statusCode": "{{{API_CHECK_RESPONSE_STATUS_CODE}}}",
  "statusText": "{{{API_CHECK_RESPONSE_STATUS_TEXT}}}",
  "sslDomain": "{{{SSL_CHECK_DOMAIN}}}",
  "sslDaysRemaining": "{{{SSL_DAYS_REMAINING}}}",
  "rootCause": "{{{AI_ANALYSIS_ROOT_CAUSE}}}",
  "analysisLink": "{{{AI_ANALYSIS_LINK}}}"
}"#;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("checkly", env!("CARGO_PKG_VERSION"))
        .description(
            "Checks: failed, degraded, recovered; SSL certificates about to expire. \
             Checks the x-checkly-signature of a webhook alert channel.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Webhook secret: the same value as the alert channel's Webhook secret",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "checks",
                "Check names (empty is every check)",
                InputType::String,
            )
            .placeholder("My API check, Checkout flow"),
        )
        .input(
            Input::array(
                "groups",
                "Group names (empty is every check; heartbeat monitors have none)",
                InputType::String,
            )
            .placeholder("Production"),
        )
        .input(
            Input::array(
                "tags",
                "Tags, as written on the check or its group (empty is every check; one is enough)",
                InputType::String,
            )
            .placeholder("team:payments, env=prod"),
        )
        .input(Input::boolean(
            "reminders",
            "Write reminders too (a failing check alerts again)",
        ))
        .event("check.failed", "A check failed")
        .event("check.degraded", "A check degraded")
        .event("check.recovered", "A check recovered")
        .event(
            "certificate.expiring",
            "A check's SSL certificate is about to expire",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = input.request.header(SIGNATURE_HEADER).unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &input.request.body, signature.trim()) {
        return Output::reject("x-checkly-signature does not match the webhook secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject(
            "the body is not JSON: give the alert channel the hook's body template",
        );
    };
    let alert = Alert::read(&body);
    let Some(kind) = Kind::of(&alert.code) else {
        // Another alert type, or what the template does not write.
        return Output::accept(Vec::new());
    };
    let reminders = input.inputs.get("reminders").and_then(Value::as_bool) == Some(true);
    if alert.is_reminder.eq_ignore_ascii_case("true") && !reminders {
        return Output::accept(Vec::new());
    }
    if !watched(&input.input_strs("checks"), &[&alert.check])
        || !watched(&input.input_strs("groups"), &[&alert.group])
        || !watched(&input.input_strs("tags"), &alert.tags)
    {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![alert.event(kind)])
}

/// Whether one of `values` is in `list`; an empty list watches everything.
fn watched<S: AsRef<str>>(list: &[&str], values: &[S]) -> bool {
    list.is_empty()
        || list
            .iter()
            .any(|want| values.iter().any(|value| value.as_ref() == want.trim()))
}

/// An alert of interest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Failed,
    Degraded,
    /// Recovered from failing (`true`) or from degraded (`false`).
    Recovered(bool),
    Certificate,
}

impl Kind {
    /// The kind of an `ALERT_TYPE`.
    fn of(alert_type: &str) -> Option<Self> {
        match alert_type {
            "ALERT_FAILURE" => Some(Self::Failed),
            "ALERT_DEGRADED" => Some(Self::Degraded),
            "ALERT_RECOVERY" => Some(Self::Recovered(true)),
            "ALERT_DEGRADED_RECOVERY" => Some(Self::Recovered(false)),
            "ALERT_SSL" => Some(Self::Certificate),
            _ => None,
        }
    }
}

/// What [`TEMPLATE`] writes. A field missing, or neither a string, a
/// number nor a boolean, is empty.
#[derive(Debug, Default)]
struct Alert {
    /// The `ALERT_TYPE`.
    code: String,
    title: String,
    check: String,
    check_id: String,
    check_type: String,
    group: String,
    tags: Vec<String>,
    result_id: String,
    result_link: String,
    is_reminder: String,
    reminder_sequence: String,
    started_at: String,
    state: String,
    location: String,
    region: String,
    response_time: String,
    error: String,
    request_method: String,
    request_url: String,
    status_code: String,
    status_text: String,
    ssl_domain: String,
    ssl_days_remaining: String,
    root_cause: String,
    analysis_link: String,
}

/// `value` as text: a string trimmed, a number or a boolean as written.
fn text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

impl Alert {
    fn read(body: &Value) -> Self {
        let field = |name: &str| text(body.get(name));
        // `TAGS` is an array; `"{{{TAGS}}}"` writes it comma-separated.
        let tags = match body.get("tags") {
            Some(Value::Array(items)) => items.iter().map(|item| text(Some(item))).collect(),
            Some(Value::String(list)) => list.split(',').map(|tag| tag.trim().to_owned()).collect(),
            _ => Vec::new(),
        };
        Self {
            code: field("alertType"),
            title: field("title"),
            check: field("check"),
            check_id: field("checkId"),
            check_type: field("type"),
            group: field("group"),
            tags: tags
                .into_iter()
                .filter(|tag: &String| !tag.is_empty())
                .collect(),
            result_id: field("resultId"),
            result_link: field("resultLink"),
            is_reminder: field("isReminder"),
            reminder_sequence: field("reminderSequence"),
            started_at: field("startedAt"),
            state: field("state"),
            location: field("location"),
            region: field("region"),
            response_time: field("responseTime"),
            error: unescape(&field("error")),
            request_method: field("requestMethod"),
            request_url: field("requestUrl"),
            status_code: field("statusCode"),
            status_text: field("statusText"),
            ssl_domain: field("sslDomain"),
            ssl_days_remaining: field("sslDaysRemaining"),
            root_cause: field("rootCause"),
            analysis_link: field("analysisLink"),
        }
    }

    /// The subject of the event: the certificate's domain for an SSL alert.
    fn subject(&self, kind: Kind, verb: &str, check: &str) -> String {
        if kind != Kind::Certificate || self.ssl_domain.is_empty() {
            return format!("Checkly {verb}: {check}");
        }
        let days = if self.ssl_days_remaining.is_empty() {
            String::new()
        } else {
            format!(" in {} days", self.ssl_days_remaining)
        };
        format!("Checkly: certificate for {} expires{days}", self.ssl_domain)
    }

    /// The certificate's domain, and the days left when the alert has them.
    fn certificate(&self) -> String {
        if self.ssl_domain.is_empty() || self.ssl_days_remaining.is_empty() {
            return self.ssl_domain.clone();
        }
        format!(
            "{}, expires in {} days",
            self.ssl_domain, self.ssl_days_remaining
        )
    }

    /// The event of the alert, of `kind`.
    fn event(&self, kind: Kind) -> EventOut {
        let check = if self.check.is_empty() {
            "a check"
        } else {
            self.check.as_str()
        };
        let (name, verb) = match kind {
            Kind::Failed => ("check.failed", "failed"),
            Kind::Degraded => ("check.degraded", "degraded"),
            Kind::Recovered(_) => ("check.recovered", "recovered"),
            Kind::Certificate => ("certificate.expiring", "certificate expiring"),
        };
        let subject = self.subject(kind, verb, check);
        let mut lines = vec![if self.title.is_empty() {
            format!("Checkly {verb}: {check}")
        } else {
            self.title.clone()
        }];
        let kind_of_check = joined(&self.check, &self.check_type, " (", ")");
        let recovered_from = match kind {
            Kind::Recovered(true) => "failing".to_owned(),
            Kind::Recovered(false) => "degraded".to_owned(),
            _ => String::new(),
        };
        let location = joined(&self.location, &self.region, " (", ")");
        let request = joined(&self.request_method, &self.request_url, " ", "");
        let response = joined(&self.status_code, &self.status_text, " ", "");
        let response_time = if self.response_time.is_empty() {
            String::new()
        } else {
            format!("{} ms", self.response_time)
        };
        let certificate = self.certificate();
        let reminder = if self.is_reminder.eq_ignore_ascii_case("true") {
            format!("number {}", self.reminder_sequence)
        } else {
            String::new()
        };
        let tags = self.tags.join(", ");
        for (label, value) in [
            ("Check", &kind_of_check),
            ("Group", &self.group),
            ("Tags", &tags),
            ("Recovered from", &recovered_from),
            ("State", &self.state),
            ("Started", &self.started_at),
            ("Location", &location),
            ("Request", &request),
            ("Response", &response),
            ("Response time", &response_time),
            ("Error", &self.error),
            ("Certificate", &certificate),
            ("Root cause", &self.root_cause),
            ("Analysis", &self.analysis_link),
            ("Reminder", &reminder),
            ("Result", &self.result_link),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let mut event = EventOut::new(name, Value::String(lines.join("\n"))).subject(&subject);
        if !self.result_id.is_empty() {
            // The documented key of one notification: retries resend it.
            event = event.dedup_key(format!(
                "{}/{}/{}",
                self.result_id, self.code, self.reminder_sequence
            ));
        }
        for (q, a) in [
            ("Which check?", &self.check),
            ("What is the check's id?", &self.check_id),
            ("What kind of check?", &self.check_type),
            ("Which group?", &self.group),
            ("Which tags?", &tags),
            ("What went wrong?", &self.error),
            ("What did it answer?", &response),
            ("Where did it run?", &location),
            ("When did the run start?", &self.started_at),
            ("Which certificate?", &certificate),
            ("What is the likely cause?", &self.root_cause),
            ("Where is the result?", &self.result_link),
        ] {
            if !a.is_empty() {
                event = event.faq(q, a.as_str());
            }
        }
        event
    }
}

/// `first`, then `second` between `open` and `close`; either alone when the
/// other is empty.
fn joined(first: &str, second: &str, open: &str, close: &str) -> String {
    match (first.is_empty(), second.is_empty()) {
        (false, false) => format!("{first}{open}{second}{close}"),
        (true, _) => second.to_owned(),
        (false, true) => first.to_owned(),
    }
}

/// `text` with the entities Handlebars writes for an escaped value (`&amp;`,
/// `&lt;`, `&gt;`, `&quot;`, `&#x27;`, `&#x60;`, `&#x3D;`) back as their
/// characters, in one pass: `&amp;quot;` is `&quot;`.
fn unescape(text: &str) -> String {
    const ENTITIES: [(&str, char); 7] = [
        ("&amp;", '&'),
        ("&lt;", '<'),
        ("&gt;", '>'),
        ("&quot;", '"'),
        ("&#x27;", '\''),
        ("&#x60;", '`'),
        ("&#x3D;", '='),
    ];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some((entity, ch)) = ENTITIES.iter().find(|(e, _)| rest.starts_with(e)) {
            out.push(*ch);
            rest = &rest[entity.len()..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests;
