// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The SonarQube Cloud hook: for a webhook of a SonarQube Cloud project or
//! organization, which SonarQube Cloud calls when a project analysis is
//! complete, and when an issue update changes a quality gate status. With a
//! secret, SonarQube Cloud signs each call: [`SIGNATURE_HEADER`] holds the
//! lower-case hex HMAC-SHA256 of the body, keyed with the secret. The hook
//! takes a request only when that signature matches, compared in constant
//! time.
//!
//! It writes the quality gate result an agent acts on: a quality gate that
//! failed (`qualityGate.status` `ERROR`, with the conditions that failed) or
//! passed (`OK`), and an analysis whose background task failed (`status`
//! `FAILED`). Any other status (a canceled task; a quality gate `WARN`, or
//! `NONE` for a project without one) is accepted and writes nothing. Each
//! event says what happened in a few lines, has a subject and answers the
//! questions an agent asks first. The background task's `taskId` keeps a
//! retried call from firing twice, as the docs say; a call for an issue
//! update has none, so it has no key. A registration may watch some
//! projects only, by key.
//!
//! The payload's `serverUrl` and the `X-SonarQube-Project` header (the
//! project's key, also in the body) are not read.
//!
//! SonarQube Cloud's documentation:
//! - <https://docs.sonarsource.com/sonarqube-cloud/discovering-sonarcloud/integrations/webhooks/>:
//!   when a webhook is called, the HTTP call, the payload and its example,
//!   HMAC protection, retries, and `taskId` as the key of a duplicate.
//! - <https://docs.sonarsource.com/sonarqube-cloud/managing-your-projects/administering-your-projects/integrations/webhooks/>:
//!   a project's webhooks, the `X-Sonar-Webhook-HMAC-SHA256` header and how
//!   to check it, and the `sonar.analysis.*` properties of the payload.
//! - <https://docs.sonarsource.com/sonarqube-cloud/administering-sonarcloud/integrations/webhooks/>:
//!   the same for an organization's webhooks.
//! - <https://sonarcloud.io/web_api/api/qualitygates/project_status> and
//!   <https://sonarcloud.io/web_api/api/ce/activity>: the quality gate
//!   statuses (`OK`, `WARN`, `ERROR`, `NONE`) and the background task
//!   statuses (`SUCCESS`, `FAILED`, `CANCELED`, …).

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

/// The header that carries the signature of the body.
pub const SIGNATURE_HEADER: &str = "x-sonar-webhook-hmac-sha256";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("sonarqube-cloud", env!("CARGO_PKG_VERSION"))
        .description(
            "Quality gates: failed, passed; analyses that failed. \
             Checks the X-Sonar-Webhook-HMAC-SHA256 of a SonarQube Cloud webhook.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret: the same value as the webhook's Secret")
                .secret()
                .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project keys (empty is every project)",
                InputType::String,
            )
            .placeholder("my-org_my-project"),
        )
        .event(
            "quality_gate.failed",
            "A project's quality gate failed, after an analysis or an issue update",
        )
        .event(
            "quality_gate.passed",
            "A project's quality gate passed, after an analysis or an issue update",
        )
        .event(
            "analysis.failed",
            "A project analysis failed in SonarQube Cloud (its background task)",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = input.request.header(SIGNATURE_HEADER).unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &input.request.body, signature.trim()) {
        return Output::reject("x-sonar-webhook-hmac-sha256 does not match the webhook secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let call = Call::read(&body);
    let Some(kind) = call.kind() else {
        return Output::accept(Vec::new());
    };
    let projects = input.input_strs("projects");
    if !projects.is_empty() && !projects.iter().any(|key| key.trim() == call.key) {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![call.event(kind)])
}

/// What a call is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    GateFailed,
    GatePassed,
    AnalysisFailed,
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

/// One condition of the quality gate.
#[derive(Debug)]
struct Condition {
    metric: String,
    operator: String,
    threshold: String,
    status: String,
    value: String,
}

impl Condition {
    fn read(value: &Value) -> Self {
        let field = |name: &str| text(value.get(name));
        Self {
            metric: field("metric"),
            operator: field("operator"),
            threshold: field("errorThreshold"),
            status: field("status"),
            value: field("value"),
        }
    }

    /// The condition in words: `new_coverage is 72.5, must not be less
    /// than 80`.
    fn describe(&self) -> String {
        let value = if self.value.is_empty() {
            "no value".to_owned()
        } else {
            self.value.clone()
        };
        let rule = match self.operator.as_str() {
            "GREATER_THAN" => format!("must not be greater than {}", self.threshold),
            "LESS_THAN" => format!("must not be less than {}", self.threshold),
            other => format!(
                "{} {}",
                other.to_lowercase().replace('_', " "),
                self.threshold
            ),
        };
        format!("{} is {value}, {}", self.metric, rule.trim_end())
    }
}

/// What a webhook call says. A field missing, or neither a string, a number
/// nor a boolean, is empty.
#[derive(Debug)]
struct Call {
    task_id: String,
    /// The background task's status.
    status: String,
    analysed_at: String,
    revision: String,
    key: String,
    name: String,
    url: String,
    /// The `sonar.analysis.*` properties, as `name=value`.
    properties: Vec<String>,
    gate: String,
    gate_status: String,
    conditions: Vec<Condition>,
}

impl Call {
    fn read(body: &Value) -> Self {
        let project = body.get("project");
        let gate = body.get("qualityGate");
        let properties = body
            .get("properties")
            .and_then(Value::as_object)
            .map_or_default(|all| {
                all.iter()
                    .map(|(name, value)| format!("{name}={}", text(Some(value))))
                    .collect()
            });
        let conditions = gate
            .and_then(|gate| gate.get("conditions"))
            .and_then(Value::as_array)
            .map_or_default(|all| all.iter().map(Condition::read).collect());
        Self {
            task_id: text(body.get("taskId")),
            status: text(body.get("status")),
            analysed_at: text(body.get("analysedAt")),
            revision: text(body.get("revision")),
            key: text(project.and_then(|p| p.get("key"))),
            name: text(project.and_then(|p| p.get("name"))),
            url: text(project.and_then(|p| p.get("url"))),
            properties,
            gate: text(gate.and_then(|g| g.get("name"))),
            gate_status: text(gate.and_then(|g| g.get("status"))),
            conditions,
        }
    }

    /// What the call is about: the background task when it failed, else the
    /// quality gate.
    fn kind(&self) -> Option<Kind> {
        match self.status.as_str() {
            "FAILED" => Some(Kind::AnalysisFailed),
            "" | "SUCCESS" => match self.gate_status.as_str() {
                "ERROR" => Some(Kind::GateFailed),
                "OK" => Some(Kind::GatePassed),
                _ => None,
            },
            _ => None,
        }
    }

    /// The event of the call, of `kind`.
    fn event(&self, kind: Kind) -> EventOut {
        let project = match (self.name.is_empty(), self.key.is_empty()) {
            (false, _) => self.name.clone(),
            (true, false) => self.key.clone(),
            (true, true) => "a project".to_owned(),
        };
        let (name, what) = match kind {
            Kind::GateFailed => ("quality_gate.failed", "quality gate failed"),
            Kind::GatePassed => ("quality_gate.passed", "quality gate passed"),
            Kind::AnalysisFailed => ("analysis.failed", "analysis failed"),
        };
        let subject = format!("SonarQube Cloud {what}: {project}");
        let mut lines = vec![subject.clone()];
        let project_line = if self.name.is_empty() || self.key.is_empty() {
            format!("{}{}", self.name, self.key)
        } else {
            format!("{} ({})", self.name, self.key)
        };
        let gate = if kind == Kind::AnalysisFailed {
            String::new()
        } else {
            match (self.gate.is_empty(), self.gate_status.is_empty()) {
                (false, false) => format!("{}, {}", self.gate, self.gate_status),
                _ => format!("{}{}", self.gate, self.gate_status),
            }
        };
        let failed = if kind == Kind::GateFailed {
            self.conditions
                .iter()
                .filter(|condition| condition.status == "ERROR")
                .map(Condition::describe)
                .collect::<Vec<_>>()
                .join("; ")
        } else {
            String::new()
        };
        let task = match (self.task_id.is_empty(), self.status.is_empty()) {
            (false, false) => format!("{} ({})", self.task_id, self.status),
            _ => self.task_id.clone(),
        };
        let cause = if self.task_id.is_empty() {
            "an issue update changed the quality gate status".to_owned()
        } else {
            String::new()
        };
        let properties = self.properties.join(", ");
        for (label, value) in [
            ("Project", &project_line),
            ("Quality gate", &gate),
            ("Failed conditions", &failed),
            ("Cause", &cause),
            ("Analysed", &self.analysed_at),
            ("Revision", &self.revision),
            ("Properties", &properties),
            ("Background task", &task),
            ("Project page", &self.url),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        let mut event = EventOut::new(name, Value::String(lines.join("\n"))).subject(&subject);
        if !self.task_id.is_empty() {
            // The docs' key of a duplicate: the same in every delivery for
            // the task.
            event = event.dedup_key(self.task_id.clone());
        }
        for (q, a) in [
            ("Which project?", &self.name),
            ("What is the project's key?", &self.key),
            ("Which quality gate?", &self.gate),
            ("Which conditions failed?", &failed),
            ("Why was it sent?", &cause),
            ("When was it analysed?", &self.analysed_at),
            ("Which revision?", &self.revision),
            ("Which analysis properties?", &properties),
            ("Where is the project?", &self.url),
        ] {
            if !a.is_empty() {
                event = event.faq(q, a.as_str());
            }
        }
        event
    }
}

#[cfg(test)]
mod tests;
