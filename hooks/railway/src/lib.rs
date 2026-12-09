// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Railway hook: for a project webhook of Railway, the URL a project's
//! Settings › Webhooks posts to when a deployment's status changes or an
//! alert is triggered, in every environment of the project.
//!
//! Railway does not sign its webhooks: its docs say the payloads are "not
//! cryptographically signed" and that a receiver proves the sender with a
//! custom header holding a secret, such as `Authorization: Bearer <token>`.
//! A webhook sends its custom headers with every delivery and with **Test
//! Webhook**, and their values are stored encrypted and never shown again.
//! So the webhook carries the registration's token in that header, and the
//! hook takes a request only when the header holds it. That is all the hook
//! can check: that the sender knows the token. Nothing ties the body to
//! Railway, there is no timestamp to bound a replay, and the delivery has no
//! id.
//!
//! The body names its event in `type`: `Deployment.failed` and
//! `Automation.failed` in the docs' words, the other boxes of the webhook's
//! **Event Types** only as the form shows them ("Deployment Crashed",
//! "Deployment Oom Killed", "`VolumeAlert` Triggered", "Monitor Triggered").
//! The hook folds `type` and those names the same way (letters and digits,
//! lower case) and so never relies on a spelling the docs do not give. The
//! events it writes:
//! - `Deployment.failed` → `deploy.failed` (a build or deploy error)
//! - Deployment Crashed → `deploy.crashed`
//! - Deployment Oom Killed → `deploy.oom_killed`
//! - `VolumeAlert` Triggered → `volume.alert_triggered`
//! - Monitor Triggered → `monitor.triggered`
//! - `Automation.failed` → `automation.failed`
//!
//! Every other type (the other deployment statuses, `Automation.reported`)
//! is accepted and writes nothing. Each event says which project,
//! environment, service and deployment it is about (`resource`), with the
//! deployment's source and commit (`details`) for a deployment and the
//! whole `details` object for the others, whose fields the docs do not
//! list. Railway retries a failed delivery up to 3 times; the dedup key is
//! the event, its deployment (else service, else project), its `timestamp`
//! and, for an alert or automation, a digest of its `details`, so a retry
//! writes nothing new, a later crash of the same deployment still does, and
//! so does a second alert of the same service at the same time. A registration may watch only some environments
//! and services, by name or id.
//!
//! Railway's documentation:
//! - <https://docs.railway.com/observability/webhooks.md>: setting a webhook
//!   up, the platform events, the payload and its example, delivery and
//!   retries, "Verifying the sender", custom headers, the form's Event Types
//!   (its image <https://res.cloudinary.com/railway/image/upload/v1763768800/new-webhooks_lhw6p2.png>)
//! - <https://docs.railway.com/guides/alerts-crashes-failed-deploys.md>: the
//!   payload's `type` and `resource`, a second example, and a receiver that
//!   alerts on types ending in `failed` or `crashed`
//! - <https://docs.railway.com/deployments/reference.md>: the deployment
//!   states (`Failed`, `Crashed`, ...)
//! - <https://docs.railway.com/deployments/deployment-actions.md>: a crashed
//!   deployment is restarted up to 10 times, then becomes `Crashed` and
//!   "notifying webhooks & emails are sent"

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;
use std::fmt::Write as _;

/// What the hook writes: the folded Railway `type` (letters and digits,
/// lower case), the event's name, its description, and what the subject
/// says happened.
const EVENTS: [(&str, &str, &str, &str); 6] = [
    (
        "deploymentfailed",
        "deploy.failed",
        "A deployment failed: its build or deploy errored",
        "deployment failed",
    ),
    (
        "deploymentcrashed",
        "deploy.crashed",
        "A running deployment crashed",
        "deployment crashed",
    ),
    (
        "deploymentoomkilled",
        "deploy.oom_killed",
        "A deployment was killed for running out of memory",
        "deployment out of memory",
    ),
    (
        "volumealerttriggered",
        "volume.alert_triggered",
        "A volume is approaching capacity",
        "volume alert",
    ),
    (
        "monitortriggered",
        "monitor.triggered",
        "A resource usage monitor crossed its threshold",
        "monitor triggered",
    ),
    (
        "automationfailed",
        "automation.failed",
        "An automation run failed",
        "automation failed",
    ),
];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("railway", env!("CARGO_PKG_VERSION"))
        .description(
            "Railway: deployments failed, crashed or out of memory, volume and monitor alerts, \
             automation runs failed. Checks an Authorization bearer token custom header \
             (Railway does not sign webhooks).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook's custom header Authorization, sent as \"Bearer <token>\" \
                 (Railway does not sign webhooks: this header is the only proof of the sender)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "environments",
                "Environment names or IDs (empty is every environment)",
                InputType::String,
            )
            .placeholder("production"),
        )
        .input(
            Input::array(
                "services",
                "Service names or IDs (empty is every service)",
                InputType::String,
            )
            .placeholder("api"),
        );
    EVENTS
        .iter()
        .fold(manifest, |manifest, (_, name, description, _)| {
            manifest.event(*name, *description)
        })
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
        return Output::reject(
            "Authorization is not \"Bearer <token>\" with the token: add it as a custom header \
             of the Railway webhook",
        );
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let kind = fold(&text(&body, &["type"]));
    let Some((_, name, _, what)) = EVENTS.iter().find(|(folded, ..)| *folded == kind) else {
        // Another type, or a body that names none.
        return Output::accept(Vec::new());
    };
    let notice = Notice::read(&body);
    if !notice.environment.picked(&input.input_strs("environments"))
        || !notice.service.picked(&input.input_strs("services"))
    {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![notice.event(name, what)])
}

/// The 64-bit FNV-1a digest of `text`: short, and the same for the same
/// text (`details` is written with its keys sorted).
fn digest(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// `kind` as the hook compares it: its ASCII letters and digits, lower case.
fn fold(kind: &str) -> String {
    kind.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The string at `path` in `value`, trimmed; empty when it is missing or not
/// a string.
fn text(value: &Value, path: &[&str]) -> String {
    path.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(Value::as_str)
        .map_or_else(String::new, |value| value.trim().to_owned())
}

/// A resource of the body's `resource`: its name and id.
#[derive(Debug, Default)]
struct Named {
    name: String,
    id: String,
}

impl Named {
    fn read(body: &Value, kind: &str) -> Self {
        Self {
            name: text(body, &["resource", kind, "name"]),
            id: text(body, &["resource", kind, "id"]),
        }
    }

    /// `name (id)`, or whichever it has.
    fn shown(&self) -> String {
        match (self.name.as_str(), self.id.as_str()) {
            ("", id) => id.to_owned(),
            (name, "") => name.to_owned(),
            (name, id) => format!("{name} ({id})"),
        }
    }

    /// The name, else the id.
    fn called(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }

    /// Whether `wanted` (names or ids) takes it; none takes every one.
    fn picked(&self, wanted: &[&str]) -> bool {
        wanted.is_empty()
            || wanted.iter().any(|want| {
                let want = want.trim();
                !want.is_empty() && (want == self.name || want == self.id)
            })
    }
}

/// What a webhook body says.
#[derive(Debug, Default)]
struct Notice {
    workspace: Named,
    project: Named,
    environment: Named,
    ephemeral: bool,
    service: Named,
    deployment: String,
    details: Value,
    severity: String,
    timestamp: String,
}

impl Notice {
    fn read(body: &Value) -> Self {
        let deployment = text(body, &["resource", "deployment", "id"]);
        Self {
            workspace: Named::read(body, "workspace"),
            project: Named::read(body, "project"),
            environment: Named::read(body, "environment"),
            ephemeral: body
                .pointer("/resource/environment/isEphemeral")
                .and_then(Value::as_bool)
                .unwrap_or_default(),
            service: Named::read(body, "service"),
            deployment,
            details: body.get("details").cloned().unwrap_or_default(),
            severity: text(body, &["severity"]),
            timestamp: text(body, &["timestamp"]),
        }
    }

    /// The string field `name` of `details`.
    fn detail(&self, name: &str) -> String {
        text(&self.details, &[name])
    }

    /// The event `name`, saying `what` happened.
    fn event(&self, name: &str, what: &str) -> EventOut {
        let deploy = name.starts_with("deploy.");
        // A deployment's `details.id` is its id when `resource` names none.
        let deployment = if self.deployment.is_empty() && deploy {
            self.detail("id")
        } else {
            self.deployment.clone()
        };
        let mut environment = self.environment.shown();
        if self.ephemeral && !environment.is_empty() {
            environment.push_str(", a PR environment");
        }
        let place = match (self.service.called(), self.environment.called()) {
            ("", "") => String::new(),
            (service, "") => service.to_owned(),
            ("", env) => env.to_owned(),
            (service, env) => format!("{service} ({env})"),
        };
        let mut headline = format!("Railway: {what}");
        if !place.is_empty() {
            headline.extend([" for ", place.as_str()]);
        }
        let project = self.project.called();
        if !project.is_empty() {
            headline.extend([" in ", project]);
        }
        let (source, branch, commit, author, message) = if deploy {
            (
                self.detail("source"),
                self.detail("branch"),
                self.detail("commitHash"),
                self.detail("commitAuthor"),
                self.detail("commitMessage"),
            )
        } else {
            Default::default()
        };
        // The details of the other events are not documented: pass them on.
        let details = match &self.details {
            Value::Object(fields) if !deploy && !fields.is_empty() => self.details.to_string(),
            _ => String::new(),
        };
        let mut lines = headline.clone();
        for (label, value) in [
            ("Workspace", self.workspace.shown()),
            ("Project", self.project.shown()),
            ("Environment", environment.clone()),
            ("Service", self.service.shown()),
            ("Deployment", deployment.clone()),
            ("Source", source.clone()),
            ("Branch", branch.clone()),
            ("Commit", commit.clone()),
            ("Author", author.clone()),
            ("Message", message.clone()),
            ("Severity", self.severity.clone()),
            ("At", self.timestamp.clone()),
            ("Details", details.clone()),
        ] {
            if !value.is_empty() {
                lines.extend(["\n", label, ": ", value.as_str()]);
            }
        }
        let mut event = EventOut::new(name, Value::String(lines)).subject(&headline);
        let about = [
            deployment.as_str(),
            &self.service.id,
            &self.environment.id,
            &self.project.id,
        ]
        .into_iter()
        .find(|id| !id.is_empty());
        if let Some(about) = about
            && !self.timestamp.is_empty()
        {
            let mut key = format!("{name}/{about}/{}", self.timestamp);
            // Two alerts of one resource at one time (a CPU and a RAM
            // monitor, two automations) differ only in `details`: its digest
            // tells them apart, and a retry, which repeats the body, repeats it.
            if !details.is_empty() {
                let _ = write!(key, "/{:016x}", digest(&details));
            }
            event = event.dedup_key(key);
        }
        let project = self.project.shown();
        let service = self.service.shown();
        for (q, a) in [
            ("Which project?", project.as_str()),
            ("Which environment?", &environment),
            ("Which service?", &service),
            ("Which deployment?", &deployment),
            ("Which branch?", &branch),
            ("Which commit?", &commit),
            ("Who made the commit?", &author),
            ("What does the commit say?", &message),
            ("How severe is it?", &self.severity),
            ("When did it happen?", &self.timestamp),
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
