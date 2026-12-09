// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Supabase hook: for a Supabase Platform Webhooks endpoint, which
//! Supabase calls when something happens in an organization or one of its
//! projects. Every delivery is signed as the Standard Webhooks specification
//! says ([`auth`]): the endpoint is given a signing secret, the same as the
//! registration's `secret`, and the hook takes a request only when its
//! `webhook-signature` is right and its `webhook-timestamp` recent.
//!
//! Of Supabase's webhooks, Platform Webhooks are the ones a developer agent
//! routes: they say when a project pauses, restores, turns unhealthy or
//! recovers, when a preview branch comes or goes, and when a secret leaks.
//! (Database Webhooks send a table's own rows and are not signed: a header
//! the user adds is all there is, which the `generic` hook takes. Auth Hooks
//! are calls Supabase waits on for an answer, not events.)
//!
//! It writes one event an agent can act on for these, with a subject and the
//! answers an agent asks first, and the body's `id` (the same across
//! Supabase's retries, its documented deduplication key) as the dedup key. A
//! test event (`is_test`) is written too, with "Test: " before its subject.
//! `project.recovered` is a status change straight from one of [`UNHEALTHY`]
//! to `ACTIVE_HEALTHY`: a delivery names only the status before, so a
//! recovery through another status (a retried restore goes `RESTORE_FAILED`,
//! `RESTORING`, `ACTIVE_HEALTHY`) is not told from a normal restore.
//! A registration may watch some projects only; organization events, which
//! name no project, pass that filter. Any other event type, and a version
//! of these other than `v1`, is accepted and writes nothing.
//!
//! Supabase's documentation:
//! - <https://supabase.com/docs/guides/platform/webhooks>: endpoints (the
//!   Management API calls that create one, `url`, `event_types`,
//!   `signing_secret`), the envelope (`id`, `type`, `timestamp`, `payload`
//!   with `organization_slug` and `project_ref`), versioning, signature
//!   verification (`webhook-id`, `webhook-timestamp`, `webhook-signature`),
//!   test events, retries and idempotency.
//! - <https://supabase.com/docs/guides/platform/webhooks/events>: every event
//!   type and its payload (`actor`, `is_test`, `reason`, `previous_status`,
//!   `current_status` and their values, `branch`, `secret`, `member`).

mod auth;

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

/// The statuses of `v1.project.status.changed` that say a project is in
/// trouble.
pub const UNHEALTHY: [&str; 4] = [
    "ACTIVE_UNHEALTHY",
    "RESTORE_FAILED",
    "PAUSE_FAILED",
    "INIT_FAILED",
];

/// The status of a project running normally.
pub const HEALTHY: &str = "ACTIVE_HEALTHY";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("supabase", env!("CARGO_PKG_VERSION"))
        .description(
            "Projects paused, restored, unhealthy and recovered, preview branches created and \
             removed, leaked secrets. Checks webhook-signature (Standard Webhooks).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Signing secret: the endpoint's signing_secret (8 to 64 characters, plain or whsec_ and base64)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project refs (empty is every project; organization events always pass)",
                InputType::String,
            )
            .placeholder("abcdefghijklmnoprstu"),
        )
        .event("project.paused", "A project was paused")
        .event("project.restored", "A paused project was restored")
        .event(
            "project.unhealthy",
            "A project turned unhealthy, or failed to start, pause or restore",
        )
        .event(
            "project.recovered",
            "A project went straight from unhealthy or a failed status back to healthy",
        )
        .event("branch.created", "A preview branch was created")
        .event("branch.removed", "A preview branch was deleted")
        .event(
            "secret.leaked",
            "A secret API key or personal access token was found leaked and revoked",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(why) = auth::check(secret, &input.request, &input.now) {
        return Output::reject(why);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let delivery = Delivery::read(&body);
    let projects = input.input_strs("projects");
    if !(projects.is_empty()
        || delivery.project.is_empty()
        || projects.iter().any(|want| want.trim() == delivery.project))
    {
        return Output::accept(Vec::new());
    }
    let id = if delivery.id.is_empty() {
        input.request.header("webhook-id").unwrap_or_default()
    } else {
        &delivery.id
    };
    Output::accept(
        delivery
            .event()
            .map(|e| e.dedup_key(id))
            .into_iter()
            .collect(),
    )
}

/// The field at `path` in `value` as text: a string trimmed, a number or a
/// boolean written out; anything else is empty.
fn text(value: &Value, path: &[&str]) -> String {
    match path.iter().try_fold(value, |value, key| value.get(key)) {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(value @ (Value::Number(_) | Value::Bool(_))) => value.to_string(),
        _ => String::new(),
    }
}

/// Questions an agent asks about an event, and their answers.
type Facts = Vec<(&'static str, String)>;

/// What a delivery says.
#[derive(Debug)]
struct Delivery<'a> {
    id: String,
    kind: String,
    timestamp: String,
    organization: String,
    project: String,
    actor: String,
    test: bool,
    payload: &'a Value,
}

impl<'a> Delivery<'a> {
    fn read(body: &'a Value) -> Self {
        let payload = body.get("payload").unwrap_or(&Value::Null);
        Self {
            id: text(body, &["id"]),
            kind: text(body, &["type"]),
            timestamp: text(body, &["timestamp"]),
            organization: text(payload, &["organization_slug"]),
            project: text(payload, &["project_ref"]),
            actor: text(payload, &["actor", "user_id"]),
            test: payload.get("is_test").and_then(Value::as_bool) == Some(true),
            payload,
        }
    }

    /// The field at `path` of the payload as text.
    fn field(&self, path: &[&str]) -> String {
        text(self.payload, path)
    }

    /// The event this delivery writes, if any.
    fn event(&self) -> Option<EventOut> {
        self.what()
            .map(|(name, what, facts)| self.write(name, &what, &facts))
    }

    /// The event's name, what happened and the facts asked of it, if this
    /// delivery writes one.
    fn what(&self) -> Option<(&'static str, String, Facts)> {
        let project = if self.project.is_empty() {
            "of the organization".to_owned()
        } else {
            self.project.clone()
        };
        let reason = self.field(&["reason"]);
        let previous = self.field(&["previous_status"]);
        let current = self.field(&["current_status"]);
        let branch = self.field(&["branch", "name"]);
        Some(match self.kind.as_str() {
            "v1.project.paused" => (
                "project.paused",
                if reason.is_empty() {
                    format!("project {project} paused")
                } else {
                    format!("project {project} paused ({reason})")
                },
                vec![("Why was it paused?", reason)],
            ),
            "v1.project.restored" => (
                "project.restored",
                format!("project {project} restored"),
                Vec::new(),
            ),
            "v1.project.status.changed" if UNHEALTHY.contains(&current.as_str()) => (
                "project.unhealthy",
                format!("project {project} is {current}"),
                vec![("What is its status?", current), ("What was it?", previous)],
            ),
            "v1.project.status.changed"
                if current == HEALTHY && UNHEALTHY.contains(&previous.as_str()) =>
            {
                (
                    "project.recovered",
                    format!("project {project} recovered from {previous}"),
                    vec![("What is its status?", current), ("What was it?", previous)],
                )
            }
            "v1.project.branch.created" => (
                "branch.created",
                format!("branch {branch} created in {project}"),
                self.branch(),
            ),
            "v1.project.branch.removed" => (
                "branch.removed",
                format!("branch {branch} removed from {project}"),
                self.branch(),
            ),
            "v1.project.secrets.leaked" | "v1.organization.secrets.leaked" => (
                "secret.leaked",
                format!(
                    "secret {} ({}) leaked and revoked",
                    self.field(&["secret", "token_name"]),
                    self.field(&["secret", "token_prefix"]),
                ),
                vec![
                    ("What kind of secret?", self.field(&["secret", "kind"])),
                    ("What is it called?", self.field(&["secret", "token_name"])),
                    (
                        "What does it start with?",
                        self.field(&["secret", "token_prefix"]),
                    ),
                    (
                        "Where was it found?",
                        self.field(&["secret", "leak_source"]),
                    ),
                    ("Whose token is it?", self.field(&["member", "user_id"])),
                ],
            ),
            _ => return None,
        })
    }

    /// The event `name`: `what` happened, with `facts`.
    fn write(&self, name: &str, what: &str, facts: &Facts) -> EventOut {
        let test = if self.test { "Test: " } else { "" };
        let mut lines = vec![format!("{test}Supabase {what}")];
        for (label, value) in [
            ("Type", self.kind.as_str()),
            ("Organization", &self.organization),
            ("Project", &self.project),
            ("By", &self.actor),
            ("At", &self.timestamp),
        ] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        lines.extend(
            facts
                .iter()
                .filter(|(_, a)| !a.is_empty())
                .map(|(q, a)| format!("{}: {a}", q.trim_end_matches('?'))),
        );
        let mut event = EventOut::new(name, Value::String(lines.join("\n")))
            .subject(&format!("{test}Supabase: {what}"));
        let actor = if self.actor.is_empty() {
            "Supabase (no user)".to_owned()
        } else {
            self.actor.clone()
        };
        for (q, a) in [
            ("Which organization?", self.organization.as_str()),
            ("Which project?", &self.project),
            ("Who did it?", &actor),
        ]
        .into_iter()
        .chain(facts.iter().map(|(q, a)| (*q, a.as_str())))
        .chain([("Is it a test?", if self.test { "yes" } else { "" })])
        {
            if !a.is_empty() {
                event = event.faq(q, a);
            }
        }
        event
    }

    /// What a branch event says about the branch.
    fn branch(&self) -> Facts {
        vec![
            ("Which branch?", self.field(&["branch", "name"])),
            ("What is its ref?", self.field(&["branch", "ref"])),
            ("Which Git branch?", self.field(&["branch", "git_branch"])),
            (
                "Is it the default branch?",
                self.field(&["branch", "is_default"]),
            ),
        ]
    }
}

#[cfg(test)]
mod tests;
