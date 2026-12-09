// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! `setup` in `hook.json`: how to set the vendor up to call the hook, step
//! by step, for a host to show next to the hook's URL. Every host reads
//! the same shape:
//!
//! ```json
//! "setup": {
//!   "vendor": "PagerDuty",
//!   "docs": "https://docs.pagerduty.com/integrations/webhooks",
//!   "steps": [
//!     { "text": "Open **Integrations › Generic Webhooks (v3)** and select **New Webhook**." },
//!     { "text": "Paste the hook URL as **Webhook URL**.", "copy": "{{url}}" },
//!     { "text": "Under **Event Subscription**, tick these.", "events": ["incident.triggered"] },
//!     { "text": "Save, then paste the **Secret** PagerDuty shows.", "input": "webhookSecret" },
//!     { "text": "Use this payload.", "template": "{ \"title\": \"$EVENT_TITLE\" }", "language": "json" }
//!   ]
//! }
//! ```
//!
//! - `text`: markdown, bold and code only; at most [`MAX_TEXT`] bytes. It
//!   holds no `<` or `[`, so no HTML, link or image: a host shows it as
//!   plain text with bold and code.
//! - `copy`: a value shown with a Copy button. In it and in `template`, a
//!   host replaces exactly `{{url}}` and `{{input.<name>}}` (an input the
//!   hook declares that is not secret) and leaves every other `{{` as it
//!   is: a vendor's own template syntax (`{{{ALERT_TYPE}}}`, `{{ toJson .ID }}`)
//!   is copied unchanged.
//! - `events`: the vendor's own names of what to tick, with Copy all.
//! - `input`: the step yields that input's value; the host shows it there.
//! - `template` (at most [`MAX_TEMPLATE`] bytes) and its `language`: a body
//!   to paste, shown as code with Copy.
//!
//! Like `group`, `category` and the icon file, it is not part of what the
//! hook prints: it lives only in `hook.json`. Every step comes from the
//! vendor's documentation, which `docs` links; nothing is guessed.

use serde_json::{Map, Value};

use crate::{HOOK_FILE, Mismatch, mismatch};

/// The most bytes of a vendor's name.
pub const MAX_VENDOR: usize = 64;
/// The most steps.
pub const MAX_STEPS: usize = 12;
/// The most bytes of a step's `text`, `copy` or an event name.
pub const MAX_TEXT: usize = 512;
/// The most bytes of a step's `template`.
pub const MAX_TEMPLATE: usize = 4096;
/// The most events one step lists.
pub const MAX_EVENTS: usize = 64;

/// The keys of `setup`, and of a step.
const SETUP_KEYS: [&str; 3] = ["vendor", "docs", "steps"];
const STEP_KEYS: [&str; 6] = ["text", "copy", "events", "input", "template", "language"];

/// An input the hook declares, as [`check`] needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Input<'a> {
    /// Its name.
    pub name: &'a str,
    /// Whether its value is a secret, which no step may show.
    pub secret: bool,
}

/// Checks `setup`, given the inputs the hook declares.
///
/// # Errors
///
/// The first rule it breaks, addressed to the hook's author.
pub fn check(setup: &Value, inputs: &[Input<'_>]) -> Result<(), Mismatch> {
    let bad = |why: String| mismatch(format!("{HOOK_FILE}: setup: {why}"));
    let Value::Object(setup) = setup else {
        return Err(bad("must be an object".into()));
    };
    unknown(setup, &SETUP_KEYS).map_err(bad)?;
    let vendor = string(setup, "vendor").unwrap_or_default();
    if vendor.is_empty() || vendor.len() > MAX_VENDOR {
        return Err(bad(format!("\"vendor\" is 1 to {MAX_VENDOR} bytes")));
    }
    let docs = string(setup, "docs").unwrap_or_default();
    if !docs.starts_with("https://") || docs.len() > MAX_TEXT || docs.contains(char::is_whitespace)
    {
        return Err(bad(
            "\"docs\" is the https URL of the vendor's documentation".into(),
        ));
    }
    let steps = setup
        .get("steps")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err(bad(format!("\"steps\" lists 1 to {MAX_STEPS} steps")));
    }
    for (i, step) in steps.iter().enumerate() {
        self::step(step, inputs).map_err(|why| bad(format!("step {}: {why}", i + 1)))?;
    }
    Ok(())
}

/// Checks one step.
fn step(step: &Value, inputs: &[Input<'_>]) -> Result<(), String> {
    let Value::Object(step) = step else {
        return Err("must be an object".into());
    };
    unknown(step, &STEP_KEYS)?;
    let text = string(step, "text").unwrap_or_default();
    if text.trim().is_empty() || text.len() > MAX_TEXT {
        return Err(format!("\"text\" is 1 to {MAX_TEXT} bytes"));
    }
    if text.contains(['<', '[']) {
        return Err("\"text\" is markdown with bold and code only: no \"<\" or \"[\"".into());
    }
    if let Some(copy) = step.get("copy")
        && !copy
            .as_str()
            .is_some_and(|copy| !copy.is_empty() && copy.len() <= MAX_TEXT)
    {
        return Err(format!("\"copy\" is 1 to {MAX_TEXT} bytes"));
    }
    for key in ["copy", "template"] {
        if let Some(value) = string(step, key) {
            fills(value, inputs).map_err(|why| format!("{key:?} {why}"))?;
        }
    }
    if let Some(events) = step.get("events") {
        let names = events.as_array().map_or(&[][..], Vec::as_slice);
        let valid = |name: &Value| {
            name.as_str()
                .is_some_and(|name| !name.is_empty() && name.len() <= MAX_TEXT)
        };
        if names.is_empty() || names.len() > MAX_EVENTS || !names.iter().all(valid) {
            return Err(format!(
                "\"events\" lists 1 to {MAX_EVENTS} of the vendor's event names"
            ));
        }
    }
    if let Some(input) = step.get("input") {
        let input = input.as_str().unwrap_or_default();
        if !inputs.iter().any(|declared| declared.name == input) {
            return Err(format!(
                "\"input\" {input:?} is not an input the hook declares"
            ));
        }
    }
    match (step.get("template"), step.get("language")) {
        (None, None) => Ok(()),
        (Some(template), Some(language)) => {
            let template = template.as_str().unwrap_or_default();
            let language = language.as_str().unwrap_or_default();
            if template.is_empty() || template.len() > MAX_TEMPLATE {
                Err(format!("\"template\" is 1 to {MAX_TEMPLATE} bytes"))
            } else if language.is_empty() || !language.chars().all(|c| c.is_ascii_lowercase()) {
                Err("\"language\" names the template's language, such as \"json\"".into())
            } else {
                Ok(())
            }
        }
        _ => Err("\"template\" and \"language\" go together".into()),
    }
}

/// Checks each `{{input.<name>}}` in `value`: an input the hook declares
/// that is not secret.
fn fills(value: &str, inputs: &[Input<'_>]) -> Result<(), String> {
    const OPEN: &str = "{{input.";
    let mut rest = value;
    while let Some(at) = rest.find(OPEN) {
        rest = &rest[at + OPEN.len()..];
        let Some(end) = rest.find("}}") else {
            return Err("opens {{input. and never closes it".into());
        };
        let name = &rest[..end];
        match inputs.iter().find(|input| input.name == name) {
            None => {
                return Err(format!(
                    "fills in {{{{input.{name}}}}}, not an input the hook declares"
                ));
            }
            Some(input) if input.secret => {
                return Err(format!(
                    "fills in {{{{input.{name}}}}}, a secret, which no step shows"
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// The string `key` of `object`, if it is one.
fn string<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

/// Refuses a key not in `keys`.
fn unknown(object: &Map<String, Value>, keys: &[&str]) -> Result<(), String> {
    match object.keys().find(|key| !keys.contains(&key.as_str())) {
        Some(key) => Err(format!("holds no {key:?}")),
        None => Ok(()),
    }
}
