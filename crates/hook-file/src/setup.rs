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
//!     { "text": "Under **Event Subscription**, tick these.", "events": [
//!       { "name": "incident.triggered", "sends": ["incident.triggered"] },
//!       "incident.priority_updated"
//!     ] },
//!     { "text": "Save, then paste the **Secret** PagerDuty shows.", "input": "webhookSecret" },
//!     { "text": "Use this payload.", "template": "{ \"title\": \"$EVENT_TITLE\" }", "language": "json" }
//!   ],
//!   "sendsUnticked": ["incident.annotated"]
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
//! - `events`: the vendor's own names of what to tick, with Copy all. Each
//!   is a name, or `{"name", "sends"}`: the name and which of the hook's
//!   events ticking it makes the vendor send, so a host can say which boxes
//!   the events a person routes need. A name alone says nothing about what
//!   the box sends: left so where the vendor's documentation does not say.
//! - `sendsUnticked` (on `setup`): the hook's events no box of these steps
//!   sends: the vendor sends them from another of its settings, such as an
//!   alert rule or another kind of webhook, which a step's text says (not
//!   with nothing set up). Once any box says what it sends, every event of
//!   the hook is sent by a box or named here, and none is both.
//! - `input`: the step yields that input's value; the host shows it there.
//! - `template` (at most [`MAX_TEMPLATE`] bytes) and its `language`: a body
//!   to paste, shown as code with Copy.
//!
//! Like `group`, `category` and the icon file, it is not part of what the
//! hook prints: it lives only in `hook.json`. Every step comes from the
//! vendor's documentation, which `docs` links; nothing is guessed.

use std::collections::BTreeMap;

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
const SETUP_KEYS: [&str; 4] = ["vendor", "docs", "steps", "sendsUnticked"];
const STEP_KEYS: [&str; 6] = ["text", "copy", "events", "input", "template", "language"];
const BOX_KEYS: [&str; 2] = ["name", "sends"];

/// An input the hook declares, as [`check`] needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Input<'a> {
    /// Its name.
    pub name: &'a str,
    /// Whether its value is a secret, which no step may show.
    pub secret: bool,
}

/// Checks `setup`, given the inputs and the names of the events the hook
/// declares.
///
/// # Errors
///
/// The first rule it breaks, addressed to the hook's author.
pub fn check(setup: &Value, inputs: &[Input<'_>], events: &[&str]) -> Result<(), Mismatch> {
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
    let mut sent = BTreeMap::new();
    for (i, step) in steps.iter().enumerate() {
        self::step(step, inputs, events, &mut sent)
            .map_err(|why| bad(format!("step {}: {why}", i + 1)))?;
    }
    let unticked = match setup.get("sendsUnticked") {
        None => Vec::new(),
        Some(list) => {
            hook_events(list, events).map_err(|why| bad(format!("\"sendsUnticked\" {why}")))?
        }
    };
    if let Some((event, name)) = unticked.iter().find_map(|event| sent.get_key_value(event)) {
        return Err(bad(format!(
            "\"sendsUnticked\" names {event:?}, which the box {name:?} sends"
        )));
    }
    if sent.is_empty() && unticked.is_empty() {
        return Ok(());
    }
    match events
        .iter()
        .find(|event| !sent.contains_key(*event) && !unticked.contains(event))
    {
        Some(event) => Err(bad(format!(
            "no box sends the event {event:?}: name it in a box's \"sends\", or in \"sendsUnticked\" if the vendor sends it with none ticked"
        ))),
        None => Ok(()),
    }
}

/// Checks one step, adding to `sent` each event its boxes send, with the
/// first box that sends it.
fn step<'a>(
    step: &'a Value,
    inputs: &[Input<'_>],
    events: &[&str],
    sent: &mut BTreeMap<&'a str, &'a str>,
) -> Result<(), String> {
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
    if let Some(boxes) = step.get("events") {
        let boxes = boxes.as_array().map_or(&[][..], Vec::as_slice);
        let wrong = || {
            format!(
                "\"events\" lists 1 to {MAX_EVENTS} of the vendor's event names, each a name or {{\"name\", \"sends\"}}"
            )
        };
        if boxes.is_empty() || boxes.len() > MAX_EVENTS {
            return Err(wrong());
        }
        let mut named: Vec<&str> = Vec::with_capacity(boxes.len());
        for tick in boxes {
            let (name, sends) = match tick {
                Value::Object(tick) => {
                    unknown(tick, &BOX_KEYS).map_err(|why| format!("a box {why}"))?;
                    (string(tick, "name"), tick.get("sends"))
                }
                name => (name.as_str(), None),
            };
            let Some(name) = name.filter(|name| !name.is_empty() && name.len() <= MAX_TEXT) else {
                return Err(wrong());
            };
            if named.contains(&name) {
                return Err(format!("\"events\" names the box {name:?} twice"));
            }
            named.push(name);
            let Value::Object(_) = tick else { continue };
            let sends = hook_events(sends.unwrap_or(&Value::Null), events)
                .map_err(|why| format!("the box {name:?}: \"sends\" {why}"))?;
            for event in sends {
                sent.entry(event).or_insert(name);
            }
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

/// The names in `list`: 1 to [`MAX_EVENTS`] of the hook's `events`, each
/// once.
fn hook_events<'a>(list: &'a Value, events: &[&str]) -> Result<Vec<&'a str>, String> {
    let list = list.as_array().map_or(&[][..], Vec::as_slice);
    if list.is_empty() || list.len() > MAX_EVENTS {
        return Err(format!("lists 1 to {MAX_EVENTS} of the hook's events"));
    }
    let mut names: Vec<&str> = Vec::with_capacity(list.len());
    for name in list {
        let Some(name) = name.as_str().filter(|name| events.contains(name)) else {
            return Err(format!("names {name}, not one of the hook's events"));
        };
        if names.contains(&name) {
            return Err(format!("names {name:?} twice"));
        }
        names.push(name);
    }
    Ok(names)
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
