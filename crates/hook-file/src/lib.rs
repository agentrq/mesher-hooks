// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! A hook's `hook.json`: what a hooks catalog lists it from, without
//! running its `.wasm`.
//!
//! It is what `<hook> manifest` prints, with three differences:
//!
//! - `group` and `category` file the hook in the catalog, one slug each
//!   from mesher's table (`mesher_manifest::taxonomy`), such as
//!   `"software"` and `"developer-tools"`;
//! - `icon` is the path of the icon file next to `hook.json` (`"icon.svg"`
//!   or `"icon.png"`), not a `data:` URI. The hook must embed that same
//!   file as its manifest's icon;
//! - `setup`, optional, says how to set the vendor up to call the hook, step
//!   by step ([`setup`]).
//!
//! ```json
//! {
//!   "abiVersion": 1,
//!   "name": "github",
//!   "version": "1.4.0",
//!   "description": "CI runs, pull requests, …",
//!   "group": "software",
//!   "category": "developer-tools",
//!   "icon": "icon.svg",
//!   "inputs": [ … ],
//!   "events": [ … ]
//! }
//! ```
//!
//! Each hook keeps it true with one test:
//!
//! ```ignore
//! #[test]
//! fn hook_json_describes_this_hook() {
//!     hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
//! }
//! ```

use std::fmt;
use std::fs;
use std::path::Path;

use mesher_hook_sdk::{Manifest, png_icon, svg_icon};
use mesher_manifest::check_icon;
use mesher_manifest::taxonomy::Classification;
use serde_json::{Map, Value};

pub mod setup;

/// The file's name, in the hook's folder.
pub const HOOK_FILE: &str = "hook.json";

/// The most bytes an icon file may have.
pub const ICON_MAX_BYTES: u64 = 64 * 1024;

/// The keys `hook.json` adds to, or changes in, what the hook prints.
const CATALOG_KEYS: [&str; 4] = ["group", "category", "icon", "setup"];

/// Why a `hook.json` does not describe its hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch(String);

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Mismatch {}

fn mismatch(why: impl Into<String>) -> Mismatch {
    Mismatch(why.into())
}

/// Checks that `<dir>/hook.json` describes the hook whose manifest is
/// `manifest`: filed under a group and category from the table, its `icon`
/// a PNG or SVG file next to it that the hook embeds, and every other key
/// exactly what the hook prints.
///
/// # Errors
///
/// What is missing or different, addressed to the hook's author.
pub fn check(manifest: &Manifest, dir: &Path) -> Result<(), Mismatch> {
    let source = fs::read_to_string(dir.join(HOOK_FILE))
        .map_err(|err| mismatch(format!("{HOOK_FILE} cannot be read: {err}")))?;
    let Ok(Value::Object(mut file)) = serde_json::from_str(&source) else {
        return Err(mismatch(format!("{HOOK_FILE} must be a JSON object")));
    };
    let text = |file: &Map<String, Value>, key: &str| {
        file.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| mismatch(format!("{HOOK_FILE} needs \"{key}\", a string")))
    };
    let group = text(&file, "group")?;
    let category = text(&file, "category")?;
    Classification::parse(&group, &category)
        .map_err(|err| mismatch(format!("{HOOK_FILE}: {err}")))?;
    icon(manifest, dir, &text(&file, "icon")?)?;

    let mut printed: Map<String, Value> = serde_json::to_value(manifest)
        .ok()
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    if let Some(steps) = file.get("setup") {
        let inputs: Vec<setup::Input> = printed
            .get("inputs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|input| {
                Some(setup::Input {
                    name: input.get("name").and_then(Value::as_str)?,
                    secret: input.get("secret").and_then(Value::as_bool) == Some(true),
                })
            })
            .collect();
        let events: Vec<&str> = printed
            .get("events")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|event| event.get("name").and_then(Value::as_str))
            .collect();
        setup::check(steps, &inputs, &events)?;
    }
    let steps = file.get("setup").cloned();
    for key in CATALOG_KEYS {
        file.remove(key);
    }
    printed.remove("icon");
    if file == printed {
        return Ok(());
    }
    printed.insert("group".into(), group.into());
    printed.insert("category".into(), category.into());
    if let Some(steps) = steps {
        printed.insert("setup".into(), steps);
    }
    Err(mismatch(format!(
        "{HOOK_FILE} is not what the hook prints for `manifest` (with \"icon\" its file): it should hold\n{}",
        serde_json::to_string_pretty(&printed).unwrap_or_default()
    )))
}

/// How an icon file's bytes become a manifest's `data:` URI.
type Embed = fn(&[u8]) -> Option<String>;

/// Checks the `icon` path: a PNG or SVG file in the hook's folder, at most
/// [`ICON_MAX_BYTES`], that the hook embeds as its manifest's icon.
fn icon(manifest: &Manifest, dir: &Path, path: &str) -> Result<(), Mismatch> {
    let named = Path::new(path);
    let plain = named.components().count() == 1 && named.file_name().is_some();
    let (mime, embed): (&str, Embed) = match named.extension().and_then(|ext| ext.to_str()) {
        Some("svg") if plain => ("image/svg+xml", |bytes| {
            std::str::from_utf8(bytes).ok().map(svg_icon)
        }),
        Some("png") if plain => ("image/png", |bytes| Some(png_icon(bytes))),
        _ => {
            return Err(mismatch(format!(
                "{HOOK_FILE}: \"icon\" is the name of a .svg or .png file next to it, not {path:?}"
            )));
        }
    };
    let bytes = fs::read(dir.join(named)).map_err(|err| {
        mismatch(format!(
            "{HOOK_FILE}: its icon {path} cannot be read: {err}"
        ))
    })?;
    if bytes.len() as u64 > ICON_MAX_BYTES {
        return Err(mismatch(format!(
            "{HOOK_FILE}: its icon {path} has {} bytes, at most {ICON_MAX_BYTES} are allowed",
            bytes.len()
        )));
    }
    // The SDK's rules, which the catalog and the host hold it to too.
    check_icon(mime, &bytes).map_err(|err| {
        mismatch(format!(
            "{HOOK_FILE}: its icon {path} is not a safe icon: {err}"
        ))
    })?;
    if embed(&bytes).as_deref() == Some(manifest.icon.as_str()) {
        Ok(())
    } else {
        Err(mismatch(format!(
            "the hook does not embed {path} as its icon: use .icon(svg_icon(include_str!(\"../{path}\"))) (png_icon(include_bytes!(…)) for a PNG)"
        )))
    }
}

/// [`check`], as a test: panics with the reason.
///
/// # Panics
///
/// When `<dir>/hook.json` does not describe the hook.
pub fn assert_matches(manifest: &Manifest, dir: &str) {
    if let Err(err) = check(manifest, Path::new(dir)) {
        panic!("{err}");
    }
}

/// The `template` of each of `<dir>/hook.json`'s setup steps, in order: a
/// hook whose body is a template the person pastes (its `TEMPLATE`) tests
/// that its setup shows exactly that.
///
/// ```ignore
/// assert_eq!(hook_file::setup_templates(env!("CARGO_MANIFEST_DIR")), [TEMPLATE]);
/// ```
///
/// # Panics
///
/// When `<dir>/hook.json` cannot be read as JSON.
#[must_use]
pub fn setup_templates(dir: &str) -> Vec<String> {
    let path = Path::new(dir).join(HOOK_FILE);
    let file: Value = fs::read_to_string(&path)
        .ok()
        .and_then(|source| serde_json::from_str(&source).ok())
        .unwrap_or_else(|| panic!("{} is not JSON", path.display()));
    file.pointer("/setup/steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|step| step.get("template").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// The repository's index of hooks, at its root.
pub const INDEX_FILE: &str = "mesher-hooks.json";

/// The hooks of this repository a hooks catalog does not list: mesher.sh
/// builds them in, from its `hooks` submodule, so a catalog row would only
/// offer a name every mesher already holds. They keep a `hook.json` and
/// their releases (`generic-v<version>`), for uploads and other hosts.
pub const NOT_LISTED: [&str; 1] = ["generic"];

/// Checks that `<root>/mesher-hooks.json` lists the `hook.json` of every
/// hook under `<root>/hooks/` but those [`NOT_LISTED`], and nothing else,
/// in path order:
///
/// ```json
/// { "manifestVersion": 1, "hooks": [{ "manifest": "hooks/github/hook.json" }] }
/// ```
///
/// # Errors
///
/// What is missing or different, with the list the index should hold.
pub fn check_index(root: &Path) -> Result<(), Mismatch> {
    let mut expected: Vec<String> = fs::read_dir(root.join("hooks"))
        .map_err(|err| mismatch(format!("hooks/ cannot be read: {err}")))?
        .filter_map(Result::ok)
        .filter(|entry| entry.path().join(HOOK_FILE).is_file())
        .filter(|entry| !NOT_LISTED.contains(&&*entry.file_name().to_string_lossy()))
        .map(|entry| format!("hooks/{}/{HOOK_FILE}", entry.file_name().to_string_lossy()))
        .collect();
    expected.sort_unstable();
    let wanted = || {
        let lines: Vec<String> = expected
            .iter()
            .map(|path| format!("    {{ \"manifest\": \"{path}\" }}"))
            .collect();
        format!(
            "{{\n  \"manifestVersion\": 1,\n  \"hooks\": [\n{}\n  ]\n}}",
            lines.join(",\n")
        )
    };
    let source = fs::read_to_string(root.join(INDEX_FILE)).unwrap_or_default();
    let index: Value = serde_json::from_str(&source).unwrap_or_default();
    let listed: Option<Vec<&str>> =
        index
            .get("hooks")
            .and_then(Value::as_array)
            .and_then(|hooks| {
                hooks
                    .iter()
                    .map(|hook| hook.get("manifest").and_then(Value::as_str))
                    .collect()
            });
    let keys_ok = index.as_object().is_some_and(|index| {
        index.len() == 2 && index.get("manifestVersion") == Some(&Value::from(1))
    });
    if keys_ok && listed.is_some_and(|listed| listed == expected) {
        Ok(())
    } else {
        Err(mismatch(format!(
            "{INDEX_FILE} must list every hook's {HOOK_FILE} but those built into mesher.sh ({}), in path order, and nothing else:\n{}",
            NOT_LISTED.join(", "),
            wanted()
        )))
    }
}

#[cfg(test)]
mod tests;
