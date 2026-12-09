// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

use mesher_hook_sdk::{Input, Manifest, png_icon, svg_icon};
use serde_json::{Value, json};

use super::{HOOK_FILE, INDEX_FILE, assert_matches, check, check_index, setup_templates};

const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg"/>"#;

/// A folder of its own under the target directory, emptied.
fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/hook-file-tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn manifest() -> Manifest {
    Manifest::new("demo", "1.0.0")
        .description("Demo events.")
        .icon(svg_icon(SVG))
        .input(
            Input::string("webhookSecret", "Webhook secret")
                .secret()
                .required(),
        )
        .event("demo.happened", "Something happened.")
}

/// What `hook.json` should hold for [`manifest`].
fn file() -> Value {
    let mut file = serde_json::to_value(manifest()).unwrap();
    file["icon"] = json!("icon.svg");
    file["group"] = json!("software");
    file["category"] = json!("developer-tools");
    file
}

/// A hook folder holding `hook` as `hook.json` and the icon.
fn hook(name: &str, hook: &Value) -> PathBuf {
    let dir = folder(name);
    fs::write(dir.join(HOOK_FILE), hook.to_string()).unwrap();
    fs::write(dir.join("icon.svg"), SVG).unwrap();
    dir
}

fn reason(name: &str, value: &Value) -> String {
    check(&manifest(), &hook(name, value))
        .unwrap_err()
        .to_string()
}

#[test]
fn a_hook_file_matching_its_hook_passes() {
    assert_eq!(check(&manifest(), &hook("ok", &file())), Ok(()));
    assert_matches(&manifest(), hook("ok-assert", &file()).to_str().unwrap());

    let png = include_bytes!("test-icon.png");
    let dir = folder("png");
    let mut value = file();
    value["icon"] = json!("icon.png");
    fs::write(dir.join(HOOK_FILE), value.to_string()).unwrap();
    fs::write(dir.join("icon.png"), png).unwrap();
    assert_eq!(check(&manifest().icon(png_icon(png)), &dir), Ok(()));
}

#[test]
#[should_panic(expected = "hook.json needs \"group\"")]
fn assert_matches_panics_with_the_reason() {
    let mut value = file();
    value.as_object_mut().unwrap().remove("group");
    assert_matches(&manifest(), hook("panics", &value).to_str().unwrap());
}

#[test]
fn a_missing_or_broken_hook_file_is_named() {
    let err = check(&manifest(), &folder("missing"))
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("hook.json cannot be read: "), "{err}");
    let dir = folder("array");
    fs::write(dir.join(HOOK_FILE), "[]").unwrap();
    assert_eq!(
        check(&manifest(), &dir).unwrap_err().to_string(),
        "hook.json must be a JSON object"
    );
}

#[test]
fn a_hook_is_filed_under_a_group_and_category() {
    let mut value = file();
    value["category"] = json!(1);
    assert_eq!(
        reason("no-category", &value),
        "hook.json needs \"category\", a string"
    );
    value["category"] = json!("email");
    let err = reason("bad-category", &value);
    assert!(
        err.starts_with("hook.json: \"email\" is not a category of software"),
        "{err}"
    );
    value["group"] = json!("nope");
    assert!(reason("bad-group", &value).starts_with("hook.json: \"nope\" is not a group"));
}

#[test]
fn the_icon_is_a_file_next_to_it_that_the_hook_embeds() {
    let mut value = file();
    for path in ["icon.gif", "../icon.svg", "art/icon.svg", "icon", ""] {
        value["icon"] = json!(path);
        assert_eq!(
            reason("bad-path", &value),
            format!(
                "hook.json: \"icon\" is the name of a .svg or .png file next to it, not {path:?}"
            )
        );
    }
    value["icon"] = json!("other.svg");
    assert!(
        reason("no-file", &value).starts_with("hook.json: its icon other.svg cannot be read: ")
    );

    let dir = hook("big", &file());
    fs::write(dir.join("icon.svg"), vec![b' '; 64 * 1024 + 1]).unwrap();
    assert_eq!(
        check(&manifest(), &dir).unwrap_err().to_string(),
        "hook.json: its icon icon.svg has 65537 bytes, at most 65536 are allowed"
    );

    let dir = hook("other-icon", &file());
    fs::write(
        dir.join("icon.svg"),
        r#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>"#,
    )
    .unwrap();
    let err = check(&manifest(), &dir).unwrap_err().to_string();
    assert!(
        err.starts_with("the hook does not embed icon.svg as its icon"),
        "{err}"
    );
}

#[test]
fn the_icon_file_is_a_safe_icon() {
    let dir = hook("unsafe", &file());
    for bytes in [
        &br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#[..],
        &[0xff, 0xfe][..],
    ] {
        fs::write(dir.join("icon.svg"), bytes).unwrap();
        let err = check(&manifest(), &dir).unwrap_err().to_string();
        assert!(
            err.starts_with("hook.json: its icon icon.svg is not a safe icon: "),
            "{err}"
        );
    }
    let dir = folder("unsafe-png");
    let mut value = file();
    value["icon"] = json!("icon.png");
    fs::write(dir.join(HOOK_FILE), value.to_string()).unwrap();
    fs::write(dir.join("icon.png"), [0x89, b'P', b'N', b'G']).unwrap();
    let err = check(&manifest(), &dir).unwrap_err().to_string();
    assert!(
        err.starts_with("hook.json: its icon icon.png is not a safe icon: "),
        "{err}"
    );
}

#[test]
fn every_other_key_is_what_the_hook_prints() {
    let mut value = file();
    value["version"] = json!("2.0.0");
    let err = reason("version", &value);
    assert!(
        err.starts_with("hook.json is not what the hook prints for `manifest`"),
        "{err}"
    );
    assert!(err.contains("\"version\": \"1.0.0\""), "{err}");
    assert!(err.contains("\"group\": \"software\""), "{err}");
    let mut value = file();
    value["extra"] = json!(true);
    assert!(reason("extra", &value).starts_with("hook.json is not what the hook prints"));
}

/// Every hook in this repository has a `hook.json` its tests check.
#[test]
fn every_hook_has_a_checked_hook_file() {
    let hooks = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../hooks");
    let mut seen = 0;
    for entry in fs::read_dir(&hooks).unwrap() {
        let dir = entry.unwrap().path();
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            dir.join(HOOK_FILE).is_file(),
            "hooks/{name} has no {HOOK_FILE}"
        );
        let tests = fs::read_to_string(dir.join("src/tests.rs")).unwrap_or_default();
        assert!(
            tests.contains("hook_file::assert_matches"),
            "hooks/{name}/src/tests.rs must call hook_file::assert_matches(&manifest(), env!(\"CARGO_MANIFEST_DIR\"))"
        );
        seen += 1;
    }
    assert!(seen > 0);
}

#[test]
fn the_repository_index_lists_every_hook() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if let Err(err) = check_index(&root) {
        panic!("{err}");
    }
}

#[test]
fn an_index_that_misses_or_adds_a_hook_says_what_it_should_hold() {
    let root = folder("index");
    let err = check_index(&root).unwrap_err().to_string();
    assert!(err.starts_with("hooks/ cannot be read: "), "{err}");
    for name in ["b", "a"] {
        fs::create_dir_all(root.join("hooks").join(name)).unwrap();
        fs::write(root.join("hooks").join(name).join(HOOK_FILE), "{}").unwrap();
    }
    fs::create_dir_all(root.join("hooks/not-a-hook")).unwrap();
    // Built into mesher.sh: never in the index.
    fs::create_dir_all(root.join("hooks/generic")).unwrap();
    fs::write(root.join("hooks/generic").join(HOOK_FILE), "{}").unwrap();
    let wanted = "mesher-hooks.json must list every hook's hook.json but those built into mesher.sh (generic), in path order, and nothing else:\n{\n  \"manifestVersion\": 1,\n  \"hooks\": [\n    { \"manifest\": \"hooks/a/hook.json\" },\n    { \"manifest\": \"hooks/b/hook.json\" }\n  ]\n}";
    let index = |hooks: Value| json!({ "manifestVersion": 1, "hooks": hooks });
    let a = json!({ "manifest": "hooks/a/hook.json" });
    let b = json!({ "manifest": "hooks/b/hook.json" });
    for bad in [
        index(json!([a])),
        index(json!([b, a])),
        index(json!([a, b, { "manifest": "hooks/c/hook.json" }])),
        index(json!([a, b, { "manifest": "hooks/generic/hook.json" }])),
        index(json!([a, { "manifest": "hooks/generic/hook.json" }, b])),
        index(json!([a, { "file": "hooks/b/hook.json" }])),
        index(json!("hooks")),
        json!({ "manifestVersion": 2, "hooks": [a, b] }),
        json!({ "manifestVersion": 1, "hooks": [a, b], "extra": true }),
        json!([a, b]),
    ] {
        fs::write(root.join(INDEX_FILE), bad.to_string()).unwrap();
        assert_eq!(check_index(&root).unwrap_err().to_string(), wanted, "{bad}");
    }
    fs::write(root.join(INDEX_FILE), index(json!([a, b])).to_string()).unwrap();
    assert_eq!(check_index(&root), Ok(()));
}

/// A `setup` that passes every rule, for the [`manifest`]'s input.
fn setup() -> Value {
    json!({
        "vendor": "Demo",
        "docs": "https://demo.example/docs/webhooks",
        "steps": [
            { "text": "Open **Settings › Webhooks**." },
            { "text": "Paste the hook URL.", "copy": "{{url}}" },
            { "text": "Tick these.", "events": ["demo.happened"] },
            { "text": "Paste the secret Demo shows.", "input": "webhookSecret" },
            { "text": "Use this payload.", "template": "{\"id\": \"$ID\"}", "language": "json" },
        ],
    })
}

#[test]
fn a_setup_is_not_what_the_hook_prints() {
    let mut value = file();
    value["setup"] = setup();
    assert_eq!(check(&manifest(), &hook("setup", &value)), Ok(()));
}

/// `setup` with the value at `pointer` set to `value`, or removed when it
/// is null.
fn changed_setup(pointer: &str, value: Value) -> Value {
    let mut setup = setup();
    if pointer.is_empty() {
        return value;
    }
    if value.is_null() {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        setup
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
    } else if let Some(at) = setup.pointer_mut(pointer) {
        *at = value;
    } else {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        setup.pointer_mut(parent).unwrap()[key] = value;
    }
    setup
}

#[test]
fn a_setup_breaking_a_rule_says_which() {
    let steps = json!(vec![json!({ "text": "x" }); 13]);
    let cases = [
        ("", json!([]), "must be an object"),
        ("/extra", json!(1), "holds no \"extra\""),
        ("/vendor", json!(""), "\"vendor\" is 1 to 64 bytes"),
        (
            "/vendor",
            json!("x".repeat(65)),
            "\"vendor\" is 1 to 64 bytes",
        ),
        (
            "/docs",
            json!("http://demo.example"),
            "\"docs\" is the https URL of the vendor's documentation",
        ),
        (
            "/docs",
            json!("https://demo .example"),
            "\"docs\" is the https URL of the vendor's documentation",
        ),
        ("/steps", json!([]), "\"steps\" lists 1 to 12 steps"),
        ("/steps", steps, "\"steps\" lists 1 to 12 steps"),
        ("/steps/0", json!("x"), "step 1: must be an object"),
        ("/steps/0/at", json!(1), "step 1: holds no \"at\""),
        (
            "/steps/0/text",
            json!(" "),
            "step 1: \"text\" is 1 to 512 bytes",
        ),
        (
            "/steps/1/copy",
            json!(""),
            "step 2: \"copy\" is 1 to 512 bytes",
        ),
        (
            "/steps/2/events",
            json!([""]),
            "step 3: \"events\" lists 1 to 64 of the vendor's event names, each a name or {\"name\", \"sends\"}",
        ),
        (
            "/steps/2/events",
            json!([]),
            "step 3: \"events\" lists 1 to 64 of the vendor's event names, each a name or {\"name\", \"sends\"}",
        ),
        (
            "/steps/3/input",
            json!("token"),
            "step 4: \"input\" \"token\" is not an input the hook declares",
        ),
        (
            "/steps/4/template",
            json!("x".repeat(4097)),
            "step 5: \"template\" is 1 to 4096 bytes",
        ),
        (
            "/steps/4/language",
            json!("JSON"),
            "step 5: \"language\" names the template's language, such as \"json\"",
        ),
        (
            "/steps/4/language",
            Value::Null,
            "step 5: \"template\" and \"language\" go together",
        ),
        (
            "/steps/4/template",
            Value::Null,
            "step 5: \"template\" and \"language\" go together",
        ),
    ];
    for (i, (pointer, value, wanted)) in cases.into_iter().enumerate() {
        let mut file = file();
        file["setup"] = changed_setup(pointer, value);
        assert_eq!(
            reason(&format!("setup-{i}"), &file),
            format!("hook.json: setup: {wanted}"),
            "{pointer}"
        );
    }
}

#[test]
fn a_setup_showing_html_links_or_a_secret_says_which() {
    let cases = [
        (
            "/steps/0/text",
            json!("Open <b>Settings</b>."),
            "step 1: \"text\" is markdown with bold and code only: no \"<\" or \"[\"",
        ),
        (
            "/steps/0/text",
            json!("Open [Settings](javascript:alert(1))."),
            "step 1: \"text\" is markdown with bold and code only: no \"<\" or \"[\"",
        ),
        (
            "/steps/1/copy",
            json!("{{input.token}}"),
            "step 2: \"copy\" fills in {{input.token}}, not an input the hook declares",
        ),
        (
            "/steps/1/copy",
            json!("{{url}}&secret={{input.webhookSecret}}"),
            "step 2: \"copy\" fills in {{input.webhookSecret}}, a secret, which no step shows",
        ),
        (
            "/steps/4/template",
            json!("{\"site\": \"{{input.webhookSecret\"}"),
            "step 5: \"template\" opens {{input. and never closes it",
        ),
    ];
    for (i, (pointer, value, wanted)) in cases.into_iter().enumerate() {
        let mut file = file();
        file["setup"] = changed_setup(pointer, value);
        assert_eq!(
            reason(&format!("setup-shows-{i}"), &file),
            format!("hook.json: setup: {wanted}"),
            "{pointer}"
        );
    }
}

#[test]
fn a_setup_fills_in_only_inputs_it_may_show() {
    let manifest = manifest().input(Input::string("site", "Site"));
    let mut value = serde_json::to_value(&manifest).unwrap();
    value["icon"] = json!("icon.svg");
    value["group"] = json!("software");
    value["category"] = json!("developer-tools");
    value["setup"] = setup();
    value["setup"]["steps"][1]["copy"] = json!("{{url}}&site={{input.site}}");
    // A vendor's own template syntax is the vendor's: it is copied as is.
    value["setup"]["steps"][4]["template"] = json!(
        "{\"type\": \"{{{ALERT_TYPE}}}\", \"id\": {{ toJson .ID }}, \"site\": \"{{input.site}}\"}"
    );
    assert_eq!(check(&manifest, &hook("setup-fills", &value)), Ok(()));
}

#[test]
fn a_mismatch_keeps_setup_in_what_the_file_should_hold() {
    let mut value = file();
    value["setup"] = setup();
    value["version"] = json!("2.0.0");
    let why = reason("setup-kept", &value);
    let (_, wanted) = why.split_once("it should hold\n").unwrap();
    let wanted: Value = serde_json::from_str(wanted).unwrap();
    assert_eq!(wanted["setup"], setup());
    assert_eq!(wanted["version"], json!("1.0.0"));
}

#[test]
fn setup_templates_are_the_bodies_to_paste() {
    let mut value = file();
    value["setup"] = setup();
    let dir = hook("setup-templates", &value);
    assert_eq!(
        setup_templates(dir.to_str().unwrap()),
        ["{\"id\": \"$ID\"}"]
    );
    let dir = hook("setup-templates-none", &file());
    assert_eq!(setup_templates(dir.to_str().unwrap()), [] as [String; 0]);
}

#[test]
#[should_panic(expected = "hook.json is not JSON")]
fn setup_templates_panic_on_a_file_that_is_not_json() {
    let dir = folder("setup-templates-bad");
    fs::write(dir.join(HOOK_FILE), "{").unwrap();
    let _ = setup_templates(dir.to_str().unwrap());
}

/// [`manifest`] with a second event, and the `hook.json` it should have,
/// with `setup` set to `setup`.
fn two_events(setup: Value) -> (Manifest, Value) {
    let manifest = manifest().event("demo.ended", "Something ended.");
    let mut value = serde_json::to_value(&manifest).unwrap();
    value["icon"] = json!("icon.svg");
    value["group"] = json!("software");
    value["category"] = json!("developer-tools");
    value["setup"] = setup;
    (manifest, value)
}

/// [`setup`] whose box list is `boxes`, with `sendsUnticked` when given.
fn boxes(boxes: Value, unticked: Option<Value>) -> Value {
    let mut setup = setup();
    setup["steps"][2]["events"] = boxes;
    if let Some(unticked) = unticked {
        setup["sendsUnticked"] = unticked;
    }
    setup
}

#[test]
fn a_box_may_say_which_events_it_sends() {
    let cases = [
        // Every event sent by a box, beside a box that says nothing.
        boxes(
            json!([
                { "name": "Demos", "sends": ["demo.happened", "demo.ended"] },
                "Other demos",
            ]),
            None,
        ),
        // Two boxes send the same event; the other comes with none ticked.
        boxes(
            json!([
                { "name": "Demos", "sends": ["demo.happened"] },
                { "name": "All demos", "sends": ["demo.happened"] },
            ]),
            Some(json!(["demo.ended"])),
        ),
        // Only names: what the boxes send is not said, so nothing is held.
        boxes(json!(["Demos"]), None),
    ];
    for (i, setup) in cases.into_iter().enumerate() {
        let (manifest, value) = two_events(setup);
        assert_eq!(
            check(&manifest, &hook(&format!("setup-sends-{i}"), &value)),
            Ok(()),
            "{i}"
        );
    }
}

#[test]
fn what_a_box_sends_breaking_a_rule_says_which() {
    let both = json!({ "name": "Demos", "sends": ["demo.happened", "demo.ended"] });
    let cases = [
        (
            boxes(
                json!([{ "name": "Demos", "sends": ["demo.happened"], "at": 1 }]),
                None,
            ),
            "step 3: a box holds no \"at\"",
        ),
        (
            boxes(json!([{ "sends": ["demo.happened"] }]), None),
            "step 3: \"events\" lists 1 to 64 of the vendor's event names, each a name or {\"name\", \"sends\"}",
        ),
        (
            boxes(json!([1]), None),
            "step 3: \"events\" lists 1 to 64 of the vendor's event names, each a name or {\"name\", \"sends\"}",
        ),
        (
            boxes(
                json!(["Demos", { "name": "Demos", "sends": ["demo.happened"] }]),
                None,
            ),
            "step 3: \"events\" names the box \"Demos\" twice",
        ),
        (
            boxes(json!([{ "name": "Demos" }]), None),
            "step 3: the box \"Demos\": \"sends\" lists 1 to 64 of the hook's events",
        ),
        (
            boxes(json!([{ "name": "Demos", "sends": [] }]), None),
            "step 3: the box \"Demos\": \"sends\" lists 1 to 64 of the hook's events",
        ),
        (
            boxes(
                json!([{ "name": "Demos", "sends": vec!["demo.happened"; 65] }]),
                None,
            ),
            "step 3: the box \"Demos\": \"sends\" lists 1 to 64 of the hook's events",
        ),
        (
            boxes(json!([{ "name": "Demos", "sends": ["demo.gone"] }]), None),
            "step 3: the box \"Demos\": \"sends\" names \"demo.gone\", not one of the hook's events",
        ),
        (
            boxes(json!([{ "name": "Demos", "sends": [7] }]), None),
            "step 3: the box \"Demos\": \"sends\" names 7, not one of the hook's events",
        ),
        (
            boxes(
                json!([{ "name": "Demos", "sends": ["demo.ended", "demo.ended"] }]),
                None,
            ),
            "step 3: the box \"Demos\": \"sends\" names \"demo.ended\" twice",
        ),
        (
            boxes(json!([both]), Some(json!("demo.ended"))),
            "\"sendsUnticked\" lists 1 to 64 of the hook's events",
        ),
        (
            boxes(json!([both]), Some(json!(["demo.gone"]))),
            "\"sendsUnticked\" names \"demo.gone\", not one of the hook's events",
        ),
        (
            boxes(json!([both]), Some(json!(["demo.ended"]))),
            "\"sendsUnticked\" names \"demo.ended\", which the box \"Demos\" sends",
        ),
        (
            boxes(
                json!([{ "name": "Demos", "sends": ["demo.happened"] }, "Ends"]),
                None,
            ),
            "no box sends the event \"demo.ended\": name it in a box's \"sends\", or in \"sendsUnticked\" if the vendor sends it with none ticked",
        ),
        (
            boxes(json!(["Demos"]), Some(json!(["demo.ended"]))),
            "no box sends the event \"demo.happened\": name it in a box's \"sends\", or in \"sendsUnticked\" if the vendor sends it with none ticked",
        ),
    ];
    for (i, (setup, wanted)) in cases.into_iter().enumerate() {
        let (manifest, value) = two_events(setup);
        assert_eq!(
            check(&manifest, &hook(&format!("setup-sends-bad-{i}"), &value))
                .unwrap_err()
                .to_string(),
            format!("hook.json: setup: {wanted}"),
            "{i}"
        );
    }
}
