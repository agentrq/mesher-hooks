// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The hook as a host runs it: a command answering on stdout.

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn answers_manifest_on_stdout() {
    let output = Command::new(env!("CARGO_BIN_EXE_jira"))
        .args(["manifest"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let manifest: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(manifest["name"], "jira");
}

#[test]
fn handles_a_request_on_stdin() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_jira"))
        .args(["handle"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = serde_json::json!({
        "abiVersion": 1,
        "registrationId": "r1",
        "request": {"method": "POST", "path": "/", "headers": {}, "body": ""},
        "inputs": {"webhookSecret": "s"},
    });
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(answer["accept"], false);
}

// Another command is not understood: the hook exits 2, as Go's does.
#[test]
fn refuses_another_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_jira"))
        .args(["-test.run=^TestMainRunsTheHook$"])
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}
