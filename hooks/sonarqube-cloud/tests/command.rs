// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The hook as a host runs it: a command answering on stdout.

use std::process::Command;

#[test]
fn answers_manifest_on_stdout() {
    let output = Command::new(env!("CARGO_BIN_EXE_sonarqube-cloud"))
        .args(["manifest"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let manifest: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(manifest["name"], "sonarqube-cloud");
}

#[test]
fn exits_2_on_an_unknown_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_sonarqube-cloud"))
        .args(["unknown"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}
