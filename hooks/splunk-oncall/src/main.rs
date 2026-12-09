// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Splunk On-Call hook, as the command a host runs.

fn main() {
    std::process::exit(mesher_hook_sdk::run(
        &mesher_hook_splunk_oncall::manifest(),
        mesher_hook_splunk_oncall::handle,
    ));
}
