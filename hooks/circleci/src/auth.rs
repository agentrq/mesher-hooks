// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The `circleci-signature` check
//! (<https://circleci.com/docs/guides/integration/outbound-webhooks/#validate-outbound-webhooks>):
//! a comma-separated list of versioned signatures, `v1=<hex>,v2=...`. The
//! docs say to check only the latest version, to prevent downgrade attacks;
//! `v1`, the HMAC-SHA256 of the body under the webhook's secret token, is
//! the latest and only one. As the docs' Python example reads the list, the
//! last `v1` wins.

use mesher_hook_sdk::{Request, valid_hmac_sha256};

/// Whether `request` is signed with `secret`; the reason it is refused if
/// not.
pub(crate) fn check(secret: &str, request: &Request) -> Result<(), &'static str> {
    let Some(header) = request.header("circleci-signature") else {
        return Err(
            "no circleci-signature header: give the CircleCI webhook a Secret token, the hook's secret",
        );
    };
    let Some(v1) = header
        .split(',')
        .filter_map(|pair| pair.split_once('='))
        .filter(|(version, _)| version.trim() == "v1")
        .map(|(_, signature)| signature.trim())
        .next_back()
    else {
        return Err("circleci-signature has no v1 signature");
    };
    if valid_hmac_sha256(secret.as_bytes(), &request.body, v1) {
        Ok(())
    } else {
        Err("circleci-signature does not match the secret")
    }
}
