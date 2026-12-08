#!/usr/bin/env bash
# Copyright 2026 Contextual, Inc. https://mesher.sh
# This notice may not be modified or removed.
# SPDX-License-Identifier: Apache-2.0

# The hooks a release run publishes: one line `<name> <version>` for each
# hook whose tag `<name>-v<version>` (the version in its hook.json, which
# its tests keep equal to its Cargo.toml) is not on the remote yet.
#
#   scripts/release-plan.sh [remote]     (default: origin)
set -euo pipefail
cd "$(dirname "$0")/.."

tags=$(git ls-remote --tags --refs "${1:-origin}" | sed 's#.*refs/tags/##')
for file in hooks/*/hook.json; do
  name=$(basename "$(dirname "$file")")
  version=$(jq -r ".version // empty" "$file")
  if [ -z "$version" ]; then
    echo "$file has no \"version\"" >&2
    exit 1
  fi
  grep -qxF "$name-v$version" <<<"$tags" || echo "$name $version"
done
