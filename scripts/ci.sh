#!/usr/bin/env bash
# Copyright 2026 Contextual, Inc. https://mesher.sh
# This notice may not be modified or removed.
# SPDX-License-Identifier: Apache-2.0

# The checks a change must pass, and the build of the hooks.
# .github/workflows/ci.yml, license-review.yml (deny) and release.yml run the
# same jobs.
#
#   scripts/ci.sh                every check (notice fmt clippy test coverage deny)
#   scripts/ci.sh fmt clippy     only those
#   scripts/ci.sh build          every hook as dist/<name>.wasm
set -euo pipefail
cd "$(dirname "$0")/.."

job_notice() {
  local mark='SPDX-License-Identifier: Apache-2.0' missing
  missing=$(git ls-files -co --exclude-standard -- '*.rs' '*.sh' '*.yml' |
    while read -r file; do head -n 5 "$file" | grep -q "$mark" || echo "$file"; done)
  if [ -n "$missing" ]; then
    printf 'missing the licence notice:\n%s\n' "$missing" >&2
    return 1
  fi
}

job_fmt() {
  cargo fmt --all --check
}

job_clippy() {
  cargo clippy --locked --workspace --all-targets -- -D warnings
  cargo clippy --locked --workspace --target wasm32-wasip1 -- -D warnings
}

job_test() {
  cargo test --locked --workspace
}

job_deny() {
  cargo deny --locked check
}

# Every line of every hook is run by its tests.
job_coverage() {
  cargo llvm-cov --locked --workspace --fail-under-lines 100 --show-missing-lines
}

# Each hook as the command a host runs: dist/<name>.wasm.
job_build() {
  cargo build --locked --release --workspace --target wasm32-wasip1
  rm -rf dist && mkdir dist
  local hook
  for hook in hooks/*/; do
    hook=$(basename "$hook")
    cp "target/wasm32-wasip1/release/$hook.wasm" "dist/$hook.wasm"
  done
  ls -l dist
}

jobs=("$@")
[ ${#jobs[@]} -gt 0 ] || jobs=(notice fmt clippy test coverage deny)
for job in "${jobs[@]}"; do
  case "$job" in
  notice | fmt | clippy | test | coverage | deny | build)
    echo "== $job"
    "job_$job"
    ;;
  *)
    echo "unknown job: $job (notice fmt clippy test coverage deny build)" >&2
    exit 2
    ;;
  esac
done
