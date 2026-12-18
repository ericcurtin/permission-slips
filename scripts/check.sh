#!/bin/bash
# Formatting, lints and tests. Needs only a Rust toolchain: no docker, OpenShell, llmman or configuration file.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
