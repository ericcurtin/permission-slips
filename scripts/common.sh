#!/bin/bash
# Shared setup for the up, demo and down scripts. Thin wrappers only: the logic is in the pslips binary.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# /usr/bin first: the packaged openshell, openshell-gateway and llmman, not older copies in ~/.local/bin.
export PATH="/usr/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH"
export PSLIPS_CONFIG="${PSLIPS_CONFIG:-$here/pslips.toml}"
target="${CARGO_TARGET_DIR:-$here/target}"
if [ ! -f "$PSLIPS_CONFIG" ]; then
  echo "missing $PSLIPS_CONFIG: copy config/pslips.example.toml to pslips.toml and edit the paths" >&2
  exit 1
fi
cargo build --release --manifest-path "$here/Cargo.toml" >&2
pslips="$target/release/pslips"
