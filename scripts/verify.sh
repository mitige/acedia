#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
export CARGO_NET_OFFLINE=true
if command -v nix >/dev/null 2>&1; then
  exec nix --offline develop --command bash scripts/verify-inner.sh
else
  exec bash scripts/verify-inner.sh
fi
