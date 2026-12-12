#!/usr/bin/env bash
set -euo pipefail
cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --workspace
python3 scripts/check-inventory.py
bash scripts/check-export.sh target/debug/acedia-evidence-verify target/debug/acedia
mkdir -p results/ui_snapshots
scenes=(dark light findings reports models profile assets approvals logs minimized taskform intentform)
for scene in "${scenes[@]}"; do
  "target/debug/acedia" ui --scene "$scene" --at 1 --snap "results/ui_snapshots/${scene}.png"
done
cargo build --locked --workspace --release
release_hashes="$(sha256sum target/release/acedia target/release/acedia-llm target/release/acedia-evidence-verify)"
bash scripts/check-export.sh target/release/acedia-evidence-verify target/release/acedia
mkdir -p target/verified-scenes
for scene in "${scenes[@]}"; do
  "target/release/acedia" ui --scene "$scene" --at 1 --snap "target/verified-scenes/${scene}.png"
  cmp "results/ui_snapshots/${scene}.png" "target/verified-scenes/${scene}.png"
done
"target/release/acedia" --at 1 --snap results/ui_snapshots/release-dark.png
cmp results/ui_snapshots/dark.png results/ui_snapshots/release-dark.png
sha256sum -c - <<< "$release_hashes"
printf '%s\n' "$release_hashes" > target/verified-release.sha256
printf '%s\n' 'verification complete: tests, static checks and matching offline ui snapshots'
