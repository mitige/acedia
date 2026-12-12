#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
bash scripts/verify.sh
# Use the exact executables that passed the gate; never build between checks and installation.
runtime_libs="$(nix --offline develop --command bash -c 'printf "%s" "${LD_LIBRARY_PATH:-}"')"
test -n "$runtime_libs"
sha256sum -c target/verified-release.sha256
bindir="${HOME:?}/.local/bin"
libexec="${HOME:?}/.local/libexec/acedia"
install -d "$bindir" "$libexec" "${HOME}/.local/share/applications" "${HOME}/.local/share/icons/hicolor/scalable/apps"
verifier="$bindir/acedia-evidence-verify"
test ! -L "$verifier"
if [[ -e "$verifier" ]]; then
  [[ -f "$verifier" && -O "$verifier" && "$(stat -c %h -- "$verifier")" == 1 ]]
fi
test -x target/release/acedia-evidence-verify
test -x target/release/acedia-llm
install -m 0755 target/release/acedia-evidence-verify "$verifier"
install -m 0755 target/release/acedia-llm "$bindir/acedia-llm"
test -x target/release/acedia
install -m 0755 target/release/acedia "$libexec/acedia-bin"
printf 'export LD_LIBRARY_PATH=%q${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\n' "/run/opengl-driver/lib:${runtime_libs}" > "$libexec/graphics-env.sh"
install -m 0744 scripts/acedia-launcher.sh "$bindir/acedia"
install -m 0644 assets/acedia.desktop "${HOME}/.local/share/applications/acedia.desktop"
install -m 0644 assets/icons/acedia.svg "${HOME}/.local/share/icons/hicolor/scalable/apps/acedia.svg"
sha256sum -c target/verified-release.sha256
cmp target/release/acedia-llm "$bindir/acedia-llm"
cmp target/release/acedia-evidence-verify "$verifier"
cmp target/release/acedia "$libexec/acedia-bin"
bash scripts/check-export.sh "$verifier" "$bindir/acedia"

# Installation checks must never open or migrate an operator's workspace.
fixture="$(mktemp -d "$root/target/install-check.XXXXXXXX")"
cleanup() {
  if [[ "$fixture" == "$root"/target/install-check.???????? && "$(realpath -e -- "$fixture")" == "$fixture" ]]; then
    rm -rf -- "${fixture:?}"
  fi
}
trap cleanup EXIT
export ACEDIA_HOME="$fixture/home" ACEDIA_LLM_CONFIG="$fixture/profiles.json" ACEDIA_UI_LAYOUT="$fixture/layout.json"
"$bindir/acedia-llm" --config "$ACEDIA_LLM_CONFIG" list
"$bindir/acedia" --home "$ACEDIA_HOME" task list
"$bindir/acedia" --home "$ACEDIA_HOME" evidence check
"$bindir/acedia" --at 1 --snap results/ui_snapshots/installed-dark.png
cmp results/ui_snapshots/release-dark.png results/ui_snapshots/installed-dark.png
sha256sum -c target/verified-release.sha256
cmp target/release/acedia "$libexec/acedia-bin"
cmp target/release/acedia-llm "$bindir/acedia-llm"
cmp target/release/acedia-evidence-verify "$verifier"
sha256sum target/release/acedia target/release/acedia-llm target/release/acedia-evidence-verify \
  "$libexec/acedia-bin" "$bindir/acedia-llm" "$verifier" > results/installation-hashes.txt
sha256sum -c results/installation-hashes.txt
printf '%s\n' "installed $bindir/acedia, $bindir/acedia-llm and $verifier"
