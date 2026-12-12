#!/usr/bin/env bash
# Exercise the exact pair of standalone and desktop binaries being verified.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
fixtures="$root/crates/acedia-evidence-verify/tests/fixtures"
pin=5b4c4cde59aa4d98812ebc2f7d4f085f2661b2319b610313b92968af97794001
standalone="${1:?missing verifier}"
desktop="${2:?missing desktop}"
scratch="$(mktemp -d "$root/target/verify-export.XXXXXXXX")"
export ACEDIA_HOME="$scratch/home" ACEDIA_LLM_CONFIG="$scratch/pool" ACEDIA_UI_LAYOUT="$scratch/layout"

check() {
  local name="$1" expected="$2" result="$3" code=0 text other
  shift 3
  text="$("$standalone" --json "$@" "$fixtures/$name.zip")" || code=$?
  test "$code" -eq "$expected"
  [[ "$text" == *"\"outcome\": \"$result\""* ]]
  code=0
  other="$("$desktop" evidence verify --json "$@" "$fixtures/$name.zip")" || code=$?
  test "$code" -eq "$expected"
  test "$other" = "$text"
}

check synthetic 0 pass --sha256 "$pin" --require-bindings
check altered 1 fail
check reworded 0 pass
check reworded 1 fail --sha256 "$pin"
check report 0 no-bound-traffic
check report 3 no-bound-traffic --require-bindings
check future 0 pass
# A successful run must have left the entire temporary home empty.
[[ "$scratch" == "$root"/target/verify-export.???????? && "$(realpath -e -- "$scratch")" == "$scratch" ]]
rmdir -- "${scratch:?}"
printf '%s\n' 'offline archive reports and exit codes match'
