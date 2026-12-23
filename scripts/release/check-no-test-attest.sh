#!/usr/bin/env bash
# Fails if a built saiife binary trusts the test attestation root or the
# test iPhone App ID: a build with the `test-attest` feature, which must
# never ship. Usage: check-no-test-attest.sh <binary>...
set -euo pipefail

markers=(
  "saiife-test-attest-root-never-in-a-release"
  "TEST000001.com.saiife.app"
)

[ "$#" -ge 1 ] || { echo "usage: $0 <binary>..." >&2; exit 2; }
status=0
for bin in "$@"; do
  [ -f "$bin" ] || { echo "::error::$bin: no such file"; exit 2; }
  for m in "${markers[@]}"; do
    if LC_ALL=C grep -a -F -q -- "$m" "$bin"; then
      echo "::error::$bin contains '$m': a test-attest build must never be released"
      status=1
    fi
  done
done
[ "$status" -eq 0 ] && echo "ok, no test attestation trust in: $*"
exit "$status"
