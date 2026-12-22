#!/usr/bin/env bash
# Offline test for refresh-attestation-status.sh: the new snapshot is the
# union of the old one and the status list (a serial Google drops stays
# revoked and is named), --check flags only a list with new serials, and a
# malformed list or snapshot fails without touching the snapshot.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$here/refresh-attestation-status.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
snap="$work/snapshot.txt"

fail=0
check() { echo "FAIL: $*" >&2; fail=1; }

# status <file> <serial>...: a status list naming each serial as REVOKED
# (with a reason, as Google's list carries). "serial=STATUS" sets the status.
status() {
  local f="$1"; shift
  python3 -I - "$f" "$@" <<'PY'
import json, sys
e = {}
for a in sys.argv[2:]:
    k, _, st = a.partition("=")
    e[k] = {"status": st or "REVOKED", "reason": "KEY_COMPROMISE"}
json.dump({"entries": e}, open(sys.argv[1], "w"))
PY
}
# run [args]: the script on $work/status.json and $snap; rc, out, err set.
run() {
  rc=0
  out="$(SAIIFE_ATTEST_STATUS_FILE="$work/status.json" SAIIFE_ATTEST_SNAPSHOT="$snap" \
    bash "$script" "$@" 2>"$work/err")" || rc=$?
  err="$(cat "$work/err")"
}
body() { grep -v '^#' "$snap"; }

base=()
for i in $(seq 1 120); do base+=("$(printf '%x' $((0x1000 + i)))"); done

# 1. No snapshot yet: written from the list, normalized, dated, no note.
status "$work/status.json" "${base[@]}" "00ABCDEF"
run
[ "$rc" -eq 0 ] || check "fresh: exit $rc: $err"
[ "$(body | wc -l)" -eq 121 ] || check "fresh: $(body | wc -l) serials, want 121"
body | grep -qx abcdef || check "fresh: 00ABCDEF not normalized to abcdef"
grep -q "^# fetched $(date -u +%Y-%m-%d) " "$snap" || check "fresh: no fetched line"
[ -z "$err" ] || check "fresh: unexpected stderr: $err"

# 2. Google drops two serials and adds one: all old serials stay, the new
#    one is added, the dropped ones are named.
cp "$snap" "$work/before"
status "$work/status.json" "${base[@]:2}" "abcdef" "beef=SUSPENDED"
run --check
[ "$rc" -eq 1 ] || check "added: --check exit $rc, want 1"
cmp -s "$snap" "$work/before" || check "added: --check changed the snapshot"
run
[ "$rc" -eq 0 ] || check "union: exit $rc: $err"
[ "$(body | wc -l)" -eq 122 ] || check "union: $(body | wc -l) serials, want 122"
missing="$(comm -23 <(grep -v '^#' "$work/before" | sort) <(body | sort))"
[ -z "$missing" ] || check "union: serials removed: $missing"
body | grep -qx beef || check "union: SUSPENDED beef not added"
grep -q "2 serial(s) no longer in Google's list, kept as revoked" <<<"$err" \
  || check "union: no note on dropped serials: $err"
grep -qx "  ${base[0]}" <<<"$err" && grep -qx "  ${base[1]}" <<<"$err" \
  || check "union: note does not name the dropped serials: $err"
[ "$(body | sort)" = "$(body)" ] || check "union: snapshot not sorted"

# 3. Dropped serials alone do not make the snapshot stale.
cp "$snap" "$work/before"
run --check
[ "$rc" -eq 0 ] || check "dropped only: --check exit $rc, want 0: $err"
grep -q "is current (122 serials)" <<<"$out" || check "dropped only: $out"
cmp -s "$snap" "$work/before" || check "dropped only: --check changed the snapshot"

# 4. Malformed input fails and leaves the snapshot alone.
status "$work/status.json" "${base[@]}" "abc=VALID"
run
[ "$rc" -ne 0 ] || check "bad status: exit 0"
status "$work/status.json" "${base[@]}" "xyz"
run
[ "$rc" -ne 0 ] || check "bad serial: exit 0"
status "$work/status.json" "${base[@]:0:50}"
run
[ "$rc" -ne 0 ] || check "short list: exit 0"
cmp -s "$snap" "$work/before" || check "malformed list changed the snapshot"
status "$work/status.json" "${base[@]}"
echo "0bad" >> "$snap"
cp "$snap" "$work/before"
run
[ "$rc" -ne 0 ] || check "bad old snapshot line: exit 0"
cmp -s "$snap" "$work/before" || check "bad old snapshot changed itself"

if [ "$fail" -ne 0 ]; then exit 1; fi
echo "refresh-attestation-status: all checks passed"
