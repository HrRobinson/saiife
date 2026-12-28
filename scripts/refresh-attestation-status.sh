#!/usr/bin/env bash
# Refreshes crates/wire/data/attestation-revoked.txt from Google's Android
# key attestation status list. Run it by hand before every release (see
# scripts/release/CHECKLIST.md), review the diff, and commit it. saiife never
# fetches this list at runtime: the machine checks the snapshot built in.
#
# The new snapshot is the union of the old one and Google's current list: a
# serial once revoked stays revoked. Serials Google no longer lists are kept
# and named on stderr.
#
#   scripts/refresh-attestation-status.sh            # rewrite the snapshot
#   scripts/refresh-attestation-status.sh --check    # exit 1 if it is stale
#
# Tests (scripts/test-refresh-attestation-status.sh) set
# SAIIFE_ATTEST_STATUS_FILE to read a local status list instead of fetching,
# and SAIIFE_ATTEST_SNAPSHOT to write another snapshot path.
set -euo pipefail

URL="https://android.googleapis.com/attestation/status"
cd "$(dirname "$0")/.."
OUT="${SAIIFE_ATTEST_SNAPSHOT:-crates/wire/data/attestation-revoked.txt}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if [ -n "${SAIIFE_ATTEST_STATUS_FILE:-}" ]; then
  cp "$SAIIFE_ATTEST_STATUS_FILE" "$tmp/status.json"
else
  curl -fsS --proto '=https' --tlsv1.2 -o "$tmp/status.json" "$URL"
fi
if [ -f "$OUT" ]; then grep -v '^#' "$OUT" > "$tmp/old.body" || true; else : > "$tmp/old.body"; fi

python3 -I - "$tmp/status.json" "$tmp/old.body" "$tmp/serials" "$tmp/dropped" <<'PY'
import json, re, sys
status, old_body, out_path, dropped_path = sys.argv[1:5]
d = json.load(open(status))
e = d["entries"]
current = set()
for k, v in e.items():
    k = k.strip().lower().lstrip("0") or "0"
    if not re.fullmatch(r"[0-9a-f]{1,64}", k):
        sys.exit(f"unexpected serial {k!r}")
    # Every status in the list (REVOKED, and any SUSPENDED) is refused.
    if v.get("status") not in ("REVOKED", "SUSPENDED"):
        sys.exit(f"unexpected status {v!r} for {k}")
    current.add(k)
if len(current) < 100:
    sys.exit(f"only {len(current)} entries: refusing a list this short")
old = set()
for line in open(old_body):
    s = line.strip()
    if not s:
        continue
    if not re.fullmatch(r"[0-9a-f]{1,64}", s) or s.startswith("0"):
        sys.exit(f"unexpected serial {s!r} in the old snapshot")
    old.add(s)
# Never un-revoke: a serial Google drops stays in the snapshot.
dropped = old - current
open(out_path, "w").write("".join(s + "\n" for s in sorted(old | current)))
open(dropped_path, "w").write("".join(s + "\n" for s in sorted(dropped)))
PY

{
  echo "# Revoked Android attestation certificate serials (lowercase hex, no"
  echo "# leading zeros), from $URL"
  echo "# fetched $(date -u +%Y-%m-%d) by scripts/refresh-attestation-status.sh."
  echo "# Refresh before every release; never edit by hand."
  cat "$tmp/serials"
} > "$tmp/new"

if [ -s "$tmp/dropped" ]; then
  echo "note: $(wc -l < "$tmp/dropped") serial(s) no longer in Google's list, kept as revoked:" >&2
  sed 's/^/  /' "$tmp/dropped" >&2
fi

if [ "${1:-}" = "--check" ]; then
  grep -v '^#' "$tmp/new" > "$tmp/new.body"
  if cmp -s "$tmp/old.body" "$tmp/new.body"; then
    echo "attestation snapshot is current ($(grep -vc '^#' "$OUT") serials)"
  else
    echo "attestation snapshot is stale: run scripts/refresh-attestation-status.sh" >&2
    exit 1
  fi
else
  old=$(grep -c . "$tmp/old.body" || true)
  mv "$tmp/new" "$OUT"
  echo "wrote $OUT: $old -> $(grep -vc '^#' "$OUT") serials"
fi
