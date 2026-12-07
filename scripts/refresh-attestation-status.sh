#!/usr/bin/env bash
# Refreshes crates/wire/data/attestation-revoked.txt from Google's Android
# key attestation status list. Run it by hand before every release (see
# scripts/release/CHECKLIST.md), review the diff, and commit it. saiife never
# fetches this list at runtime: the machine checks the snapshot built in.
#
#   scripts/refresh-attestation-status.sh            # rewrite the snapshot
#   scripts/refresh-attestation-status.sh --check    # exit 1 if it is stale
set -euo pipefail

URL="https://android.googleapis.com/attestation/status"
cd "$(dirname "$0")/.."
OUT="crates/wire/data/attestation-revoked.txt"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsS --proto '=https' --tlsv1.2 -o "$tmp/status.json" "$URL"

python3 -I - "$tmp/status.json" "$tmp/serials" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1]))
e = d["entries"]
out = set()
for k, v in e.items():
    k = k.strip().lower().lstrip("0") or "0"
    if not re.fullmatch(r"[0-9a-f]{1,64}", k):
        sys.exit(f"unexpected serial {k!r}")
    # Every status in the list (REVOKED, and any SUSPENDED) is refused.
    if v.get("status") not in ("REVOKED", "SUSPENDED"):
        sys.exit(f"unexpected status {v!r} for {k}")
    out.add(k)
if len(out) < 100:
    sys.exit(f"only {len(out)} entries: refusing to shrink the snapshot")
open(sys.argv[2], "w").write("".join(s + "\n" for s in sorted(out)))
PY

{
  echo "# Revoked Android attestation certificate serials (lowercase hex, no"
  echo "# leading zeros), from $URL"
  echo "# fetched $(date -u +%Y-%m-%d) by scripts/refresh-attestation-status.sh."
  echo "# Refresh before every release; never edit by hand."
  cat "$tmp/serials"
} > "$tmp/new"

if [ "${1:-}" = "--check" ]; then
  grep -v '^#' "$OUT" > "$tmp/old.body" || true
  grep -v '^#' "$tmp/new" > "$tmp/new.body"
  if cmp -s "$tmp/old.body" "$tmp/new.body"; then
    echo "attestation snapshot is current ($(grep -vc '^#' "$OUT") serials)"
  else
    echo "attestation snapshot is stale: run scripts/refresh-attestation-status.sh" >&2
    exit 1
  fi
else
  old=$(grep -vc '^#' "$OUT" 2>/dev/null || echo 0)
  mv "$tmp/new" "$OUT"
  echo "wrote $OUT: $old -> $(grep -vc '^#' "$OUT") serials"
fi
