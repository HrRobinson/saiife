#!/usr/bin/env bash
# Run the fuzz targets listed in fuzz/targets.txt.
#   fuzz/run.sh <a|b|all> <seconds>
# Toolchain and RUSTFLAGS come from the caller's environment.
set -euo pipefail

usage() { echo "usage: $0 <a|b|all> <seconds>" >&2; exit 2; }
[ "$#" -eq 2 ] || usage
group=$1
secs=$2
case "$group" in a|b|all) ;; *) usage ;; esac
case "$secs" in ''|*[!0-9]*) usage ;; esac

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# cargo fuzz finds fuzz/ from the repository root.
cd "$here/.."

ran=0
failed=()
while read -r t g _ <&3; do
  case "$t" in ''|'#'*) continue ;; esac
  if [ "$group" = all ] || [ "$group" = "$g" ]; then
    echo "::group::fuzz $t ($g) for ${secs}s"
    # Keep going: one crashing target must not hide the others.
    if ! cargo fuzz run "$t" -- -max_total_time="$secs"; then
      failed+=("$t")
    fi
    echo "::endgroup::"
    ran=$((ran + 1))
  fi
done 3< "$here/targets.txt"

[ "$ran" -gt 0 ] || { echo "no targets in group $group" >&2; exit 1; }
echo "ran $ran target(s)"
if [ "${#failed[@]}" -gt 0 ]; then
  echo "failed: ${failed[*]} (crash inputs in fuzz/artifacts/<target>/)" >&2
  exit 1
fi
