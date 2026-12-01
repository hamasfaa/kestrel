#!/usr/bin/env bash
# Run all six scenarios in order, waiting for each one's detection. LAB ONLY.
# Prints a summary and exits non-zero if any scenario failed. Scenario 6 needs the custom rule
# from S1-08; before that it is expected to fail.
set -uo pipefail
cd "$(dirname "$0")" || exit 1

results=()
rc=0
for n in 1 2 3 4 5 6; do
  if bash "./attack-${n}.sh"; then
    results+=("scenario ${n}: PASS")
  else
    results+=("scenario ${n}: FAIL")
    rc=1
  fi
  # Let dedup windows and connections settle between scenarios.
  sleep 5
done

echo
echo "=== Summary ==="
printf '%s\n' "${results[@]}"
exit "${rc}"
