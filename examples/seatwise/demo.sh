#!/usr/bin/env bash
# Runs the green path of the Seatwise example and prints each command before it runs.
#
#   ./demo.sh                      uses `rr` from PATH
#   RR="python -m riskrated.cli" ./demo.sh
#
# Every step below is expected to exit 0; the script stops with a nonzero status at the first one
# that does not. The last step (`rr check authz`) is different on purpose: this example ships with
# two known authorization-vector gaps, so it is EXPECTED to exit 1 and the script only fails if it
# exits 2 (a tool or configuration error). See README.md, "Gap demo".
#
# Needs `python` on PATH with pytest installed. No network and no model are used.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p reports   # git-ignored, so absent in a fresh clone

read -r -a RR_CMD <<< "${RR:-rr}"

# Run a command; a leading `rr` is replaced by $RR (which may be several words).
run() {
  if [ "$1" = rr ]; then shift; "${RR_CMD[@]}" "$@"; else "$@"; fi
}

green() {
  echo
  echo "\$ $*"
  run "$@"
}

# Same as green, but the command's output goes to a file and only the file name is printed.
green_to() {
  local out="$1"; shift
  echo
  echo "\$ $* > $out"
  run "$@" > "$out"
  echo "  wrote $out ($(wc -l < "$out" | tr -d ' ') lines)"
}

echo "== 1. the example's own tests and scenarios (what the register cites)"
green python -m pytest -q -p no:cacheprovider
green python scenarios/run_scenarios.py

echo
echo "== 2. riskrated: run the layers, then the two gates"
green rr run
green rr check coverage
green rr check trace

echo
echo "== 3. riskrated: documents for a human reviewer"
green_to reports/register.md rr register render
green rr matrix --report-version 0.1.0 --out reports/traceability-matrix.md
green rr report --report-version 0.1.0 --title "Seatwise coverage working paper" \
  --slug seatwise-coverage-report --out reports/seatwise-coverage-report.md

echo
echo "== 4. riskrated: route map, decision lock, authorization decisions"
green rr check routes
green rr scan --check .
green rr authz list

echo
echo "== 5. riskrated: drafting helpers that send nothing"
green rr draft languages
green rr draft facts --out .riskrated/facts.json
if [ -d drafts-demo/responses ]; then
  green rr draft run --provider file --responses drafts-demo/responses --allow 'src/**' \
    --component seatwise --out .riskrated/drafts-replay
fi

echo
echo "== 6. known gaps (expected exit 1; exit 2 would be a real error)"
echo
echo "\$ rr check authz"
status=0
run rr check authz || status=$?
echo "(exit $status)"
if [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; then
  echo "demo: rr check authz exited $status, which is a tool or configuration error" >&2
  exit "$status"
fi

echo
echo "demo: every expected-green step passed"
