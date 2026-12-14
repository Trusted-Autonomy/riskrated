#!/bin/sh
# riskrated in any pipeline that can run a shell script (a custom runner, make, a cron job).
# Usage: MODE=pr BASE=origin/main ./riskrated-ci.sh     or     MODE=gate ./riskrated-ci.sh
# The exit status is the verdict: 0 clean, 1 blocking findings, 2 the tool or its configuration
# is broken. Results land in .riskrated/ci/ (ci-result.json, summary.md, junit.xml, results.sarif).
set -eu
: "${RISKRATED_INSTALL:?set RISKRATED_INSTALL to the command that installs riskrated}"
eval "$RISKRATED_INSTALL"
case "${MODE:-gate}" in
  pr)   exec rr ci pr ${BASE:+--base "$BASE"} ;;
  gate) exec rr ci gate ;;
  *)    echo "MODE must be pr or gate" >&2; exit 2 ;;
esac
