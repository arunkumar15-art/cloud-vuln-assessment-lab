#!/usr/bin/env bash
# CLI helper to trigger a scan against the Flask app's REST-style endpoint
# via curl, useful for cron jobs or quick manual testing outside the UI.
#
# Usage: ./run_scan.sh <target> <profile> <session_cookie>
set -euo pipefail

TARGET="${1:?Usage: run_scan.sh <target> <profile> <session_cookie>}"
PROFILE="${2:?Missing scan profile}"
COOKIE="${3:?Missing session cookie (copy from browser dev tools after login)}"
BASE_URL="${VULN_LAB_URL:-http://127.0.0.1:5000}"

echo "[*] Triggering ${PROFILE} scan against ${TARGET} ..."
curl -s -X POST "${BASE_URL}/scans/new" \
     -H "Cookie: session=${COOKIE}" \
     --data-urlencode "target=${TARGET}" \
     --data-urlencode "profile=${PROFILE}" \
     -o /dev/null -w "HTTP %{http_code}\n"
