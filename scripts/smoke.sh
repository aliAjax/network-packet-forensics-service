#!/usr/bin/env bash
set -euo pipefail
addr="${HTTP_ADDR:-http://127.0.0.1:8090}"
curl -fsS "$addr/healthz" >/dev/null
case_json="$(curl -fsS -X POST "$addr/api/v1/cases" -H 'content-type: application/json' -d '{"name":"smoke"}')"
case_id="$(printf '%s' "$case_json" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')"
test -n "$case_id"
curl -fsS "$addr/api/v1/cases/$case_id" >/dev/null
curl -fsS -X POST "$addr/api/v1/cases/$case_id/seal" >/dev/null
echo "smoke ok: $case_id"
