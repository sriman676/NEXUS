#!/usr/bin/env bash
# Smoke-test every NEXUS endpoint against a running server (docs/API.md §9).
# Usage: uvicorn main:app --port 8000 &  then  bash scripts/smoke_api.sh
# Every endpoint must return 200 (evolve/feedback stubs return 501 until P9).
set -u
BASE="${1:-http://localhost:8000}"
fail=0

hit() {  # hit METHOD PATH EXPECTED [json]
  local method="$1" path="$2" expect="$3" data="${4:-}"
  local args=(-s -o /dev/null -w "%{http_code}" -X "$method" "$BASE$path")
  [ -n "$data" ] && args+=(-H "Content-Type: application/json" -d "$data")
  local code
  code="$(curl "${args[@]}")"
  if [ "$code" = "$expect" ]; then
    echo "  ok  $method $path -> $code"
  else
    echo "FAIL  $method $path -> $code (expected $expect)"; fail=1
  fi
}

echo "== core =="
hit GET  /health 200
hit GET  "/api/identities?threshold=0.0" 200
hit GET  /api/identities/u_admin_01/risk 200
hit GET  /api/identities/u_admin_01/graph 200
hit GET  /api/identities/u_admin_01/history 200
hit POST /api/identities/event 200 '{"identity_id":"u_admin_01","ts":"2025-01-01T00:00:00Z","event_type":"auth","success":true}'

echo "== alerts / replay =="
hit POST /api/simulate/attack 200
hit GET  "/api/alerts?limit=5" 200
hit GET  /api/metrics 200

echo "== attribution =="
hit GET  /api/attribution/feed 200
hit GET  /api/attribution/attack-map 200
hit GET  /api/attribution/active-campaigns 200

echo "== response / audit =="
hit GET  /api/response/pending 200
hit GET  /api/response/metrics 200
hit GET  /api/audit 200

echo "== vulns =="
hit GET  /api/vulns/queue 200
hit POST /api/vulns/refresh 200
hit GET  /api/vulns/identity/svc_backup/exposure 200

echo "== twin =="
hit POST /api/twin/simulate 200 '{"entry_identity":"svc_backup","control_change":{"disable":"dev_backup"}}'
hit GET  /api/twin/graph 200

echo "== evolve stubs (501 until P9) =="
hit GET  /api/evolve/status 501
hit POST /api/feedback/alert/x 501 '{"verdict":"TP","operator_id":"op1"}'

[ "$fail" = 0 ] && echo "ALL GREEN" || { echo "SMOKE FAILED"; exit 1; }
