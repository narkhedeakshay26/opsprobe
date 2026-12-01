#!/usr/bin/env bash
# End-to-end check of the demo, as an agent would use it. Run by CI after the demo stack is up:
#   docker compose -f examples/demo/docker-compose.yml up -d && bash tests/e2e_demo.sh
set -euo pipefail
C=examples/demo/opsprobe.yaml
op() { opsprobe "$1" -c "$C" "${@:2}"; }
expect() { grep -q -- "$1" <<<"$2" || { echo "EXPECTED: $1"; echo "$2"; exit 1; }; }

echo "waiting for payments to break (the pool leaks in about a minute)..."
for i in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:8082/health || true)
  [ "$code" = "503" ] && break; sleep 3
done
sleep 10   # let Prometheus scrape and Loki ingest the failure

out=$(op call run_runbook name=checkout-failing); echo "$out" | head -60
expect "HTTP 503" "$out"
expect "pool exhausted" "$out"
expect "}  20" "$out"   # payments_pool_in_use{...}  20

out=$(op call run_check host=payments check=app_log_head lines=3); echo "$out"
expect "\[REDACTED\]" "$out"
if grep -q "sk_demo_4f9a" <<<"$out"; then echo "secret leaked"; exit 1; fi

out=$(op call run_check host=payments check=disk "lines=1; reboot" || true)
expect "DENIED" "$out"

out=$(op call request_action action=restart_container host=docker-host reason="pool exhausted, see runbook" container=shop-payments)
echo "$out"; id=$(awk '/PENDING APPROVAL/{print $3}' <<<"$out")
expect "STILL PENDING" "$(op call execute_approved approval_id="$id")"
op approve "$id" --yes
out=$(op call execute_approved approval_id="$id"); echo "$out"
expect "exit 0" "$out"
expect "already executed" "$(op call execute_approved approval_id="$id")"

for i in $(seq 1 20); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' http://localhost:8082/health || true)" = "200" ] && break; sleep 1
done
expect "HTTP 200" "$(op call http_check url=http://localhost:8082/health)"

op audit --tail 40
echo "e2e OK"
