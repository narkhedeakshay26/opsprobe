---
title: Checkout is failing orders
---
Use this when checkout's error rate is up, its health check says "degraded", or customers
report failed orders. Checkout depends on payments, so most of these steps look at both.

## 1. Are both services answering?
```probe
http_check url=http://localhost:8081/health
http_check url=http://localhost:8082/health
```
A 503 from payments with pool_in_use 20/20 already points at step 4.

## 2. Request rate by service and status
```probe
prom_query minutes=15 query='sum by (service, status) (rate(http_requests_total[1m]))'
```
Checkout 502s mean payments calls are failing; payments 503s mean payments is rejecting them.

## 3. What do the errors say?
```probe
loki_search minutes=15 limit=15 query='{job="shop"} |= "level=ERROR"'
```

## 4. Payments connection pool
```probe
prom_query query='payments_pool_in_use'
prom_query minutes=30 query='payments_pool_in_use'
run_check host=payments check=app_log lines=10
```

## What to do
- **Pool at 20/20 and "pool exhausted" errors:** the payments pool is leaking connections. A restart
  clears it: `request_action action=restart_container host=docker-host args={"container": "shop-payments"}`
  with a reason, then wait for a person to approve it.
- **The pool climbs again after the restart** (step 4, 30-minute range): the restart is only a
  band-aid. Escalate to the payments owners with the pool graph and the error lines as evidence.
- **Both healthy and no errors:** the problem is outside these services. Check the client side.
