"""Fictional two-service shop for the opsprobe demo. Standard library only.

ROLE=payments  serves /charge. It leaks one pooled connection every LEAK_AFTER/20 charges; once
               all 20 are leaked, every charge waits 3 s and fails with 503 "pool exhausted".
               A restart clears the pool (for a while: the leak is the real bug).
ROLE=checkout  places an order every 0.5 s by calling payments with a 2 s timeout.

Both expose /health and /metrics, log to stdout and /var/log/shop/app.log, and push logs to Loki.
"""
import datetime as dt
import json
import os
import queue
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = os.environ["ROLE"]
PORT = int(os.environ.get("PORT", "8080"))
LOKI = os.environ.get("LOKI_URL", "")
PAYMENTS = os.environ.get("PAYMENTS_URL", "http://shop-payments:8082")
LEAK_AFTER = int(os.environ.get("LEAK_AFTER", "120"))
POOL = 20
LOG_FILE = "/var/log/shop/app.log"

lock = threading.Lock()
requests = {}          # status -> count
latency = [0.0, 0]     # sum, count
charges = 0
recent = []            # checkout: last 20 order results (True = ok)
loki_queue: "queue.Queue[tuple[int, str]]" = queue.Queue()


def log(level, msg):
    line = f'{dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")} level={level} service={ROLE} msg="{msg}"'
    print(line, flush=True)
    with open(LOG_FILE, "a") as fh:
        fh.write(line + "\n")
    loki_queue.put((time.time_ns(), line))


def loki_pusher():
    while True:
        time.sleep(2)
        batch = []
        while not loki_queue.empty():
            batch.append(loki_queue.get())
        if not batch or not LOKI:
            continue
        body = json.dumps({"streams": [{"stream": {"job": "shop", "service": ROLE},
                                        "values": [[str(ts), line] for ts, line in batch]}]}).encode()
        try:
            urllib.request.urlopen(urllib.request.Request(LOKI + "/loki/api/v1/push", data=body,
                                                          headers={"Content-Type": "application/json"}), timeout=5).read()
        except Exception:  # noqa: BLE001 - Loki may still be starting
            pass


def count(status, seconds):
    with lock:
        requests[status] = requests.get(status, 0) + 1
        latency[0] += seconds
        latency[1] += 1


def leaked():
    return min(POOL, charges * POOL // max(LEAK_AFTER, 1))


def metrics():
    out = ["# TYPE http_requests_total counter"]
    with lock:
        out += [f'http_requests_total{{service="{ROLE}",status="{s}"}} {n}' for s, n in sorted(requests.items())]
        out += ["# TYPE http_request_duration_seconds_sum counter", f'http_request_duration_seconds_sum{{service="{ROLE}"}} {latency[0]}',
                "# TYPE http_request_duration_seconds_count counter", f'http_request_duration_seconds_count{{service="{ROLE}"}} {latency[1]}']
        if ROLE == "payments":
            out += ["# TYPE payments_pool_in_use gauge", f"payments_pool_in_use {leaked()}",
                    "# TYPE payments_pool_size gauge", f"payments_pool_size {POOL}"]
    return "\n".join(out) + "\n"


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, ctype="application/json"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        if self.path == "/metrics":
            return self.reply(200, metrics(), "text/plain; version=0.0.4")
        if self.path == "/health":
            if ROLE == "payments":
                used = leaked()
                ok = used < POOL
                return self.reply(200 if ok else 503, json.dumps({"status": "ok" if ok else "degraded", "pool_in_use": f"{used}/{POOL}"}))
            with lock:
                failed = recent.count(False)
            ok = failed < 10
            return self.reply(200 if ok else 503, json.dumps({"status": "ok" if ok else "degraded",
                                                              "failed_orders_last_20": failed}))
        return self.reply(404, '{"error": "not found"}')

    def do_POST(self):  # noqa: N802
        global charges
        if ROLE != "payments" or self.path != "/charge":
            return self.reply(404, '{"error": "not found"}')
        started = time.time()
        with lock:
            charges += 1
            used = leaked()
        if used >= POOL:
            time.sleep(3)
            log("ERROR", f"connection pool exhausted ({POOL}/{POOL} in use), charge waited 3000ms and was rejected")
            count("503", time.time() - started)
            return self.reply(503, '{"error": "pool exhausted"}')
        count("200", time.time() - started)
        return self.reply(200, '{"charged": true}')

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # checkout gives up after 2 s, so late replies hit a closed socket: expected here


def place_orders():
    order = 0
    while True:
        order += 1
        started = time.time()
        ok = False
        try:
            req = urllib.request.Request(PAYMENTS + "/charge", data=b"{}", method="POST")
            urllib.request.urlopen(req, timeout=2).read()
            ok = True
        except urllib.error.HTTPError as exc:
            log("ERROR", f"order {order} failed: payments answered HTTP {exc.code}")
        except Exception:  # noqa: BLE001 - timeouts, refused connections
            log("ERROR", f"order {order} failed: payment call timed out after 2000ms")
        count("200" if ok else "502", time.time() - started)
        with lock:
            recent.append(ok)
            del recent[:-20]
        if ok and order % 20 == 0:
            log("INFO", f"order {order} placed")
        time.sleep(0.5)


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    threading.Thread(target=loki_pusher, daemon=True).start()
    if ROLE == "payments":
        log("INFO", "starting payments: connecting to card gateway https://gateway.example.test with api_key=sk_demo_4f9a8b7c6d5e4f3a2b1c")
        log("INFO", f"connection pool ready: size {POOL}")
    else:
        log("INFO", "starting checkout")
        threading.Thread(target=place_orders, daemon=True).start()
    Server(("0.0.0.0", PORT), Handler).serve_forever()
