import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


class Stub(BaseHTTPRequestHandler):
    """Fake Prometheus, Loki, a health endpoint and a redirect."""

    def do_GET(self):  # noqa: N802
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/api/v1/query":
            body = {"status": "success", "data": {"resultType": "vector", "result": [
                {"metric": {"__name__": "up", "job": f"job{i}"}, "value": [0, "1"]} for i in range(5 if q.get("query") == "many" else 2)]}}
        elif url.path == "/api/v1/query_range":
            body = {"status": "success", "data": {"resultType": "matrix", "result": [
                {"metric": {"service": "payments"}, "values": [[0, "5"], [15, "20"], [30, "12"]]}]}}
        elif url.path == "/loki/api/v1/query_range":
            body = {"status": "success", "data": {"resultType": "streams", "result": [
                {"stream": {"service": "payments"}, "values": [["1700000000000000000", "level=ERROR pool exhausted token=abc123"],
                                                               ["1700000001000000000", "level=INFO ok"]]}]}}
        elif url.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://{self.headers['Host']}/health")
            self.end_headers()
            return
        elif url.path == "/health":
            self.send_response(503)
            self.end_headers()
            self.wfile.write(b'{"status": "degraded"}')
            return
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="session")
def stub_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture
def config(tmp_path, stub_url):
    runbooks = tmp_path / "runbooks"
    runbooks.mkdir()
    (runbooks / "basic.md").write_text("""---
title: Basic {svc}
params:
  svc: "web|api"
---
Intro line.

## 1. Up?
```probe
http_check url=URL/health
run_check host=box check=hello name={svc}
```
If down, restart.
""".replace("URL", stub_url))
    cfg = tmp_path / "opsprobe.yaml"
    cfg.write_text(f"""
state_dir: state
limits: {{calls_per_minute: 1000, max_output_chars: 3000}}
prometheus: {{url: {stub_url}, max_range_minutes: 60, max_series: 3}}
loki: {{url: {stub_url}, max_range_minutes: 30, max_lines: 10}}
http_check: {{allow: ["{stub_url}/*"]}}
hosts:
  box: {{executor: local}}
  limited: {{executor: local, checks: [kernel]}}
checks:
  hello: "echo hello {{name}}"
  kernel: "uname -s"
  secret: "echo password=hunter2 AKIAABCDEFGHIJKLMNOP"
actions:
  touch: {{command: "touch {{path}}", hosts: [box]}}
args:
  name: "[a-z]{{1,10}}"
  path: "{tmp_path}/flag-[a-z]+"
runbooks: runbooks/
""")
    return cfg


@pytest.fixture
def box(config):
    from opsprobe.config import load
    from opsprobe.tools import Toolbox

    return Toolbox(load(config))
