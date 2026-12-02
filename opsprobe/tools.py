"""The tools an agent can call. Every call goes through Toolbox._guarded:

    rate limit -> allowlist checks -> run -> redact secrets -> cap output -> audit log

Tools return plain text written for a model: what happened, and on refusal, what IS allowed.
"""
from __future__ import annotations

import getpass
import json
import re
import shlex
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from .approvals import ApprovalStore, digest, host_target
from .config import Settings
from .executors import execute
from .guard import Audit, Denied, RateLimiter, Redactor, truncate
from .runbooks import Library, fill

# One description per tool: shown to the agent (MCP) and by `opsprobe tools`.
TOOL_DOCS = {
    "list_targets": "Start here. Lists everything you may inspect: metrics and logs back ends, allowed HTTP "
                    "endpoints, hosts with their read-only checks, runbooks, and actions that need human approval.",
    "prom_query": "Run a PromQL query. minutes=0 gives the current value of each series; minutes>0 summarises "
                  "the range per series (last, min, max). Output is capped; aggregate with sum/avg by (...) for big results.",
    "loki_search": "Search logs with LogQL, newest first. The query must start with a stream selector such as "
                   '{service="checkout"} and can filter, e.g. {job="shop"} |= "ERROR". Time range and line count are capped.',
    "http_check": "GET an allowlisted URL (health endpoints, status pages). Returns status code, latency and the "
                  "start of the body. Redirects are reported (status and Location), never followed.",
    "run_check": "Run one read-only check (see list_targets) on one host, e.g. host=payments check=app_log "
                 "args={\"lines\": \"50\"}. Arguments must match the allowed patterns.",
    "list_runbooks": "List the team's runbooks: step-by-step diagnostic procedures you can run with run_runbook.",
    "run_runbook": "Run a runbook: every probe in it is executed (with the same guardrails) and you get the "
                   "guidance text with the results. Prefer this over improvising when a runbook fits.",
    "request_action": "Ask a human to approve a change (e.g. restarting a service). Nothing runs now: you get an "
                      "approval id. Tell the user the id and the exact command, and wait for them to approve it.",
    "execute_approved": "Run an action a human has approved (by its approval id). Works once, before it expires, "
                        "and only if the command, host and host target are exactly what was approved.",
}


HOST_LABEL = r"[a-z0-9_-]+"   # what '*' may match in a host: part of ONE label, never '.' or '/'
PATH_PART = r"[^/]*"          # what '*' may match in a path: inside one segment, never '/'


def _glob(pattern: str, text: str, star: str) -> bool:
    """Whole-string glob where '*' matches the regex `star` and everything else is literal."""
    regex = "".join(star if part == "*" else re.escape(part) for part in re.split(r"(\*)", pattern))
    return re.fullmatch(regex, text) is not None


def _port(parts: urllib.parse.SplitResult) -> int:
    return parts.port or (443 if parts.scheme == "https" else 80)


def url_allowed(url: str, pattern: str) -> bool:
    """Match a URL against one http_check.allow pattern, component by component:

    - scheme: exact;
    - host: exact, or a glob where '*' stays inside ONE label ('*.internal.example' matches
      'a.internal.example', not 'a.b.internal.example' and not 'evil.example/x.internal.example');
    - port: exact (the scheme's default if omitted);
    - path: a trailing '/*' means "this path and anything under it" (query strings included);
      '*' anywhere else stays inside one path segment. Without a trailing '/*' the query must
      match the pattern's query exactly.
    URLs with credentials (user:pass@) or '.'/'..' path segments never match.
    """
    try:
        u, p = urllib.parse.urlsplit(url), urllib.parse.urlsplit(pattern)
        if u.username is not None or u.password is not None or not u.hostname or not p.hostname:
            return False
        if u.scheme.lower() != p.scheme.lower() or _port(u) != _port(p):
            return False
    except ValueError:  # malformed port, bad IPv6 literal...
        return False
    if not _glob(p.hostname, u.hostname, HOST_LABEL):
        return False
    path = u.path or "/"
    if any(seg in (".", "..") for seg in urllib.parse.unquote(path).split("/")):
        return False
    if p.path.endswith("/*"):
        prefix = p.path[:-2]
        # the prefix itself, or the prefix followed by '/' and anything
        return _glob(prefix, path, PATH_PART) or any(_glob(prefix, path[:i], PATH_PART) for i, ch in enumerate(path) if ch == "/")
    return _glob(p.path or "/", path, PATH_PART) and u.query == p.query


def _fmt_labels(metric: dict) -> str:
    name = metric.get("__name__", "")
    rest = ", ".join(f'{k}="{v}"' for k, v in sorted(metric.items()) if k != "__name__")
    return f"{name}{{{rest}}}" if rest or not name else name


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse to follow redirects: an allowlisted URL must not bounce the check to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None  # urllib then raises HTTPError with the 3xx status and its headers


_http = urllib.request.build_opener(_NoRedirect)


def _num(value: Any) -> str:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return str(value)
    return f"{f:.4g}"


class Toolbox:
    def __init__(self, settings: Settings):
        self.s = settings
        self.redactor = Redactor(settings.redact)
        self.limiter = RateLimiter(settings.calls_per_minute)
        self.audit = Audit(settings.audit_log)
        self.approvals = ApprovalStore(settings.state_dir / "approvals.json", settings.approval_ttl_minutes)
        self.library = Library(settings.runbooks_dir)

    # ---- the guard -------------------------------------------------------------------------
    def _guarded(self, tool: str, args: dict, fn: Callable[[], str], target: str | None = None,
                 limit: int | None = None, extra: dict | None = None) -> str:
        started = time.monotonic()
        outcome = "ok"
        try:
            self.limiter.check()
            text = fn()
        except Denied as exc:
            outcome, text = "denied", f"DENIED: {exc}"
        except Exception as exc:  # noqa: BLE001 - the agent gets a readable error, never a traceback
            outcome, text = "error", f"ERROR: {type(exc).__name__}: {exc}"
        text, redactions = self.redactor.redact(text)
        text = truncate(text, limit or self.s.max_output)
        safe_args, _ = self.redactor.redact(json.dumps(args, default=str))
        self.audit.write({"tool": tool, "target": target, "args": json.loads(safe_args), "outcome": outcome,
                          "ms": int((time.monotonic() - started) * 1000), "chars": len(text), "redactions": redactions,
                          **(extra or {})})
        return text

    def _host(self, name: str):
        if name not in self.s.hosts:
            raise Denied(f"host {name!r} is not allowed. Allowed hosts: {', '.join(self.s.hosts) or 'none'}")
        return self.s.hosts[name]

    # ---- discovery -------------------------------------------------------------------------
    def list_targets(self) -> str:
        def go() -> str:
            s = self.s
            out = ["opsprobe: everything below is read-only unless it says it needs approval.", ""]
            out.append(f"Metrics: {'Prometheus via prom_query (range up to %d min)' % s.prom_max_minutes if s.prometheus_url else 'not configured'}")
            out.append(f"Logs:    {'Loki via loki_search (up to %d min, %d lines)' % (s.loki_max_minutes, s.loki_max_lines) if s.loki_url else 'not configured'}")
            out.append(f"HTTP:    http_check allowed for: {', '.join(s.http_allow) or 'nothing'}")
            out += ["", "Hosts (run_check host=<host> check=<check>):"]
            for h in s.hosts.values():
                checks = list(h.checks) if h.checks is not None else list(s.checks)
                desc = f"  {h.description}" if h.description else ""
                out.append(f"  {h.name:<14} [{h.executor}] checks: {', '.join(checks) or 'none'}{desc}")
            out += ["", "Checks:"]
            for c in s.checks.values():
                args = ", ".join(f"{p}~{s.arg_patterns[p]}" for p in c.placeholders)
                out.append(f"  {c.name:<14} {c.template}" + (f"   args: {args}" if args else "") + (f"   ({c.description})" if c.description else ""))
            out += ["", "Runbooks (run_runbook name=<name>):"]
            out += [f"  {rb.name:<22} {rb.title}" + (f"   params: {', '.join(f'{k}~{v}' for k, v in rb.params.items())}" if rb.params else "")
                    for rb in self.library.runbooks.values()] or ["  none"]
            out += ["", "Actions (NEED HUMAN APPROVAL: request_action -> person runs `opsprobe approve <id>` -> execute_approved):"]
            for name, a in s.actions.items():
                args = ", ".join(f"{p}~{s.arg_patterns[p]}" for p in a.command.placeholders)
                out.append(f"  {name:<18} {a.command.template}   hosts: {', '.join(a.hosts)}" + (f"   args: {args}" if args else ""))
            if not s.actions:
                out.append("  none")
            return "\n".join(out)
        return self._guarded("list_targets", {}, go)

    # ---- metrics ---------------------------------------------------------------------------
    def _get_json(self, url: str, params: dict) -> dict:
        full = url + "?" + urllib.parse.urlencode(params)
        try:
            with urllib.request.urlopen(full, timeout=self.s.timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:500]
            raise RuntimeError(f"HTTP {exc.code}: {body}") from exc

    def prom_query(self, query: str, minutes: int = 0) -> str:
        def go() -> str:
            s = self.s
            if not s.prometheus_url:
                raise Denied("no Prometheus is configured")
            if not query.strip() or len(query) > 1000:
                raise Denied("query must be 1-1000 characters")
            m = int(minutes)
            if not 0 <= m <= s.prom_max_minutes:
                raise Denied(f"minutes must be between 0 and {s.prom_max_minutes}")
            if m == 0:
                data = self._get_json(s.prometheus_url + "/api/v1/query", {"query": query})["data"]
            else:
                end = time.time()
                data = self._get_json(s.prometheus_url + "/api/v1/query_range",
                                      {"query": query, "start": end - m * 60, "end": end, "step": max(15, m)})["data"]
            result = data.get("result")
            if data.get("resultType") in ("scalar", "string"):
                return f"{data['resultType']}: {_num(result[1])}"
            if not result:
                return "no series matched (check the metric and label names)"
            lines = []
            for series in result[: s.prom_max_series]:
                label = _fmt_labels(series.get("metric", {}))
                if "values" in series:
                    vals = [float(v) for _, v in series["values"] if v not in ("NaN", "+Inf", "-Inf")]
                    if vals:
                        lines.append(f"{label}  last={_num(vals[-1])} min={_num(min(vals))} max={_num(max(vals))} points={len(vals)}")
                    else:
                        lines.append(f"{label}  (no numeric values)")
                else:
                    lines.append(f"{label}  {_num(series['value'][1])}")
            if len(result) > s.prom_max_series:
                lines.append(f"... {len(result) - s.prom_max_series} more series not shown: aggregate (sum by ...) or filter by label")
            header = f"{len(result)} series" + (f", last {m} min" if m else ", now")
            return header + "\n" + "\n".join(lines)
        return self._guarded("prom_query", {"query": query, "minutes": minutes}, go)

    # ---- logs ------------------------------------------------------------------------------
    def loki_search(self, query: str, minutes: int = 15, limit: int = 50) -> str:
        def go() -> str:
            s = self.s
            if not s.loki_url:
                raise Denied("no Loki is configured")
            if not query.strip().startswith("{"):
                raise Denied('LogQL must start with a stream selector, e.g. {service="checkout"} |= "error"')
            m, n = int(minutes), int(limit)
            if not 1 <= m <= s.loki_max_minutes:
                raise Denied(f"minutes must be between 1 and {s.loki_max_minutes}")
            if not 1 <= n <= s.loki_max_lines:
                raise Denied(f"limit must be between 1 and {s.loki_max_lines}")
            end = time.time()
            data = self._get_json(s.loki_url + "/loki/api/v1/query_range",
                                  {"query": query, "start": int((end - m * 60) * 1e9), "end": int(end * 1e9),
                                   "limit": n, "direction": "backward"})["data"]
            if data.get("resultType") == "matrix":
                return "\n".join(f"{_fmt_labels(r['metric'])}  last={_num(r['values'][-1][1])}" for r in data["result"]) or "no data"
            entries = []
            for stream in data.get("result", []):
                labels = stream.get("stream", {})
                tag = labels.get("service") or labels.get("container") or labels.get("job") or ""
                for ts, line in stream.get("values", []):
                    entries.append((int(ts), tag, line))
            if not entries:
                return f"no log lines matched in the last {m} min"
            entries.sort(reverse=True)
            out = [f"{len(entries)} lines (newest first, last {m} min)"]
            for ts, tag, line in entries[:n]:
                stamp = time.strftime("%H:%M:%S", time.gmtime(ts / 1e9))
                out.append(f"{stamp} [{tag}] {line[:500]}")
            return "\n".join(out)
        return self._guarded("loki_search", {"query": query, "minutes": minutes, "limit": limit}, go)

    # ---- http ------------------------------------------------------------------------------
    def http_check(self, url: str) -> str:
        def go() -> str:
            parts = urllib.parse.urlsplit(url)
            if parts.scheme not in ("http", "https"):
                raise Denied("only http and https URLs")
            if "@" in parts.netloc:
                raise Denied("URLs with credentials (user:pass@host) are not allowed")
            if not any(url_allowed(url, pattern) for pattern in self.s.http_allow):
                raise Denied(f"{url} is not allowlisted. Allowed: {', '.join(self.s.http_allow) or 'nothing'}")
            started = time.monotonic()
            req = urllib.request.Request(url, headers={"User-Agent": "opsprobe"})
            location = None
            try:
                with _http.open(req, timeout=self.s.http_timeout) as resp:
                    status, body, ctype = resp.status, resp.read(2000), resp.headers.get("Content-Type", "")
            except urllib.error.HTTPError as exc:
                status, body, ctype = exc.code, exc.read(2000), exc.headers.get("Content-Type", "")
                location = exc.headers.get("Location") if 300 <= exc.code < 400 else None
            ms = int((time.monotonic() - started) * 1000)
            head = f"HTTP {status} in {ms} ms ({ctype or 'no content type'})"
            if location:
                head += f"\nredirect to {location} (not followed: call http_check on it if it is allowlisted)"
            return f"{head}\n{body.decode('utf-8', 'replace')[:500]}"
        return self._guarded("http_check", {"url": url}, go, target=url)

    # ---- host checks -----------------------------------------------------------------------
    def run_check(self, host: str, check: str, args: dict | None = None) -> str:
        args = {str(k): str(v) for k, v in (args or {}).items()}

        def go() -> str:
            h = self._host(host)
            if check not in self.s.checks:
                raise Denied(f"check {check!r} doesn't exist. Checks: {', '.join(self.s.checks)}")
            if h.checks is not None and check not in h.checks:
                raise Denied(f"check {check!r} is not allowed on {host}. Allowed there: {', '.join(h.checks) or 'none'}")
            argv = self.s.checks[check].render(args, self.s.arg_patterns)
            rc, out = execute(h, argv, self.s.timeout)
            return f"$ {shlex.join(argv)}   (host {host}, exit {rc})\n{out}"
        return self._guarded("run_check", {"host": host, "check": check, "args": args}, go, target=host)

    # ---- runbooks --------------------------------------------------------------------------
    def list_runbooks(self) -> str:
        def go() -> str:
            if not self.library.runbooks:
                return "no runbooks configured"
            out = []
            for rb in self.library.runbooks.values():
                params = f"  params: {', '.join(f'{k} ({v})' for k, v in rb.params.items())}" if rb.params else ""
                out.append(f"{rb.name}: {rb.title}{params}\n  {rb.intro.splitlines()[0] if rb.intro else ''}")
            return "\n".join(out)
        return self._guarded("list_runbooks", {}, go)

    def _probe(self, line: str) -> str:
        tokens = shlex.split(line)
        tool, kv = tokens[0], {}
        for token in tokens[1:]:
            key, sep, value = token.partition("=")
            if not sep:
                raise Denied(f"probe argument {token!r} must be key=value")
            kv[key] = value
        if tool == "prom_query":
            return self.prom_query(kv.pop("query", ""), int(kv.pop("minutes", 0)))
        if tool == "loki_search":
            return self.loki_search(kv.pop("query", ""), int(kv.pop("minutes", 15)), int(kv.pop("limit", 50)))
        if tool == "http_check":
            return self.http_check(kv.pop("url", ""))
        if tool == "run_check":
            return self.run_check(kv.pop("host", ""), kv.pop("check", ""), kv)
        raise Denied(f"runbooks may only use prom_query, loki_search, http_check and run_check, not {tool!r}")

    def run_runbook(self, name: str, params: dict | None = None) -> str:
        params = {str(k): str(v) for k, v in (params or {}).items()}

        def go() -> str:
            import re

            rb = self.library.runbooks.get(name)
            if rb is None:
                raise Denied(f"no runbook {name!r}. Runbooks: {', '.join(self.library.runbooks) or 'none'}")
            unknown = sorted(set(params) - set(rb.params))
            if unknown:
                raise Denied(f"runbook {name} has no parameter {', '.join(unknown)}")
            for key, pattern in rb.params.items():
                if key not in params:
                    raise Denied(f"runbook {name} needs {key} (matching {pattern})")
                if not re.fullmatch(pattern, params[key]):
                    raise Denied(f"{key}={params[key]!r} is not allowed: it must match {pattern}")
            out = [f"# Runbook: {fill(rb.title, params)}", fill(rb.intro, params), ""]
            for i, step in enumerate(rb.steps, 1):
                out.append(f"## {step.title}")
                for probe in step.probes:
                    line = fill(probe, params)
                    try:
                        result = self._probe(line)
                    except (Denied, ValueError) as exc:
                        result = f"DENIED: {exc}"
                    out += [f"> {line}", result, ""]
                if step.text:
                    out += [fill(step.text, params), ""]
            return "\n".join(out)
        return self._guarded("run_runbook", {"name": name, "params": params}, go, limit=self.s.max_output * 3)

    # ---- actions (human approval) ----------------------------------------------------------
    def request_action(self, action: str, host: str, args: dict | None = None, reason: str = "") -> str:
        args = {str(k): str(v) for k, v in (args or {}).items()}
        extra: dict = {}

        def go() -> str:
            spec = self.s.actions.get(action)
            if spec is None:
                raise Denied(f"no action {action!r}. Actions: {', '.join(self.s.actions) or 'none'}")
            h = self._host(host)
            if host not in spec.hosts:
                raise Denied(f"action {action} may only run on: {', '.join(spec.hosts)}")
            if not reason.strip():
                raise Denied("give a reason: the person approving needs to know why")
            argv = spec.command.render(args, self.s.arg_patterns)
            req = self.approvals.create(action, host, args, argv, reason.strip(), host_target(h))
            extra["approval_id"] = req.id
            return (f"PENDING APPROVAL {req.id}\n"
                    f"  action:  {action}\n  host:    {host}\n  command: {shlex.join(argv)}\n  reason:  {req.reason}\n"
                    f"  expires: {req.expires}\n\n"
                    f"Nothing has run. Tell the user: run `opsprobe approve {req.id}` to allow exactly this command on {host}.\n"
                    f"After they approve, call execute_approved with approval_id={req.id}.")
        return self._guarded("request_action", {"action": action, "host": host, "args": args, "reason": reason}, go,
                             target=host, extra=extra)

    def execute_approved(self, approval_id: str) -> str:
        def go() -> str:
            req = self.approvals.get(approval_id)
            if req is None:
                raise Denied(f"no approval request {approval_id!r}")
            if req.status == "pending":
                if req.expired:
                    raise Denied(f"request {approval_id} expired unapproved. Request it again if still needed.")
                return f"STILL PENDING: {approval_id} has not been approved yet. Ask the user to run `opsprobe approve {approval_id}`."
            if req.status == "denied":
                raise Denied(f"request {approval_id} was denied by {req.decided_by}. Don't retry it; ask the user what to do instead.")
            if req.status == "used":
                raise Denied(f"request {approval_id} was already executed. Each approval runs once.")
            if req.expired:
                raise Denied(f"approval {approval_id} expired at {req.expires}")
            spec = self.s.actions.get(req.action)
            if spec is None or req.host not in spec.hosts:
                raise Denied("the action or its allowed hosts changed since approval; request it again")
            h = self.s.hosts.get(req.host)
            if h is None:
                raise Denied("the host changed since approval; request it again")
            argv = spec.command.render(req.args, self.s.arg_patterns)
            if digest(req.action, req.host, argv, host_target(h)) != req.digest:
                raise Denied("the command no longer matches what was approved (config or host target changed); "
                             "request it again")
            req.status = "used"
            self.approvals.update(req)  # mark used BEFORE running: an approval can never run twice
            rc, out = execute(h, argv, self.s.timeout)
            req.result = f"exit {rc}"
            self.approvals.update(req)
            return f"$ {shlex.join(argv)}   (host {req.host}, exit {rc}, approved by {req.decided_by})\n{out}"
        return self._guarded("execute_approved", {"approval_id": approval_id}, go, extra={"approval_id": approval_id})

    def decide(self, approval_id: str, approve: bool, who: str | None = None) -> str:
        """Human side, called by the CLI only. There is deliberately no MCP tool for this."""
        who = who or getpass.getuser()
        req = self.approvals.decide(approval_id, approve, who)
        self.audit.write({"tool": "approve" if approve else "deny", "target": req.host, "approval_id": req.id,
                          "args": {"action": req.action, "command": shlex.join(req.argv)}, "outcome": req.status, "by": who})
        return req.status
