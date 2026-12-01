"""opsprobe command line.

    opsprobe serve                 run the MCP server (stdio, or --transport http)
    opsprobe tools                 what the agent will see
    opsprobe call TOOL k=v ...     call a tool yourself, exactly as the agent would
    opsprobe pending               approval requests waiting for a person
    opsprobe approve ID / deny ID  decide one (the ONLY way an action gets approved)
    opsprobe audit                 the audit log
    opsprobe check                 validate the config
"""
from __future__ import annotations

import argparse
import shlex
import sys
import textwrap

from . import __version__
from .config import ConfigError, load
from .tools import TOOL_DOCS, Toolbox

# How `opsprobe call` maps key=value pairs onto each tool. Keys not listed go into the tool's
# args/params dictionary.
CALL_SIGNATURES = {
    "list_targets": ([], None), "list_runbooks": ([], None),
    "prom_query": (["query", "minutes"], None), "loki_search": (["query", "minutes", "limit"], None),
    "http_check": (["url"], None), "run_check": (["host", "check"], "args"),
    "run_runbook": (["name"], "params"), "request_action": (["action", "host", "reason"], "args"),
    "execute_approved": (["approval_id"], None),
}
INT_FIELDS = {"minutes", "limit"}


def _box(args: argparse.Namespace) -> Toolbox:
    return Toolbox(load(args.config))


def cmd_serve(args: argparse.Namespace) -> int:
    from .server import serve

    serve(load(args.config), args.transport, args.host, args.port)
    return 0


def cmd_tools(_: argparse.Namespace) -> int:
    for name, doc in TOOL_DOCS.items():
        print(f"{name}\n" + textwrap.indent(textwrap.fill(doc, 96), "    ") + "\n")
    print("(approve / deny are CLI-only: the agent cannot approve its own requests)")
    return 0


def cmd_call(args: argparse.Namespace) -> int:
    if args.tool not in CALL_SIGNATURES:
        print(f"unknown tool {args.tool!r}. Tools: {', '.join(CALL_SIGNATURES)}", file=sys.stderr)
        return 2
    named, bucket = CALL_SIGNATURES[args.tool]
    kwargs: dict = {}
    extra: dict = {}
    for pair in args.pairs:
        key, sep, value = pair.partition("=")
        if not sep:
            print(f"expected key=value, got {pair!r}", file=sys.stderr)
            return 2
        target = kwargs if key in named else extra
        target[key] = int(value) if key in INT_FIELDS else value
    if extra and not bucket:
        print(f"{args.tool} takes only: {', '.join(named) or 'no arguments'}", file=sys.stderr)
        return 2
    if bucket:
        kwargs[bucket] = extra
    print(getattr(_box(args), args.tool)(**kwargs))
    return 0


def cmd_pending(args: argparse.Namespace) -> int:
    pending = _box(args).approvals.pending()
    if not pending:
        print("no pending approval requests")
    for r in pending:
        print(f"{r.id}  {r.action} on {r.host}  (expires {r.expires})\n    command: {shlex.join(r.argv)}\n    reason:  {r.reason}")
    return 0


def cmd_decide(args: argparse.Namespace, approve: bool) -> int:
    box = _box(args)
    req = box.approvals.get(args.id)
    if req is None:
        print(f"no request {args.id}", file=sys.stderr)
        return 2
    verb = "APPROVE" if approve else "DENY"
    print(f"{verb} request {req.id}\n  action:  {req.action}\n  host:    {req.host}\n  command: {shlex.join(req.argv)}\n"
          f"  reason:  {req.reason}\n  status:  {req.status} (expires {req.expires})")
    if not args.yes:
        answer = input(f"\n{verb.capitalize()} running exactly this command on {req.host}? [y/N] ").strip().lower()
        if answer != "y":
            print("nothing changed")
            return 1
    try:
        status = box.decide(req.id, approve)
    except (KeyError, ValueError) as exc:
        print(f"cannot {verb.lower()}: {exc}", file=sys.stderr)
        return 2
    print(f"{req.id} is now {status}." + (" The agent can run it once with execute_approved." if approve else ""))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    for r in _box(args).audit.tail(args.tail):
        target = f" @{r['target']}" if r.get("target") else ""
        detail = r.get("args") or {}
        short = ", ".join(f"{k}={v}" for k, v in detail.items())[:110] if isinstance(detail, dict) else str(detail)[:110]
        flags = f" redacted={r['redactions']}" if r.get("redactions") else ""
        print(f"{r['ts']}  {r['outcome']:<8} {r['tool']:<17}{target}  {short}{flags}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    s = load(args.config)
    box = Toolbox(s)
    print(f"config OK: {len(s.hosts)} hosts, {len(s.checks)} checks, {len(s.actions)} actions, "
          f"{len(box.library.runbooks)} runbooks, {len(s.http_allow)} HTTP allow rules")
    print(f"audit log: {s.audit_log}\nprometheus: {s.prometheus_url or '-'}\nloki: {s.loki_url or '-'}")
    for err in box.library.errors:
        print(f"runbook problem: {err}")
    return 1 if box.library.errors else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="opsprobe", description="Guarded, read-only diagnostics for AI ops agents (MCP).")
    parser.add_argument("--version", action="version", version=f"opsprobe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def cfg(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
        p.add_argument("-c", "--config", default="opsprobe.yaml")
        return p

    p = cfg(sub.add_parser("serve", help="run the MCP server"))
    p.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.set_defaults(fn=cmd_serve)
    sub.add_parser("tools", help="list the tools the agent sees").set_defaults(fn=cmd_tools)
    p = cfg(sub.add_parser("call", help="call a tool yourself: opsprobe call run_check host=web check=disk"))
    p.add_argument("tool")
    p.add_argument("pairs", nargs="*")
    p.set_defaults(fn=cmd_call)
    cfg(sub.add_parser("pending", help="approval requests waiting")).set_defaults(fn=cmd_pending)
    for name, approve in (("approve", True), ("deny", False)):
        p = cfg(sub.add_parser(name, help=f"{name} an approval request"))
        p.add_argument("id")
        p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
        p.set_defaults(fn=lambda a, ok=approve: cmd_decide(a, ok))
    p = cfg(sub.add_parser("audit", help="show the audit log"))
    p.add_argument("--tail", type=int, default=30)
    p.set_defaults(fn=cmd_audit)
    cfg(sub.add_parser("check", help="validate the config")).set_defaults(fn=cmd_check)

    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except ConfigError as exc:
        print(f"opsprobe: config error: {exc}", file=sys.stderr)
        return 2
