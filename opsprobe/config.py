"""opsprobe.yaml: everything the agent may touch. If it isn't listed here, the agent can't do it."""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .guard import Denied

EXECUTORS = ("local", "docker", "ssh")
PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
SHELL_SYNTAX = re.compile(r"[;|&<>`]|\$\(")
DEFAULT_ARG_PATTERNS = {
    "unit": r"[A-Za-z0-9@._-]{1,64}",
    "lines": r"[0-9]{1,4}",
    "container": r"[A-Za-z0-9_.-]{1,64}",
}
# A check whose command contains one of these words is a change, not a check.
WRITE_WORDS = {"sudo", "su", "rm", "mv", "cp", "dd", "mkfs", "kill", "pkill", "killall", "reboot", "shutdown", "halt",
               "restart", "stop", "start", "reload", "enable", "disable", "truncate", "chmod", "chown", "tee", "sed",
               "apt", "apt-get", "yum", "dnf", "pip", "curl", "wget", "docker", "kubectl", "systemctl-edit"}
_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class ConfigError(ValueError):
    pass


def _expand(value):
    if isinstance(value, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1)) or (m.group(2) or ""), value)
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v) for v in value]
    return value


@dataclass(frozen=True)
class CommandSpec:
    name: str
    template: str
    argv: tuple[str, ...]
    placeholders: tuple[str, ...]
    description: str = ""

    def render(self, args: dict[str, str], patterns: dict[str, str]) -> list[str]:
        """Fill placeholders with validated values. The command is split into arguments BEFORE
        values go in, and nothing runs through a shell, so a value can never add a command."""
        unknown = sorted(set(args) - set(self.placeholders))
        if unknown:
            raise Denied(f"'{self.name}' takes no argument {', '.join(unknown)}. It takes: {', '.join(self.placeholders) or 'nothing'}")
        missing = [p for p in self.placeholders if p not in args]
        if missing:
            raise Denied(f"'{self.name}' needs: {', '.join(f'{p} (matching {patterns[p]})' for p in missing)}")
        for p in self.placeholders:
            if not re.fullmatch(patterns[p], str(args[p])):
                raise Denied(f"argument {p}={args[p]!r} is not allowed: it must match {patterns[p]}")
        return [PLACEHOLDER.sub(lambda m: str(args[m.group(1)]), token) for token in self.argv]


@dataclass(frozen=True)
class Host:
    name: str
    executor: str
    container: str | None = None
    address: str | None = None
    user: str | None = None
    port: int | None = None
    key_file: str | None = None
    checks: tuple[str, ...] | None = None  # None = every check
    description: str = ""


@dataclass(frozen=True)
class ActionSpec:
    command: CommandSpec
    hosts: tuple[str, ...]


@dataclass
class Settings:
    base: Path
    state_dir: Path
    audit_log: Path
    timeout: int = 15
    max_output: int = 8000
    calls_per_minute: int = 30
    redact: list[str] = field(default_factory=list)
    prometheus_url: str | None = None
    prom_max_minutes: int = 1440
    prom_max_series: int = 30
    loki_url: str | None = None
    loki_max_minutes: int = 360
    loki_max_lines: int = 200
    http_allow: list[str] = field(default_factory=list)
    http_timeout: int = 5
    hosts: dict[str, Host] = field(default_factory=dict)
    checks: dict[str, CommandSpec] = field(default_factory=dict)
    actions: dict[str, ActionSpec] = field(default_factory=dict)
    arg_patterns: dict[str, str] = field(default_factory=dict)
    runbooks_dir: Path | None = None
    approval_ttl_minutes: int = 15


def _command(name: str, raw, where: str, read_only: bool) -> CommandSpec:
    if isinstance(raw, str):
        raw = {"command": raw}
    template = str((raw or {}).get("command") or "")
    if not template:
        raise ConfigError(f"{where}: 'command' is required")
    try:
        argv = shlex.split(template)
    except ValueError as exc:
        raise ConfigError(f"{where}: cannot split {template!r}: {exc}") from exc
    for token in argv:
        if SHELL_SYNTAX.search(token):
            raise ConfigError(f"{where}: {token!r}: pipes, redirects and ; are not supported. Commands run without a shell")
    if read_only:
        words = [t for t in argv if t.lower() in WRITE_WORDS]
        if words:
            raise ConfigError(f"{where}: '{words[0]}' looks like a change, not a check. Checks must be read-only; "
                              "put it under actions:, which need human approval")
    placeholders = tuple(dict.fromkeys(p for token in argv for p in PLACEHOLDER.findall(token)))
    return CommandSpec(name, template, tuple(argv), placeholders, str(raw.get("description") or ""))


def load(path: str | Path) -> Settings:
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"{path} not found")
    raw = _expand(yaml.safe_load(path.read_text()) or {})
    base = path.parent

    def rel(p: str) -> Path:
        q = Path(p)
        return q if q.is_absolute() else base / q

    state_dir = rel(raw.get("state_dir") or ".opsprobe")
    limits = raw.get("limits") or {}
    prom, loki, http = raw.get("prometheus") or {}, raw.get("loki") or {}, raw.get("http_check") or {}
    s = Settings(
        base=base, state_dir=state_dir,
        audit_log=rel(raw["audit_log"]) if raw.get("audit_log") else state_dir / "audit.jsonl",
        timeout=int(limits.get("timeout_seconds", 15)),
        max_output=int(limits.get("max_output_chars", 8000)),
        calls_per_minute=int(limits.get("calls_per_minute", 30)),
        redact=[str(r) for r in raw.get("redact") or []],
        prometheus_url=(prom.get("url") or "").rstrip("/") or None,
        prom_max_minutes=int(prom.get("max_range_minutes", 1440)),
        prom_max_series=int(prom.get("max_series", 30)),
        loki_url=(loki.get("url") or "").rstrip("/") or None,
        loki_max_minutes=int(loki.get("max_range_minutes", 360)),
        loki_max_lines=int(loki.get("max_lines", 200)),
        http_allow=[str(a) for a in http.get("allow") or []],
        http_timeout=int(http.get("timeout_seconds", 5)),
        runbooks_dir=rel(raw["runbooks"]) if raw.get("runbooks") else None,
        approval_ttl_minutes=int((raw.get("approvals") or {}).get("ttl_minutes", 15)),
    )
    for pattern in s.redact:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{path} redact: invalid regex {pattern!r}: {exc}") from exc

    s.arg_patterns = {**DEFAULT_ARG_PATTERNS, **{str(k): str(v) for k, v in (raw.get("args") or {}).items()}}
    for name, pattern in s.arg_patterns.items():
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{path} args.{name}: invalid regex {pattern!r}: {exc}") from exc

    for name, spec in (raw.get("checks") or {}).items():
        s.checks[name] = _command(name, spec, f"{path} checks.{name}", read_only=True)
    for name, spec in (raw.get("actions") or {}).items():
        spec = spec or {}
        hosts = tuple(spec.get("hosts") or ())
        if not hosts:
            raise ConfigError(f"{path} actions.{name}: list the hosts it may run on (hosts: [...])")
        s.actions[name] = ActionSpec(_command(name, spec, f"{path} actions.{name}", read_only=False), hosts)

    for name, h in (raw.get("hosts") or {}).items():
        h = h or {}
        where = f"{path} hosts.{name}"
        executor = h.get("executor", "ssh")
        if executor not in EXECUTORS:
            raise ConfigError(f"{where}: executor must be one of {', '.join(EXECUTORS)}")
        if executor == "docker" and not h.get("container"):
            raise ConfigError(f"{where}: docker hosts need 'container'")
        if executor == "ssh" and not h.get("address"):
            raise ConfigError(f"{where}: ssh hosts need 'address'")
        checks = tuple(h["checks"]) if h.get("checks") is not None else None
        for c in checks or ():
            if c not in s.checks:
                raise ConfigError(f"{where}: unknown check {c!r}")
        s.hosts[name] = Host(name, executor, h.get("container"), h.get("address"), h.get("user"),
                             int(h["port"]) if h.get("port") else None, h.get("key_file"), checks, str(h.get("description") or ""))

    for name, action in s.actions.items():
        for host in action.hosts:
            if host not in s.hosts:
                raise ConfigError(f"{path} actions.{name}: unknown host {host!r}")
    for spec in list(s.checks.values()) + [a.command for a in s.actions.values()]:
        for p in spec.placeholders:
            if p not in s.arg_patterns:
                raise ConfigError(f"{path}: {spec.name} uses {{{p}}} but args.{p} (an allowed-values regex) is not defined")
    return s
