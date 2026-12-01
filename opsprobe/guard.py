"""The guardrails every tool call passes through: rate limit, redaction, output cap, audit log."""
from __future__ import annotations

import collections
import datetime as dt
import json
import re
import threading
import time
from pathlib import Path


class Denied(Exception):
    """A request outside what the config allows. The message tells the agent what IS allowed."""


# Secrets that must never reach the model or the audit log.
SECRET_PATTERNS = [
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", "[REDACTED PRIVATE KEY]"),
    (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED AWS KEY]"),
    (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "[REDACTED JWT]"),
    (r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{16,}", r"\1 [REDACTED]"),
    (r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)",
     r"\1\2[REDACTED]"),
    (r"(://[^:/\s@]+:)[^@/\s]+@", r"\1[REDACTED]@"),  # user:password@ in URLs
]


class Redactor:
    def __init__(self, extra: list[str] | None = None):
        self.rules = [(re.compile(p), r) for p, r in SECRET_PATTERNS]
        self.rules += [(re.compile(p), "[REDACTED]") for p in extra or []]

    def redact(self, text: str) -> tuple[str, int]:
        total = 0
        for rx, replacement in self.rules:
            text, n = rx.subn(replacement, text)
            total += n
        return text, total


def truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[... {len(text) - limit} more characters cut. Narrow the query or lower the line count.]"


class RateLimiter:
    """At most `per_minute` calls in any rolling 60 seconds, so a looping agent can't hammer production."""

    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self.calls: collections.deque[float] = collections.deque()
        self.lock = threading.Lock()

    def check(self) -> None:
        now = time.monotonic()
        with self.lock:
            while self.calls and self.calls[0] < now - 60:
                self.calls.popleft()
            if len(self.calls) >= self.per_minute:
                raise Denied(f"rate limit: at most {self.per_minute} calls per minute. Wait, and make fewer, more targeted calls.")
            self.calls.append(now)


class Audit:
    """Append-only JSON lines: one record per tool call, approval and decision."""

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()

    def write(self, record: dict) -> None:
        record = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), **record}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.lock, self.path.open("a") as fh:
            fh.write(json.dumps(record, sort_keys=False) + "\n")

    def tail(self, n: int) -> list[dict]:
        if not self.path.exists():
            return []
        lines = self.path.read_text().splitlines()[-n:]
        return [json.loads(line) for line in lines if line.strip()]
