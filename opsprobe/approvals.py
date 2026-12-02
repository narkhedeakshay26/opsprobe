"""Human approval for anything that changes something.

The agent can only REQUEST an action. A person approves it out of band (`opsprobe approve <id>`
in a terminal), and the approval is bound to the exact command on the exact host, including where
that host points (executor, address, container, user, port, key file): if the config changes in
between, or someone tries to reuse it, it is refused. One approval = one execution.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import secrets
import threading
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import Host


def host_target(host: Host) -> str:
    """Canonical form of where a host's commands actually go. Part of the approval digest, so
    repointing a host (new address, container, user, port or key) voids approvals made before."""
    return json.dumps({"executor": host.executor, "container": host.container, "address": host.address,
                       "user": host.user, "port": host.port, "key_file": host.key_file}, sort_keys=True)


def digest(action: str, host: str, argv: list[str], target: str) -> str:
    return hashlib.sha256(json.dumps([action, host, target, argv]).encode()).hexdigest()


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


@dataclass
class Request:
    id: str
    action: str
    host: str
    args: dict
    argv: list
    reason: str
    created: str
    expires: str
    digest: str
    status: str = "pending"        # pending | approved | denied | used
    decided_by: str | None = None
    decided_at: str | None = None
    result: str | None = None

    @property
    def expired(self) -> bool:
        return _now() > dt.datetime.fromisoformat(self.expires)


class ApprovalStore:
    def __init__(self, path: Path, ttl_minutes: int):
        self.path = path
        self.ttl = dt.timedelta(minutes=ttl_minutes)
        self.lock = threading.Lock()

    def _load(self) -> dict[str, dict]:
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text() or "{}")

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        os.replace(tmp, self.path)

    def create(self, action: str, host: str, args: dict, argv: list[str], reason: str, target: str) -> Request:
        now = _now()
        req = Request(id=secrets.token_hex(4), action=action, host=host, args=args, argv=argv, reason=reason,
                      created=now.isoformat(timespec="seconds"), expires=(now + self.ttl).isoformat(timespec="seconds"),
                      digest=digest(action, host, argv, target))
        with self.lock:
            data = self._load()
            data[req.id] = asdict(req)
            self._save(data)
        return req

    def get(self, request_id: str) -> Request | None:
        raw = self._load().get(request_id)
        return Request(**raw) if raw else None

    def update(self, req: Request) -> None:
        with self.lock:
            data = self._load()
            data[req.id] = asdict(req)
            self._save(data)

    def decide(self, request_id: str, approve: bool, who: str) -> Request:
        req = self.get(request_id)
        if req is None:
            raise KeyError(f"no request {request_id}")
        if req.status != "pending":
            raise ValueError(f"request {request_id} is already {req.status}")
        if req.expired:
            raise ValueError(f"request {request_id} expired at {req.expires}")
        req.status = "approved" if approve else "denied"
        req.decided_by, req.decided_at = who, _now().isoformat(timespec="seconds")
        self.update(req)
        return req

    def pending(self) -> list[Request]:
        return [r for r in (Request(**v) for v in self._load().values()) if r.status == "pending" and not r.expired]
