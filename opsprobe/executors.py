"""Where a command runs: on this machine, inside a container, or on a host over SSH.

Commands are argument lists, never shell strings. For SSH (where the remote side does use a
shell) every argument is quoted, so validated values stay single arguments.
"""
from __future__ import annotations

import shlex
import subprocess

from .config import Host


def full_argv(host: Host, argv: list[str]) -> list[str]:
    if host.executor == "local":
        return list(argv)
    if host.executor == "docker":
        return ["docker", "exec", str(host.container), *argv]
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes"]
    if host.key_file:
        cmd += ["-i", host.key_file]
    if host.port:
        cmd += ["-p", str(host.port)]
    target = f"{host.user}@{host.address}" if host.user else str(host.address)
    return cmd + [target, "--", " ".join(shlex.quote(a) for a in argv)]


def execute(host: Host, argv: list[str], timeout: int) -> tuple[int, str]:
    full = full_argv(host, argv)
    try:
        proc = subprocess.run(full, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"no answer within {timeout}s") from exc
    except FileNotFoundError as exc:
        raise RuntimeError(f"'{full[0]}' is not installed on the machine running opsprobe") from exc
    out = proc.stdout
    if proc.stderr.strip():
        out += ("" if not out or out.endswith("\n") else "\n") + proc.stderr
    return proc.returncode, out
