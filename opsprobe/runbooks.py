"""Runbooks as tools: a Markdown runbook whose ```probe blocks opsprobe can run, step by step.

    ---
    title: Checkout is failing orders
    params:
      service: "checkout|payments"      # allowed values (regex)
    ---
    Use this when ...

    ## 1. Is it answering?
    ```probe
    http_check url=http://localhost:8081/health
    ```

Each probe line is one opsprobe tool call, written `tool key=value ...` (quote values with spaces).
The probes go through exactly the same guardrails as the agent's own calls.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

FRONT_MATTER = re.compile(r"\A---\n(.*?)\n---\n", re.S)


@dataclass
class Step:
    title: str
    text: str = ""
    probes: list[str] = field(default_factory=list)


@dataclass
class Runbook:
    name: str
    title: str
    intro: str
    params: dict[str, str]
    steps: list[Step]


def parse(path: Path) -> Runbook:
    text = path.read_text()
    meta: dict = {}
    m = FRONT_MATTER.match(text)
    if m:
        meta = yaml.safe_load(m.group(1)) or {}
        text = text[m.end():]
    title = meta.get("title")
    intro_lines: list[str] = []
    steps: list[Step] = []
    in_probe = False
    in_fence = False
    for line in text.splitlines():
        stripped = line.strip()
        if in_probe:
            if stripped.startswith("```"):
                in_probe = False
            elif stripped and not stripped.startswith("#"):
                steps[-1].probes.append(stripped) if steps else None
            continue
        if stripped.startswith("```probe"):
            in_probe = True
            if not steps:
                steps.append(Step(title="Checks"))
            continue
        if stripped.startswith("```"):
            in_fence = not in_fence
        if not in_fence and line.startswith("# ") and not title:
            title = line[2:].strip()
            continue
        if not in_fence and line.startswith("## "):
            steps.append(Step(title=line[3:].strip()))
            continue
        target = steps[-1] if steps else None
        if target is None:
            intro_lines.append(line)
        else:
            target.text += line + "\n"
    return Runbook(name=path.stem, title=title or path.stem, intro="\n".join(intro_lines).strip(),
                   params={str(k): str(v) for k, v in (meta.get("params") or {}).items()},
                   steps=[Step(s.title, s.text.strip(), s.probes) for s in steps])


class Library:
    def __init__(self, directory: Path | None):
        self.runbooks: dict[str, Runbook] = {}
        self.errors: list[str] = []
        if directory and directory.is_dir():
            for path in sorted(directory.glob("*.md")):
                try:
                    rb = parse(path)
                    self.runbooks[rb.name] = rb
                except Exception as exc:  # noqa: BLE001
                    self.errors.append(f"{path.name}: {exc}")


def fill(text: str, params: dict[str, str]) -> str:
    for key, value in params.items():
        text = text.replace("{" + key + "}", value)
    return text
