# Writing runbooks

A runbook is a normal Markdown file in the `runbooks:` directory, with ```` ```probe ```` blocks that
opsprobe can execute. The agent runs it with `run_runbook`. Every probe goes through the same
guardrails as the agent's own calls, and the agent gets back your guidance text together with the results.

**Why bother:** an agent left alone improvises. A runbook makes it investigate the way your team
does, in the right order, and it gives a human reviewer a predictable transcript.

## Format

````markdown
---
title: Disk filling up on {host}
params:
  host: "web-1|web-2"          # every parameter needs an allowed-values regex
---
Use this when a disk alert fires. One line here is shown in list_runbooks.

## 1. How full, and which mount?
```probe
run_check host={host} check=disk
```
Over 90% on / is urgent; /var/log growing usually means a chatty service.

## 2. Is anything logging errors in a loop?
```probe
loki_search minutes=30 limit=20 query='{host="{host}"} |= "error"'
```

## What to do
- Log volume: request `rotate_logs` on {host}.
- Anything else: escalate with steps 1–2 as evidence.
````

## Rules

- **One probe per line**, written `tool key=value ...`. Quote values with spaces using single quotes
  (PromQL and LogQL usually need them).
- Probe tools: `prom_query`, `loki_search`, `http_check`, `run_check`. For `run_check`, keys other than
  `host` and `check` become the check's arguments.
- `{param}` is replaced everywhere: title, text and probes. Values must match the param's regex.
- Runbooks can't run actions. Put the `request_action` the agent should make in the text, so it
  still goes through approval.
- End with a **"What to do"** section that maps findings to next steps. It's the part the agent uses most.

Check that all runbooks parse with `opsprobe check`. Run one yourself with
`opsprobe call run_runbook name=<file name without .md> <param>=<value>`.
