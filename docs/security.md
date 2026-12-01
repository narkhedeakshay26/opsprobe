# Security model

opsprobe assumes the agent is **helpful but fallible**: it may misread a situation, pick the wrong
host, loop, or be steered by text it read in a log line (prompt injection). The design goal is that
**none of those mistakes can change a system without a person approving the exact change.**

## Layers, in the order a call passes them

1. **Rate limit.** At most `limits.calls_per_minute` calls in any rolling minute.
2. **Allowlists.** Hosts, checks per host, actions per host, HTTP URL globs, Prometheus/Loki ranges.
   Anything else is refused with a message listing what is allowed.
3. **Argument validation.** Every `{placeholder}` has a regex in `args:`, and values must match it
   *fully*. Unknown or missing arguments are refused.
4. **No shell.** Command templates are split into arguments when the config loads, and values are
   substituted inside single arguments. Pipes, redirects and `;` in templates are rejected at load.
   Over SSH, where the remote side uses a shell, every argument is quoted with `shlex.quote`.
5. **Read-only checks.** A check whose command contains a write word (`rm`, `mv`, `sudo`, `kill`,
   `restart`, `stop`, `curl`, `docker`, `kubectl`, …) is refused when the config loads. Changes belong
   under `actions:`.
6. **Redaction.** Every output, and the arguments in the audit log, pass through secret patterns
   before leaving opsprobe. Add your own under `redact:`.
7. **Output cap.** Per call, so one huge log can't flood the model's context.
8. **Audit.** One JSON line per call: time, tool, target, arguments (redacted), outcome
   (`ok`/`denied`/`error`), duration, output size, redaction count, approval id.

## Approvals

```
agent: request_action(action, host, args, reason)
         → validated like any call, then stored as PENDING with:
           id, exact argv, host, reason, expiry, sha256(action, host, argv)
person: opsprobe approve <id>    (shows the exact command and host first)
agent: execute_approved(id)
         → refused unless: status approved, not expired, not used,
           and the command rebuilt from the CURRENT config has the same sha256
         → marked "used" before it runs, so it can never run twice
```

- **No MCP tool can approve or deny.** The only approval path is the CLI.
- The request records `decided_by` (the OS user who approved) for the audit trail.
- **Approvals expire** after `approvals.ttl_minutes` (default 15).

### Keep the approval channel out of the agent's reach

opsprobe can't stop a *different* tool from running `opsprobe approve`. If you give the same agent
an unrestricted shell on the machine and as the user that can write `state_dir`, it could approve its
own request. Do one of:

- run opsprobe on a separate host or container, with `state_dir` only writable by opsprobe's user and the approvers;
- don't give the agent general shell access while it has opsprobe;
- run the agent's shell as a user without write access to `state_dir`.

## Prompt injection

Log lines and HTTP bodies are attacker-influenced text that the model reads. opsprobe can't stop a
model from *believing* a log line, but it limits what a fooled model can **do**: it can only make more
read-only calls inside the allowlists, or request an action that a person sees verbatim before it runs.

## Host accounts

Use a dedicated account (e.g. `probe`) on every SSH host:

- read access to the logs and status you list in `checks:`;
- for each action, one narrow sudo rule, e.g.
  `probe ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx.service`;
- SSH runs with `BatchMode=yes` and `StrictHostKeyChecking=yes`, so populate `known_hosts` first.
