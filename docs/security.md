# Security model

opsprobe assumes the agent is **helpful but fallible**: it may misread a situation, pick the wrong
host, loop, or be steered by text it read in a log line (prompt injection). The design goal is that
**none of those mistakes can change a system without a person approving the exact change.**

## Layers, in the order a call passes them

1. **Rate limit.** At most `limits.calls_per_minute` calls in any rolling minute.
2. **Allowlists.** Hosts, checks per host, actions per host, HTTP URL patterns (see below),
   Prometheus/Loki ranges. Anything else is refused with a message listing what is allowed.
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
           id, exact argv, host, reason, expiry,
           sha256(action, host, host target, argv)
person: opsprobe approve <id>    (shows the exact command and host first)
agent: execute_approved(id)
         → refused unless: status approved, not expired, not used,
           and the command AND host target rebuilt from the CURRENT config
           give the same sha256
         → marked "used" before it runs, so it can never run twice
```

- **The approval covers where the command runs, not just the host's name.** The host target is a
  canonical JSON of the host's `executor`, `address`, `container`, `user`, `port` and `key_file`. If
  someone edits any of them after approval (say `web-1` now points at a different address), the
  digest no longer matches and `execute_approved` refuses: *"the command no longer matches what was
  approved"*. Approvals stored by older versions, whose digest has no host target, fail the same way.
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

## HTTP allowlist

`http_check.allow` patterns are not matched as one string: the URL and the pattern are parsed
(`urllib.parse.urlsplit`) and compared part by part, so a `*` can never stretch from the host into
the path or across hosts.

| Part | Rule |
|---|---|
| Scheme | must be equal (`http` or `https`) |
| Host | exact, or a glob where `*` matches letters, digits, `-` and `_` inside **one** label: `*.internal.example` matches `a.internal.example`, not `a.b.internal.example`, not `internal.example`, and not `evil.example/x.internal.example` |
| Port | must be equal; a missing port means the scheme default (80/443) |
| Path | a trailing `/*` means "this path and anything under it" (`/api/*` matches `/api`, `/api/x/y`, not `/apix`); any other `*` stays inside one segment. Without a trailing `/*`, the path and the query string must match exactly |
| Refused outright | credentials in the URL (`user:pass@host`), `.` or `..` path segments (also percent-encoded) |

**Redirects are never followed.** An allowlisted endpoint could otherwise send the check to any
host. A 3xx comes back as `HTTP 302 ...` plus `redirect to <Location> (not followed)`. The agent can
call `http_check` on that URL, and it is allowed only if it is allowlisted too.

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
