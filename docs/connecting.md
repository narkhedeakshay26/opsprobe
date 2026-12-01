# Connecting an MCP client

opsprobe speaks MCP over **stdio** (the client starts it) or **streamable HTTP** (it runs as a service).

## Claude Code

```bash
claude mcp add opsprobe -- opsprobe serve -c /absolute/path/to/opsprobe.yaml
claude mcp list            # opsprobe should show as connected
```

Then ask in a session, for example: *"Use opsprobe to find out why checkout is failing."*

## Claude Desktop

Add this to `claude_desktop_config.json` (Settings → Developer → Edit Config), then restart the app:

```json
{
  "mcpServers": {
    "opsprobe": {
      "command": "opsprobe",
      "args": ["serve", "-c", "/absolute/path/to/opsprobe.yaml"]
    }
  }
}
```

If `opsprobe` isn't on the app's PATH, use the full path of the executable (`which opsprobe`).

## As a shared service (HTTP)

```bash
opsprobe serve -c opsprobe.yaml --transport http --host 127.0.0.1 --port 8765
# MCP endpoint: http://127.0.0.1:8765/mcp
```

Keep it on localhost or behind an authenticating reverse proxy. The HTTP transport has no
authentication of its own, and anyone who can reach it can use the tools (read-only, but still).

## Check what the agent will see

```bash
opsprobe tools                          # tool descriptions
opsprobe call -c opsprobe.yaml list_targets
```
