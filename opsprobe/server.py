"""The MCP server: exposes the Toolbox to any MCP client (Claude Code, Claude Desktop, ...).

There is deliberately no tool to approve or deny an action: approval only happens through the
`opsprobe approve` command, run by a person.
"""
from __future__ import annotations

from .config import Settings
from .tools import TOOL_DOCS, Toolbox

INSTRUCTIONS = """\
You are connected to opsprobe, a guarded diagnostics gateway for production systems.
- Call list_targets first; you can only reach what it lists.
- If a runbook matches the problem, run it before improvising.
- Prefer narrow queries (one service, short time ranges, aggregated PromQL).
- Everything is read-only. To change something, call request_action, show the user the approval id
  and the exact command, and wait. Never claim an action ran until execute_approved says so.
- Base conclusions on tool output, and quote the evidence (metric values, log lines) you used.
"""


def build(settings: Settings):
    from mcp.server.fastmcp import FastMCP

    box = Toolbox(settings)
    mcp = FastMCP("opsprobe", instructions=INSTRUCTIONS)

    @mcp.tool(description=TOOL_DOCS["list_targets"])
    def list_targets() -> str:
        return box.list_targets()

    @mcp.tool(description=TOOL_DOCS["prom_query"])
    def prom_query(query: str, minutes: int = 0) -> str:
        return box.prom_query(query, minutes)

    @mcp.tool(description=TOOL_DOCS["loki_search"])
    def loki_search(query: str, minutes: int = 15, limit: int = 50) -> str:
        return box.loki_search(query, minutes, limit)

    @mcp.tool(description=TOOL_DOCS["http_check"])
    def http_check(url: str) -> str:
        return box.http_check(url)

    @mcp.tool(description=TOOL_DOCS["run_check"])
    def run_check(host: str, check: str, args: dict[str, str] | None = None) -> str:
        return box.run_check(host, check, args)

    @mcp.tool(description=TOOL_DOCS["list_runbooks"])
    def list_runbooks() -> str:
        return box.list_runbooks()

    @mcp.tool(description=TOOL_DOCS["run_runbook"])
    def run_runbook(name: str, params: dict[str, str] | None = None) -> str:
        return box.run_runbook(name, params)

    @mcp.tool(description=TOOL_DOCS["request_action"])
    def request_action(action: str, host: str, reason: str, args: dict[str, str] | None = None) -> str:
        return box.request_action(action, host, args, reason)

    @mcp.tool(description=TOOL_DOCS["execute_approved"])
    def execute_approved(approval_id: str) -> str:
        return box.execute_approved(approval_id)

    return mcp, box


def serve(settings: Settings, transport: str = "stdio", host: str = "127.0.0.1", port: int = 8765) -> None:
    mcp, _ = build(settings)
    if transport == "http":
        mcp.settings.host, mcp.settings.port = host, port
        mcp.run(transport="streamable-http")
    else:
        mcp.run()
