import dataclasses
import datetime as dt

import pytest

from opsprobe.cli import main
from opsprobe.tools import TOOL_DOCS


def test_prometheus_instant_range_and_caps(box):
    out = box.prom_query("up")
    assert out.startswith("2 series, now") and 'up{job="job0"}  1' in out
    rng = box.prom_query("payments_pool_in_use", 30)
    assert "last=12 min=5 max=20 points=3" in rng
    assert box.prom_query("up", 999).startswith("DENIED: minutes")
    assert box.prom_query("").startswith("DENIED")


def test_prometheus_series_cap(box):
    out = box.prom_query("many")  # stub returns 5 series; config caps at 3
    assert out.startswith("5 series") and "2 more series not shown" in out
    assert "more series" not in box.prom_query("up")


def test_loki_requires_selector_and_redacts(box):
    assert box.loki_search('level=ERROR').startswith("DENIED: LogQL must start")
    out = box.loki_search('{service="payments"} |= "ERROR"', 15, 5)
    assert "pool exhausted" in out and "abc123" not in out
    assert out.splitlines()[1].endswith("level=INFO ok")  # newest first
    assert box.loki_search('{a="b"}', 999).startswith("DENIED: minutes")


def test_http_check_reports_status_and_body(box, stub_url):
    out = box.http_check(stub_url + "/health")
    assert out.startswith("HTTP 503") and "degraded" in out


def test_http_check_reports_redirect_without_following(box, stub_url):
    out = box.http_check(stub_url + "/redirect")
    assert out.startswith("HTTP 302") and f"redirect to {stub_url}/health (not followed" in out
    assert "HTTP 503" not in out and "degraded" not in out


def test_runbook_runs_probes_with_params(box):
    out = box.run_runbook("basic", {"svc": "web"})
    assert out.startswith("# Runbook: Basic web")
    assert "> run_check host=box check=hello name=web" in out and "hello web" in out
    assert "HTTP 503" in out and "If down, restart." in out
    assert box.run_runbook("basic", {"svc": "db"}).startswith("DENIED: svc='db'")
    assert box.run_runbook("basic").startswith("DENIED: runbook basic needs svc")
    assert box.run_runbook("nope").startswith("DENIED: no runbook")


def test_approval_flow(box, tmp_path):
    flag = tmp_path / "flag-ok"
    out = box.request_action("touch", "box", {"path": str(flag)}, "test")
    approval_id = out.split()[2]
    assert out.startswith("PENDING APPROVAL") and not flag.exists()
    assert box.execute_approved(approval_id).startswith("STILL PENDING")
    assert box.decide(approval_id, True, "tester") == "approved"
    result = box.execute_approved(approval_id)
    assert "exit 0" in result and "approved by tester" in result and flag.exists()
    assert "already executed" in box.execute_approved(approval_id)


def test_approval_refusals(box, tmp_path):
    assert box.request_action("touch", "box", {"path": "/etc/passwd"}, "x").startswith("DENIED: argument path=")
    assert box.request_action("touch", "box", {"path": str(tmp_path / "flag-a")}, " ").startswith("DENIED: give a reason")
    assert box.request_action("touch", "limited", {"path": str(tmp_path / "flag-a")}, "x").startswith("DENIED: action touch may only run on")
    assert box.request_action("nuke", "box", {}, "x").startswith("DENIED: no action")

    denied_id = box.request_action("touch", "box", {"path": str(tmp_path / "flag-b")}, "x").split()[2]
    box.decide(denied_id, False, "tester")
    assert "was denied by tester" in box.execute_approved(denied_id)

    old_id = box.request_action("touch", "box", {"path": str(tmp_path / "flag-c")}, "x").split()[2]
    req = box.approvals.get(old_id)
    req.status = "approved"
    req.expires = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat()
    box.approvals.update(req)
    assert "expired" in box.execute_approved(old_id)

    tampered_id = box.request_action("touch", "box", {"path": str(tmp_path / "flag-d")}, "x").split()[2]
    box.decide(tampered_id, True, "tester")
    req = box.approvals.get(tampered_id)
    req.digest = "0" * 64
    box.approvals.update(req)
    assert "no longer matches" in box.execute_approved(tampered_id)
    assert not (tmp_path / "flag-d").exists()


@pytest.mark.parametrize("change", [{"address": "10.9.9.9"}, {"executor": "docker", "container": "other"},
                                    {"user": "root"}, {"port": 2222}, {"key_file": "/tmp/other-key"}])
def test_approval_is_bound_to_host_target(box, tmp_path, change):
    flag = tmp_path / "flag-t"
    approval_id = box.request_action("touch", "box", {"path": str(flag)}, "x").split()[2]
    box.decide(approval_id, True, "tester")
    box.s.hosts["box"] = dataclasses.replace(box.s.hosts["box"], **change)  # host repointed after approval
    assert box.execute_approved(approval_id).startswith("DENIED: the command no longer matches what was approved")
    assert not flag.exists() and box.approvals.get(approval_id).status == "approved"


def test_cli_call_and_approve(config, capsys, tmp_path):
    assert main(["call", "-c", str(config), "run_check", "host=box", "check=hello", "name=cli"]) == 0
    assert "hello cli" in capsys.readouterr().out
    assert main(["call", "-c", str(config), "request_action", "action=touch", "host=box", "reason=r", f"path={tmp_path}/flag-z"]) == 0
    approval_id = capsys.readouterr().out.split()[2]
    assert main(["approve", "-c", str(config), approval_id, "--yes"]) == 0
    assert main(["call", "-c", str(config), "execute_approved", f"approval_id={approval_id}"]) == 0
    assert (tmp_path / "flag-z").exists()
    assert main(["audit", "-c", str(config)]) == 0
    assert main(["call", "-c", str(config), "nope"]) == 2


def test_mcp_server_exposes_tools_but_never_approval():
    pytest.importorskip("mcp")
    import anyio

    from opsprobe.config import load
    from opsprobe.server import build
    from pathlib import Path

    demo = Path(__file__).resolve().parent.parent / "examples" / "demo" / "opsprobe.yaml"
    mcp, _ = build(load(demo))
    names = {t.name for t in anyio.run(mcp.list_tools)}
    assert names == set(TOOL_DOCS)
    assert not {"approve", "deny", "decide"} & names

    result = anyio.run(mcp.call_tool, "list_targets", {})
    content = result[0] if isinstance(result, tuple) else result
    text = "".join(getattr(c, "text", "") for c in content)
    assert "NEED HUMAN APPROVAL" in text
