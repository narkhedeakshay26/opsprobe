import json

import pytest

from opsprobe.config import ConfigError, load
from opsprobe.executors import full_argv
from opsprobe.config import Host
from opsprobe.guard import Denied, RateLimiter, Redactor, truncate
from opsprobe.tools import url_allowed


@pytest.mark.parametrize("raw,leak", [
    ("password=hunter2", "hunter2"),
    ('api_key: "abc def"', "abc def"),
    ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"),
    ("key AKIAABCDEFGHIJKLMNOP here", "AKIAABCDEFGHIJKLMNOP"),
    ("https://admin:s3cret@db.example.test/x", "s3cret"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "dozjgNryP4J3jVmNHl0w5N"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
])
def test_redaction(raw, leak):
    text, n = Redactor().redact(raw)
    assert leak not in text and n >= 1


def test_custom_redaction():
    text, _ = Redactor([r"sk_demo_[a-z0-9]+"]).redact("using sk_demo_abc123 now")
    assert "sk_demo_abc123" not in text


def test_truncate():
    assert truncate("abc", 10) == "abc"
    assert truncate("x" * 20, 10).startswith("x" * 10) and "10 more characters" in truncate("x" * 20, 10)


def test_rate_limiter():
    rl = RateLimiter(2)
    rl.check()
    rl.check()
    with pytest.raises(Denied, match="rate limit"):
        rl.check()


def test_ssh_quotes_every_argument():
    host = Host("h", "ssh", address="10.0.0.1", user="probe", port=2222, key_file="/k")
    argv = full_argv(host, ["echo", "a b", "$(id)"])
    assert argv[:2] == ["ssh", "-o"] and "StrictHostKeyChecking=yes" in argv
    assert argv[-1] == "echo 'a b' '$(id)'"


@pytest.mark.parametrize("snippet,message", [
    ('checks: {bad: "rm -rf /tmp/x"}', "looks like a change"),
    ('checks: {bad: "sudo cat /etc/shadow"}', "looks like a change"),
    ('checks: {bad: "cat /etc/hosts | grep x"}', "without a shell"),
    ('checks: {bad: "cat {file}"}', "args.file"),
    ('hosts: {h: {executor: docker}}', "container"),
    ('hosts: {h: {executor: telnet}}', "executor"),
    ('actions: {a: {command: "reboot"}}', "hosts"),
])
def test_unsafe_config_is_refused(tmp_path, snippet, message):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(snippet + "\n")
    with pytest.raises(ConfigError, match=message):
        load(cfg)


def test_injection_and_allowlists(box):
    assert box.run_check("box", "hello", {"name": "world"}).splitlines()[1] == "hello world"
    assert box.run_check("box", "hello", {"name": "x; rm -rf /"}).startswith("DENIED: argument name=")
    assert box.run_check("box", "hello", {"name": "ok", "extra": "1"}).startswith("DENIED")
    assert box.run_check("box", "hello", {}).startswith("DENIED: 'hello' needs")
    assert box.run_check("nope", "hello", {"name": "a"}).startswith("DENIED: host 'nope'")
    assert box.run_check("limited", "hello", {"name": "a"}).startswith("DENIED: check 'hello' is not allowed on limited")
    assert box.run_check("box", "missing").startswith("DENIED: check 'missing'")
    assert box.http_check("http://evil.example/").startswith("DENIED")
    assert box.http_check("file:///etc/passwd").startswith("DENIED: only http")


def test_secrets_never_reach_output_or_audit(box):
    out = box.run_check("box", "secret")
    assert "hunter2" not in out and "AKIAABCDEFGHIJKLMNOP" not in out
    audit = box.audit.path.read_text()
    assert "hunter2" not in audit
    last = json.loads(audit.splitlines()[-1])
    assert last["redactions"] >= 2 and last["outcome"] == "ok"


def test_every_call_is_audited(box):
    box.run_check("box", "kernel")
    box.run_check("nope", "kernel")
    records = box.audit.tail(10)
    assert [r["outcome"] for r in records][-2:] == ["ok", "denied"]
    assert {"ts", "tool", "target", "args", "ms", "chars"} <= set(records[-1])


@pytest.mark.parametrize("url,pattern,ok", [
    # legit
    ("https://a.internal.example/health", "https://*.internal.example/health", True),
    ("https://A.Internal.Example/health", "https://*.internal.example/health", True),
    ("http://localhost:8082/health", "http://localhost:8082/*", True),
    ("http://localhost:8082/", "http://localhost:8082/*", True),
    ("http://localhost:8082", "http://localhost:8082/*", True),
    ("http://localhost:8082/api/v1/status?x=1", "http://localhost:8082/*", True),
    ("http://localhost:8081/api", "http://localhost:8081/api/*", True),
    ("http://localhost:8081/api/x/y", "http://localhost:8081/api/*", True),
    ("https://web-1.internal.example/v2/health", "https://web-*.internal.example/*/health", True),
    # fnmatch bypasses: '*' crossing '/' or '.' in the host
    ("https://evil.example/x.internal.example/health", "https://*.internal.example/health", False),
    ("https://a.b.internal.example/health", "https://*.internal.example/health", False),
    ("https://internal.example/health", "https://*.internal.example/health", False),
    ("https://evil.example/?.internal.example/health", "https://*.internal.example/health", False),
    ("https://a.internal.example.evil.example/health", "https://*.internal.example/health", False),
    # scheme, port, path, query
    ("http://a.internal.example/health", "https://*.internal.example/health", False),
    ("https://a.internal.example:8443/health", "https://*.internal.example/health", False),
    ("http://localhost:9999/health", "http://localhost:8082/*", False),
    ("https://a.internal.example/health/x", "https://*.internal.example/health", False),
    ("https://a.internal.example/health?debug=1", "https://*.internal.example/health", False),
    ("http://localhost:8081/apix", "http://localhost:8081/api/*", False),
    ("http://localhost:8081/api/../admin", "http://localhost:8081/api/*", False),
    ("http://localhost:8081/api/%2e%2e/admin", "http://localhost:8081/api/*", False),
    ("https://a.internal.example/x/y/health", "https://*.internal.example/*/health", False),
    # credentials
    ("http://user:pass@localhost:8082/health", "http://localhost:8082/*", False),
    ("http://localhost:8082@evil.example/health", "http://localhost:8082/*", False),
])
def test_url_allowlist_matches_by_component(url, pattern, ok):
    assert url_allowed(url, pattern) is ok


def test_http_check_refuses_bypasses_and_userinfo(box):
    box.s.http_allow = ["https://*.internal.example/health"]
    assert box.http_check("https://evil.example/x.internal.example/health").startswith("DENIED: https://evil.example")
    assert box.http_check("https://a.b.internal.example/health").startswith("DENIED")
    assert box.http_check("https://user:pw@a.internal.example/health").startswith("DENIED: URLs with credentials")
