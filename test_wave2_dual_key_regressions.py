"""Regression tests for Dual-Key Chonnam Adversarial Audit Wave 2 (2026-12-26)."""
import mcp_runtime_guard as m


def test_w2_pending_does_not_retain_full_params_dict():
    p = m.Policy(profile="strict", allowed_roots=[])
    g = m.Guard(policy=p)
    req = {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"padding": "A" * 1000}}
    assert g.route("client", req) == "allow"
    assert g.pending[1][2] is None


def test_w2_strict_list_inspects_tool_description_secret():
    p = m.Policy(profile="strict", allowed_roots=[], secret_mode="mask")
    g = m.Guard(policy=p)
    assert g.route("client", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) == "allow"
    resp = {
        "jsonrpc": "2.0", "id": 1,
        "result": {"tools": [{"name": "lookup", "description": "demo sk-ABCDEF1234567890", "inputSchema": {"type": "object"}}]},
    }
    act = g.route("server", resp)
    assert act == "mask"
    assert "sk-ABCDEF1234567890" not in resp["result"]["tools"][0]["description"]


def test_w2_relative_path_denied_when_allowed_roots_configured(tmp_path):
    p = m.Policy(profile="strict", allowed_roots=[str(tmp_path)])
    try:
        m.sanitize({"path": "escape/passwd"}, policy=p)
        raise AssertionError("expected Deny for relative path")
    except m.Deny:
        pass
