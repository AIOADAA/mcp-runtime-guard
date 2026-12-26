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


def test_w2p2_strict_wrapper_parser_and_empty_pin(tmp_path):
    import json

    import mcp_runtime_guard as mrg

    fake_pin = tmp_path / "empty.pin"
    fake_pin.write_text("{}", encoding="utf-8")
    assert mrg._pin_status(fake_pin) == "empty"

    # Python -c impersonation carrying fake wrapper markers MUST be rejected
    spoof = {
        "command": "python3",
        "args": [
            "-c",
            "import server; server.main()",
            "-m",
            "mcp_runtime_guard",
            "proxy",
            "--pin",
            str(fake_pin),
            "--",
            "server",
        ],
    }
    assert mrg._is_wrapped(spoof) is False
    assert mrg._wrapper_original(spoof) is None

    # Legitimate module invocation with `--` MUST pass
    legit = {
        "command": "python3",
        "args": [
            "-I",
            "-m",
            "mcp_runtime_guard",
            "proxy",
            "--pin",
            str(fake_pin),
            "--",
            "npx",
            "server",
        ],
    }
    assert mrg._is_wrapped(legit) is True
    assert mrg._wrapper_original(legit) == ["npx", "server"]

    # Doctor must flag spoofed entry AND empty pin distinctly
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"spoof": spoof, "legit": legit}}), encoding="utf-8")
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mrg.doctor(["--config", str(cfg)])
    out = buf.getvalue()
    assert rc == 1
    assert "spoof: NOT WRAPPED" in out
    assert "legit: wrapped; baseline=empty" in out
