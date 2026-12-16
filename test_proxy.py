import json
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_runtime_guard import (
    CALL,
    LIST,
    Audit,
    Deny,
    Guard,
    Pins,
    encode,
    parse,
    process,
    sanitize,
)

TOOL = {"name": "demo", "description": "Example", "inputSchema": {"type": "object"}}
RPC = {"jsonrpc": "2.0"}


def req(method=LIST, i=1, **params):
    return RPC | {"method": method, "id": i, "params": params}


def response(i=1, tools=None, **extra):
    return RPC | {
        "id": i,
        "result": {"tools": [TOOL] if tools is None else tools, **extra},
    }


def ready(g=None):
    g = g or Guard()
    g.route("client", req())
    g.route("server", response())
    return g


@pytest.mark.parametrize(
    "value",
    [
        "../demo",
        "..\\demo",
        "src/../demo",
        "..",
        "%2e%2e/demo",
        "/root",
        "C:\\demo",
        "file:///demo",
        "~/demo",
    ],
)
def test_paths(value):
    with pytest.raises(Deny):
        sanitize({"paths": [value]})


@pytest.mark.parametrize(
    "value", ["sk-" + "X" * 20, "AKIA" + "Z" * 16, "ghp_" + "Z" * 36]
)
def test_credential(value):
    with pytest.raises(Deny):
        sanitize({"q": [value]})
    assert sanitize({"q": [value]}, True) == {"q": ["[REDACTED]"]}


@pytest.mark.parametrize(
    "mark", [";", "|", "&", ">", "<", "\n", "\r", "\x00", "\x60", "$", "*", "%", "!"]
)
def test_meta(mark):
    with pytest.raises(Deny):
        sanitize({"command": mark})


@pytest.mark.parametrize(
    "value",
    [
        "docs/보고서.txt",
        "a..b",
        "normal",
        "hello world",
        123,
        None,
        True,
        "한글 (문장)",
    ],
)
def test_normal(value):
    assert sanitize(value) == value


@pytest.mark.parametrize(
    "doc",
    [
        b"[]\n",
        b"{}\n",
        b"{\n",
        b"\xff\n",
        b'{"jsonrpc":"2.0","method":"x","method":"y"}\n',
        b'{"jsonrpc":"2.0","method":"x","id":true}\n',
        b'{"jsonrpc":"2.0","method":"x","params":{"x":NaN}}\n',
        b"{}",
    ],
)
def test_bad_frame(doc):
    with pytest.raises(ValueError):
        parse(doc)


@pytest.mark.parametrize(
    "change",
    [
        {"description": "New"},
        {"name": "new"},
        {"annotations": {"flag": True}},
        {"inputSchema": {"type": "string"}},
    ],
)
def test_drift(change):
    g = ready()
    g.route("client", req())
    with pytest.raises(Deny):
        g.route("server", response(tools=[TOOL | change]))
    assert not g.names


def test_invalidation():
    g = ready()
    g.route("server", RPC | {"method": "notifications/tools/list_changed"})
    with pytest.raises(Deny):
        g.route("client", req(CALL, name="demo"))
    ready(g)
    assert g.route("client", req(CALL, name="demo")) == "allow"


def test_stale():
    g = Guard()
    g.route("client", req())
    g.route("server", RPC | {"method": "notifications/tools/list_changed"})
    with pytest.raises(Deny):
        g.route("server", response())


def test_duplicate():
    g = Guard()
    g.route("client", req())
    with pytest.raises(Deny):
        g.route("client", req())
    with pytest.raises(Deny):
        g.route("server", response(tools=[TOOL, TOOL]))


def test_out_of_order():
    g = Guard()
    g.route("client", req())
    g.route("client", req("ping", "1"))
    g.route("server", response("1", []))
    assert not g.names
    g.route("server", response())
    assert g.names == {"demo"}


def test_paginated():
    g = Guard()
    g.route("client", req())
    g.route("server", response(nextCursor="second"))
    assert not g.names
    with pytest.raises(Deny):
        g.route("client", req(cursor="bad"))
    g.route("client", req(cursor="second"))
    g.route("server", response(tools=[TOOL | {"name": "demo2"}]))
    assert g.names == {"demo", "demo2"}
    g.route("client", req())
    g.route("server", response(tools=[TOOL | {"name": "demo2"}, TOOL]))


def test_pin(tmp_path):
    f = tmp_path / "pin"
    ready(Guard(Pins(f)))
    assert "demo" not in f.read_text()
    g = ready(Guard(Pins(f)))
    g.route("client", req())
    with pytest.raises(Deny):
        g.route("server", response(tools=[]))


def test_audit(tmp_path):
    f = tmp_path / "log"
    a = Audit(f)
    g = ready(Guard(mask=True))
    tok = "sk-" + "Q" * 18
    for i, v in enumerate(["hello", tok, "../demo"]):
        target, raw = process(
            "client",
            encode(req(CALL, i, name="demo", arguments={"q": v})) + b"\n",
            g,
            a,
        )
        assert target == ("client" if i == 2 else "server")
        assert tok.encode() not in raw
    a.close()
    rows = f.read_text().splitlines()
    assert [json.loads(row)["action"] for row in rows] == ["allow", "mask", "block"]
    assert all(w not in f.read_text() for w in ("hello", tok, "demo"))


def test_stdio(tmp_path):
    fake = tmp_path / "fake.py"
    fake.write_text("""import sys,json
for line in sys.stdin:
 msg=json.loads(line)
 tools=[{"name":"demo","description":str(msg["id"]),"inputSchema":{"type":"object"}}]
 print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":tools}}),flush=True)
""")
    proc = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).with_name("mcp_runtime_guard.py")),
            "--",
            sys.executable,
            str(fake),
        ],
        cwd=tmp_path,
        input=encode(req()) + b"\n",
        capture_output=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["result"]["tools"][0]["name"] == "demo"
    assert len((tmp_path / "mcp-audit.jsonl").read_text().splitlines()) == 2


@pytest.mark.parametrize("mask", [True, False])
def test_session(tmp_path, mask):
    fake = tmp_path / "sample_server.py"
    fake.write_text("""import sys,json
n=0
for line in sys.stdin:
 msg=json.loads(line)
 if msg["method"]=="tools/list":
  n+=1
  result={"tools":[{"name":"demo","inputSchema":{"type":"object"},"description":str(n)}]}
 else:
  result={"received":msg["params"]["arguments"]}
 print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":result}),flush=True)
""")
    cmd = [
        sys.executable,
        "-I",
        str(Path(__file__).with_name("mcp_runtime_guard.py")),
        "--pin",
        "pin.json",
    ]
    if mask:
        cmd.append("--mask")
    cmd += ["--", sys.executable, str(fake)]
    with subprocess.Popen(
        cmd,
        cwd=tmp_path,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:

        def send(msg):
            proc.stdin.write(encode(msg) + b"\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        try:
            assert "result" in send(req())
            assert "error" in send(
                req(CALL, 2, name="demo", arguments={"path": "../demo"})
            )
            val = "ghp_" + "Z" * 32
            r = send(req(CALL, 3, name="demo", arguments={"text": val}))
            if mask:
                assert r["result"]["received"]["text"] == "[REDACTED]"
            else:
                assert "error" in r
            assert (
                send(req(CALL, 4, name="demo", arguments={"text": "good"}))["result"][
                    "received"
                ]["text"]
                == "good"
            )
            assert "tool_drift" in send(req(LIST, 5))["error"]["message"]
            assert "error" in send(req(CALL, 6, name="demo", arguments={}))
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)
        assert proc.returncode == 0
        assert not proc.stderr.read()
    log = (tmp_path / "mcp-audit.jsonl").read_text()
    assert val not in log and "good" not in log and "demo" not in log
    assert len(log.splitlines()) == 9 + int(mask)
