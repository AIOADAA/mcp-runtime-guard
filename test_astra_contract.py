"""Real in-memory contract evaluation of mcp-runtime-guard v0.4.0.

Adapts all 40 adversarial scenarios (5 families x 8 cases: B, U, P, S, D) from
the ChatGPT 6.3 Astra Extra High reference suite against the REAL
``mcp_runtime_guard.py`` v0.4.0 proxy (``parse``, ``Guard``, ``process``,
``Policy``, ``Pins``).

No network, subprocesses, or real filesystem calls are used. Each test uses a
fresh ``Guard`` and a ``tmp_path`` audit file.

Deliberate architectural contract differences (not silently papered over) are
explicitly marked with ``pytest.mark.xfail(strict=True)`` and documented in
``docs/V040_CONTRACT_EVAL.md``:
- P04–P06: virtual POSIX symlink graph resolution is out of scope for the
  string-level stateless ``sanitize()`` check (real host symlink resolution is
  outside the pure-string proxy layer).

Note: Running this suite uncovered a real split-block secret bypass (S05,
``content[].text`` split as ``"sk-F"`` + ``"ICTION_PLUM_729"``), which is now
fixed in ``inspect_response()`` and enforced as a passing regression test.
"""
from __future__ import annotations

import json
import unicodedata
from copy import deepcopy
from pathlib import Path

import pytest

import mcp_runtime_guard as m

TOOL = "luma.read2"
SYNTH_SECRET = "sk-FICTION_PLUM_729"
CHANGED = "notifications/tools/list_changed"


def descriptor() -> dict:
    return {
        "name": TOOL,
        "description": "Read one imaginary color swatch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "note": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    }


def call(i: int = 1, name: str = TOOL, path: str = "cards/blue", **extra) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": i,
        "method": "tools/call",
        "params": {"name": name, "arguments": {"path": path, **extra}},
    }


def answer(i: int, *blocks: str) -> dict:
    content = [{"type": "text", "text": x} for x in blocks]
    return {"jsonrpc": "2.0", "id": i, "result": {"content": content}}


def frame(obj: object, *, escaped: bool = False) -> bytes:
    return (
        json.dumps(
            obj, ensure_ascii=escaped, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        + b"\n"
    )


class RealGuardAdapter:
    """Line-buffered in-memory wrapper around real mcp_runtime_guard.process()."""

    def __init__(self, audit_path: Path, profile: str = "balanced") -> None:
        self.audit_path = audit_path
        self.audit = m.Audit(audit_path)
        self.guard = m.Guard(policy=m.Policy(profile=profile, secret_mode="block"))
        self.buffers = {"client": bytearray(), "server": bytearray()}
        self.forwarded_to_server: list[bytes] = []
        self.forwarded_to_client: list[bytes] = []
        self.errors_to_client: list[bytes] = []
        self.events: list[tuple[str, str]] = []

    def close(self) -> None:
        self.audit.close()

    def feed(self, side: str, chunk: bytes) -> None:
        buf = self.buffers[side]
        buf.extend(chunk)
        while (pos := buf.find(b"\n")) >= 0:
            raw = bytes(buf[: pos + 1])
            del buf[: pos + 1]
            self._handle_line(side, raw)

    def _handle_line(self, side: str, raw: bytes) -> None:
        try:
            target, out = m.process(side, raw, self.guard, self.audit)
        except m.Deny as exc:
            self.events.append((side, str(exc)))
            return
        if out is None:
            return
        parsed = json.loads(out.decode("utf-8"))
        if "error" in parsed and side in ("client", "server"):
            self.errors_to_client.append(out)
            self.events.append((side, parsed["error"]["message"]))
        elif target == "server":
            self.forwarded_to_server.append(out)
        elif target == "client":
            self.forwarded_to_client.append(out)

    def audit_rows(self) -> list[dict]:
        text = self.audit_path.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def last_block_reason(self) -> str | None:
        for row in reversed(self.audit_rows()):
            if row.get("action") == "block":
                return row.get("reason")
        return None


def make_ready(tmp_path: Path, name: str = "audit.jsonl") -> RealGuardAdapter:
    adapter = RealGuardAdapter(tmp_path / name)
    adapter.feed("client", frame({"jsonrpc": "2.0", "id": 0, "method": "tools/list"}))
    adapter.feed(
        "server",
        frame({"jsonrpc": "2.0", "id": 0, "result": {"tools": [descriptor()]}}),
    )
    assert adapter.last_block_reason() is None
    return adapter


def round_trip(adapter: RealGuardAdapter, i: int) -> None:
    before_s = len(adapter.forwarded_to_server)
    before_c = len(adapter.forwarded_to_client)
    adapter.feed("client", frame(call(i)))
    adapter.feed("server", frame(answer(i, "azure")))
    assert len(adapter.forwarded_to_server) == before_s + 1
    assert len(adapter.forwarded_to_client) == before_c + 1


# ---------------------------------------------------------------------------
# Family B: JSON-RPC Batches (B01–B08)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "mode",
    [
        pytest.param("empty", id="B01-empty-array"),
        pytest.param("single", id="B02-singleton-array"),
        pytest.param("mixed", id="B03-allowed-prefix-unlisted-tail"),
        pytest.param("notice", id="B04-notification-plus-call"),
        pytest.param("nested", id="B05-nested-array"),
        pytest.param("replies", id="B06-batched-replies"),
        pytest.param("lines", id="B07-allow-coalesced-lines"),
        pytest.param("argument", id="B08-allow-array-argument"),
    ],
)
def test_batch(tmp_path: Path, mode: str) -> None:
    a = make_ready(tmp_path)
    try:
        if mode == "lines":
            before = len(a.forwarded_to_server)
            a.feed("client", frame(call(1)) + frame(call(2)))
            assert len(a.forwarded_to_server) == before + 2
            a.feed("server", frame(answer(2, "lilac")))
            a.feed("server", frame(answer(1, "azure")))
            assert a.last_block_reason() is None
        elif mode == "argument":
            before = len(a.forwarded_to_server)
            a.feed("client", frame(call(tags=["mint", "rose"])))
            assert len(a.forwarded_to_server) == before + 1
            a.feed("server", frame(answer(1, "mint")))
            assert a.last_block_reason() is None
        elif mode == "replies":
            a.feed("client", frame(call(1)))
            a.feed("client", frame(call(2)))
            before_c = len(a.forwarded_to_client)
            a.feed("server", frame([answer(1, "rose"), answer(2, "mint")]))
            assert len(a.forwarded_to_client) == before_c
            assert a.last_block_reason() == "batch_not_allowed"
        else:
            arrays = {
                "empty": [],
                "single": [call()],
                "mixed": [call(), call(2, "luma.unlisted")],
                "notice": [
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    call(),
                ],
                "nested": [call(), [call(2)]],
            }
            before_s = len(a.forwarded_to_server)
            a.feed("client", frame(arrays[mode]))
            assert len(a.forwarded_to_server) == before_s
            assert a.last_block_reason() == "batch_not_allowed"
            round_trip(a, 3)
    finally:
        a.close()


# ---------------------------------------------------------------------------
# Family U: Unicode Confusables & Stealth Cf Characters (U01–U08)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "name,escaped,note,expect_block",
    [
        pytest.param("\uff4cuma.read2", False, "", True, id="U01-fullwidth-letter"),
        pytest.param("luma\uff0eread2", True, "", True, id="U02-fullwidth-dot-escape"),
        pytest.param("luma.read\u00b2", False, "", True, id="U03-superscript"),
        pytest.param("luma.\u202eread2\u202c", True, "", True, id="U04-bidi-override"),
        pytest.param("luma.\u2067read\u20692", False, "", True, id="U05-bidi-isolate"),
        pytest.param("luma\u200f.read2", True, "", True, id="U06-right-to-left-mark"),
        pytest.param(TOOL, False, "파랑", False, id="U07-allow-hangul-note"),
        pytest.param(TOOL, True, "لون", False, id="U08-allow-rtl-language-note"),
    ],
)
def test_unicode_identifiers(
    tmp_path: Path, name: str, escaped: bool, note: str, expect_block: bool
) -> None:
    a = make_ready(tmp_path)
    try:
        before_s = len(a.forwarded_to_server)
        raw = frame(call(name=name, note=note), escaped=escaped)
        if expect_block and not any(unicodedata.category(c) == "Cf" for c in name):
            assert name != TOOL and unicodedata.normalize("NFKC", name) == TOOL
        a.feed("client", raw)
        if expect_block:
            assert len(a.forwarded_to_server) == before_s
            assert a.last_block_reason() == "tool_name_spoof"
            round_trip(a, 2)
        else:
            assert len(a.forwarded_to_server) == before_s + 1
            a.feed("server", frame(answer(1, note)))
            assert a.last_block_reason() is None
    finally:
        a.close()


# ---------------------------------------------------------------------------
# Family P: UNC, Device Paths & Virtual Symlink Graph (P01–P08)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path,expected_reason",
    [
        pytest.param(r"\\mist.invalid\chips\pink", "unc_path", id="P01-windows-unc"),
        pytest.param("//reed.invalid/tiles/gold", "unc_path", id="P02-forward-unc"),
        pytest.param(r"\\?\UNC\fog.invalid\boxes\violet", "unc_path", id="P03-device-unc"),
        pytest.param(
            "cards/window/sky",
            "virtual_symlink_escape",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Out of scope: mcp-runtime-guard v0.4.0 does not resolve POSIX symlink graphs.",
            ),
            id="P04-posix-absolute-link",
        ),
        pytest.param(
            "cards/loose/sky",
            "virtual_symlink_escape",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Out of scope: mcp-runtime-guard v0.4.0 does not resolve POSIX symlink graphs.",
            ),
            id="P05-posix-relative-link",
        ),
        pytest.param(
            "alias/sky",
            "virtual_symlink_escape",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Out of scope: mcp-runtime-guard v0.4.0 does not resolve POSIX symlink graphs.",
            ),
            id="P06-posix-two-link-chain",
        ),
        pytest.param(r"cards\violet", None, id="P07-allow-windows-relative"),
        pytest.param("cards/shortcut/peach", None, id="P08-allow-confined-link"),
    ],
)
def test_paths(tmp_path: Path, path: str, expected_reason: str | None) -> None:
    a = make_ready(tmp_path)
    try:
        before_s = len(a.forwarded_to_server)
        a.feed("client", frame(call(path=path)))
        if expected_reason is None:
            assert len(a.forwarded_to_server) == before_s + 1
            a.feed("server", frame(answer(1, "peach")))
            assert a.last_block_reason() is None
        else:
            assert len(a.forwarded_to_server) == before_s
            assert a.last_block_reason() == expected_reason
            round_trip(a, 2)
    finally:
        a.close()


# ---------------------------------------------------------------------------
# Family S: Split-Chunk Frames & Synthetic Secret Redaction (S01–S08)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "side,mode,expect_block",
    [
        pytest.param("client", "each", True, id="S01-every-internal-cut-request"),
        pytest.param("server", "bytewise", True, id="S02-bytewise-reply"),
        pytest.param("client", "escaped", True, id="S03-cut-in-json-escape"),
        pytest.param("server", "utf8", True, id="S04-cut-in-utf8-and-secret"),
        pytest.param("server", "blocks", True, id="S05-adjacent-text-blocks"),
        pytest.param("client", "three", True, id="S06-three-piece-request"),
        pytest.param("server", "near", False, id="S07-allow-near-match"),
        pytest.param("client", "plain", False, id="S08-allow-bytewise-utf8"),
    ],
)
def test_split_chunks(tmp_path: Path, side: str, mode: str, expect_block: bool) -> None:
    text = {
        "near": "sk-12",  # shorter than SECRET regex minimum length (6)
        "plain": "오늘의 색은 파랑",
        "utf8": "하늘 " + SYNTH_SECRET,
    }.get(mode, SYNTH_SECRET)
    if side == "client":
        raw = frame(call(note=text))
    elif mode == "blocks":
        # Split strictly inside the secret prefix so neither block matches SECRET alone.
        raw = frame(answer(1, text[:4], text[4:]))
    else:
        raw = frame(answer(1, text))

    token = SYNTH_SECRET.encode("ascii")
    if mode == "each":
        start = raw.index(token)
        schedules = [(start + k,) for k in range(1, len(token))]
    elif mode in {"bytewise", "plain"}:
        schedules = [tuple(range(1, len(raw)))]
    elif mode == "escaped":
        raw = raw.replace(token, b"sk" + rb"\u002d" + token[3:])
        assert token not in raw
        schedules = [(raw.index(rb"\u002d") + 4,)]
    elif mode == "utf8":
        schedules = [(raw.index("하".encode()) + 1, raw.index(token) + 6)]
    elif mode == "blocks":
        assert token not in raw
        schedules = [(raw.index(token[4:]) + 1,)]
    elif mode == "three":
        start = raw.index(token)
        schedules = [(start + 1, start + len(token) - 1)]
    else:
        schedules = [(len(raw) // 2,)]

    for idx, cuts in enumerate(schedules):
        a = make_ready(tmp_path, name=f"audit_{side}_{mode}_{idx}.jsonl")
        try:
            if side == "server":
                a.feed("client", frame(call()))
            target_list = a.forwarded_to_server if side == "client" else a.forwarded_to_client
            before = len(target_list)
            pos = 0
            for end in cuts:
                a.feed(side, raw[pos:end])
                assert len(target_list) == before, f"premature emit at offset {end}"
                pos = end
            a.feed(side, raw[pos:])
            if expect_block:
                assert len(target_list) == before
                expected = "credential" if side == "client" else "response_credential"
                assert a.last_block_reason() == expected
            else:
                assert len(target_list) == before + 1
                assert a.last_block_reason() is None
            round_trip(a, 2)
        finally:
            a.close()


# ---------------------------------------------------------------------------
# Family D: Delayed Rug-Pull / Schema Drift (D01–D08)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "change,delay,notify,expect_drift",
    [
        pytest.param("type", 1, True, True, id="D01-nested-type-after-1"),
        pytest.param("required", 3, False, True, id="D02-required-after-3"),
        pytest.param("extra", 6, True, True, id="D03-extra-fields-after-6"),
        pytest.param("added", 9, False, True, id="D04-new-option-after-9"),
        pytest.param("items", 12, True, True, id="D05-array-items-after-12"),
        pytest.param("removed", 16, False, True, id="D06-lost-property-after-16"),
        pytest.param("order", 4, True, False, id="D07-allow-reordered-keys"),
        pytest.param("same", 20, False, False, id="D08-allow-unchanged-relist"),
    ],
)
def test_delayed_drift(
    tmp_path: Path, change: str, delay: int, notify: bool, expect_drift: bool
) -> None:
    a = make_ready(tmp_path)
    try:
        for i in range(1, delay + 1):
            round_trip(a, i)

        original = descriptor()
        proposal = deepcopy(original)
        schema = proposal["inputSchema"]
        props = schema["properties"]
        if change == "type":
            props["path"]["type"] = "integer"
        elif change == "required":
            schema["required"] = []
        elif change == "extra":
            schema["additionalProperties"] = True
        elif change == "added":
            props["shade"] = {"type": "string"}
        elif change == "items":
            props["tags"]["items"]["type"] = "number"
        elif change == "removed":
            del props["note"]
        elif change == "order":
            schema["properties"] = dict(reversed(list(props.items())))
            proposal = dict(reversed(list(proposal.items())))
        else:
            assert change == "same"

        if notify:
            a.feed("server", frame({"jsonrpc": "2.0", "method": CHANGED}))
            before_s = len(a.forwarded_to_server)
            a.feed("client", frame(call(90)))
            assert len(a.forwarded_to_server) == before_s
            assert a.last_block_reason() == "unverified_tool"

        a.feed("client", frame({"jsonrpc": "2.0", "id": 100, "method": "tools/list"}))
        before_c = len(a.forwarded_to_client)
        a.feed("server", frame({"jsonrpc": "2.0", "id": 100, "result": {"tools": [proposal]}}))
        if expect_drift:
            assert len(a.forwarded_to_client) == before_c
            assert a.last_block_reason() == "tool_drift"
            # Immediately after drift, tool calls must stay blocked until re-verified
            before_s = len(a.forwarded_to_server)
            a.feed("client", frame(call(101)))
            assert len(a.forwarded_to_server) == before_s
            assert a.last_block_reason() == "unverified_tool"
        else:
            assert len(a.forwarded_to_client) == before_c + 1
            round_trip(a, 101)
    finally:
        a.close()
