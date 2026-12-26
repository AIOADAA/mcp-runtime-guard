"""Regression tests for Dual-Key Chonnam Adversarial Code Audit (2026-12-26)."""
import json

import mcp_sse_guard as m


def _guard():
    return m.Guard({"hosts": ["127.0.0.1:8080"], "origins": ["https://ui.example.com"]})


def test_f1_unrelated_redaction_does_not_hide_split_secret():
    g = _guard()
    d = g.inspect_json(json.dumps({"content": [{"text": "sk-abcdef"}, {"text": "SECRET_SUFFIX sk-123456"}]}))
    assert d.verdict == "BLOCK" and d.reason == "split_secret", d


def test_f2_closed_pem_does_not_hide_unclosed_second_pem():
    g = _guard()
    p = {
        "content": [
            {"text": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----"},
            {"text": "\nBBBB\n-----END PRIVATE KEY-----"},
        ]
    }
    d = g.inspect_json(json.dumps(p))
    assert d.verdict == "BLOCK" and d.reason == "split_secret", d


def test_f3_space_joined_bearer_split_secret():
    g = _guard()
    d = g.inspect_json(json.dumps({"content": [{"text": "Bearer"}, {"text": "AbCdEf123456"}]}))
    assert d.verdict == "BLOCK" and d.reason == "split_secret", d


def test_f4_combining_mark_dos_blocked_before_nfkc():
    g = _guard()
    d = g.inspect_text("a" + "\u0315" * 16 + "\u0300" * 17)
    assert d.verdict == "BLOCK" and d.reason == "unicode_combining_limit", d


def test_f5_oversized_sse_event_id_blocked():
    g = _guard()
    s = g.sse()
    out = s.feed(b"id: " + b"A" * 2048 + b"\n\n")
    assert out and out[0].verdict == "BLOCK" and out[0].reason == "event_id_too_long", out


def test_f6_json_node_count_limit():
    g = _guard()
    payload = b"[" + b"[]," * (m.MAX_JSON_NODES + 5) + b"[]]"
    d = g.inspect_json(payload)
    assert d.verdict == "BLOCK" and d.reason == "json_node_limit", d
