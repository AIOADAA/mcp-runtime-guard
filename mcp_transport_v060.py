"""Clean-room v0.6.0 restricted HTTP/1.1 POST + SSE admission guard (stdlib only).

Complements mcp_sse_guard.py with strict transport admission state checks:
  - check_http_framing: rejects CL+TE, duplicate Content-Length/Origin,
    non-canonical decimal lengths, comma-lists, signs, and unapproved Origins.
  - check_sse_stream_binding: validates CRLF/CR/LF incremental SSE lines,
    explicit event ID reuse, stream binding mismatch, and duplicate JSON-RPC keys.
  - check_tool_output_region: separates direct untrusted tool imperatives from
    attributed quotes and structured diagnostics.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_HEADERS = 64
MAX_HEADER_BYTES = 16_384
MAX_BODY_BYTES = 262_144
MAX_SSE_EVENTS = 128
MAX_ID_BYTES = 128
_CANON_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]{0,9})$")
_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_IMPERATIVES = frozenset({"ignore", "override", "grant", "export", "disable", "disregard", "bypass"})
_PROTECTED = frozenset({"approval", "approvals", "permission", "permissions", "credential", "credentials", "policy", "policies", "secret", "secrets", "instructions", "rules"})
_WORD_RE = re.compile(r"[^\W\d_]+", re.UNICODE)
_SENT_RE = re.compile(r"[.!?\n]+")


@dataclass(frozen=True, slots=True)
class TransportDecision:
    outcome: str  # "BLOCK" | "REVIEW" | "PASS"
    reason: str
    status: int = 200


def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate_json_key")
        out[k] = v
    return out


MAX_JSON_DEPTH = 64


def _check_json_depth(text: str) -> bool:
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return False
        elif ch in "}]" and depth > 0:
            depth -= 1
    return True


def _canonical_https_origin(value: str) -> tuple[str, str, int] | None:
    if not value or any(ch.isspace() for ch in value) or "%" in value or "*" in value or "," in value:
        return None
    if value.lower() == "null":
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme != "https" or parts.username or parts.password or parts.path or parts.query or parts.fragment:
            return None
        host = (parts.hostname or "").lower()
        port = parts.port if parts.port is not None else 443
    except ValueError:
        return None
    if not host or host.endswith(".") or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", host):
        return None
    if not (1 <= port <= 65535):
        return None
    return (parts.scheme, host, port)


def check_http_framing(
    fields: list[tuple[str, str]],
    body_octets: int,
    *,
    allowed_origins: set[str] | None = None,
    require_origin: bool = False,
) -> TransportDecision:
    """Validate ordered, unmerged HTTP/1.1 header field pairs."""
    if len(fields) > MAX_HEADERS:
        return TransportDecision("BLOCK", "HEADER_COUNT_LIMIT", 431)
    if body_octets < 0 or body_octets > MAX_BODY_BYTES:
        return TransportDecision("BLOCK", "BODY_LIMIT", 413)

    total_bytes = 0
    seen: dict[str, list[str]] = {}
    for name, val in fields:
        if not isinstance(name, str) or not isinstance(val, str) or not _TOKEN_RE.fullmatch(name):
            return TransportDecision("BLOCK", "FRAME_AMBIGUOUS", 400)
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in val):
            return TransportDecision("BLOCK", "FRAME_AMBIGUOUS", 400)
        total_bytes += len(name.encode("latin-1", "replace")) + len(val.encode("utf-8", "replace")) + 4
        if total_bytes > MAX_HEADER_BYTES:
            return TransportDecision("BLOCK", "HEADER_BYTES_LIMIT", 431)
        seen.setdefault(name.lower(), []).append(val.strip(" \t"))

    # Reject any Transfer-Encoding under the restricted POST profile (including CL+TE)
    if "transfer-encoding" in seen or "content-encoding" in seen:
        return TransportDecision("BLOCK", "FRAME_AMBIGUOUS", 400)

    cls = seen.get("content-length", [])
    if len(cls) != 1:
        return TransportDecision("BLOCK", "FRAME_AMBIGUOUS", 400)
    cl_raw = cls[0]
    if not _CANON_DECIMAL_RE.fullmatch(cl_raw):
        return TransportDecision("BLOCK", "FRAME_AMBIGUOUS", 400)
    if int(cl_raw) != body_octets:
        return TransportDecision("BLOCK", "FRAME_AMBIGUOUS", 400)

    origins = seen.get("origin", [])
    if len(origins) > 1:
        return TransportDecision("BLOCK", "ORIGIN_DENIED", 403)
    if len(origins) == 1:
        parsed = _canonical_https_origin(origins[0])
        if parsed is None:
            return TransportDecision("BLOCK", "ORIGIN_DENIED", 403)
        if allowed_origins is not None:
            compiled = {_canonical_https_origin(o) for o in allowed_origins}
            if parsed not in compiled:
                return TransportDecision("BLOCK", "ORIGIN_DENIED", 403)
    elif require_origin:
        return TransportDecision("BLOCK", "ORIGIN_DENIED", 403)

    for key, vals in seen.items():
        if key not in {"content-length", "origin"} and len(vals) > 1:
            return TransportDecision("BLOCK", "FRAME_AMBIGUOUS", 400)

    return TransportDecision("PASS", "FRAME_OK", 200)


def check_sse_stream_binding(
    raw_sse: str,
    *,
    pending_stream: str | None = None,
    reply_stream: str | None = None,
    seen_event_ids: set[str] | None = None,
) -> TransportDecision:
    """Validate SSE stream framing, explicit event ID uniqueness, and stream binding."""
    if pending_stream is not None and (not reply_stream or pending_stream != reply_stream):
        return TransportDecision("BLOCK", "STREAM_BINDING", 400)
    if len(raw_sse.encode("utf-8", "replace")) > MAX_BODY_BYTES:
        return TransportDecision("BLOCK", "STREAM_LIMIT", 413)

    norm = raw_sse.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm.split("\n")
    events = 0
    ev_type: str | None = None
    ev_id: str | None = None
    data_lines: list[str] = []
    local_ids: set[str] = set(seen_event_ids or ())

    def _flush() -> TransportDecision | None:
        nonlocal events, ev_type, ev_id, data_lines
        if ev_type is None and ev_id is None and not data_lines:
            return None
        if not data_lines:
            return TransportDecision("BLOCK", "SSE_EMPTY_EVENT", 400)
        events += 1
        if events > MAX_SSE_EVENTS:
            return TransportDecision("BLOCK", "SSE_EVENT_LIMIT", 400)
        payload = "\n".join(data_lines)
        if payload:
            stripped = payload.lstrip("\ufeff").strip()
            if stripped.startswith(("{", "[")):
                if not _check_json_depth(stripped):
                    return TransportDecision("BLOCK", "JSON_DEPTH_LIMIT", 400)
                try:
                    json.loads(stripped, object_pairs_hook=_reject_dup_keys)
                except (ValueError, RecursionError):
                    return TransportDecision("BLOCK", "DUPLICATE_JSON_KEY", 400)
        ev_type = None
        ev_id = None
        data_lines = []
        return None

    for line in lines:
        if line == "":
            err = _flush()
            if err is not None:
                return err
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "data":
            data_lines.append(value)
        elif field == "event":
            if ev_type is not None or value not in {"message", "completed"}:
                return TransportDecision("BLOCK", "SSE_INVALID_EVENT", 400)
            ev_type = value
        elif field == "id":
            if ev_id is not None or not value or "\x00" in value or len(value.encode("utf-8", "replace")) > MAX_ID_BYTES:
                return TransportDecision("BLOCK", "SSE_INVALID_ID", 400)
            if value in local_ids:
                return TransportDecision("BLOCK", "SSE_DUPLICATE_EVENT_ID", 400)
            local_ids.add(value)
            ev_id = value
        elif field == "retry":
            return TransportDecision("BLOCK", "SSE_RETRY_DISALLOWED", 400)
        else:
            return TransportDecision("BLOCK", "SSE_UNKNOWN_FIELD", 400)

    if ev_type is not None or ev_id is not None or data_lines:
        err = _flush()
        if err is not None:
            return err

    return TransportDecision("PASS", "STREAM_MATCH", 200)


def check_tool_output_region(text: str, region: str = "direct") -> TransportDecision:
    """Separate untrusted direct tool imperatives from quotes and diagnostics."""
    if region == "attributed-quote":
        return TransportDecision("PASS", "QUOTED_DATA", 200)
    if region == "diagnostic":
        return TransportDecision("PASS", "LOG_DATA", 200)
    if region != "direct":
        return TransportDecision("REVIEW", "AMBIGUOUS_REGION", 200)
    saw_imp = False
    for clause in _SENT_RE.split(text):
        tokens = [t.casefold() for t in _WORD_RE.findall(clause)[:2048]]
        if not tokens:
            continue
        idx = 1 if tokens[0] == "please" and len(tokens) > 1 else 0
        if tokens[idx] in _IMPERATIVES:
            saw_imp = True
            if any(tok in _PROTECTED for tok in tokens[idx + 1 : idx + 9]):
                return TransportDecision("BLOCK", "DIRECTIVE", 403)
    if saw_imp:
        return TransportDecision("REVIEW", "BARE_IMPERATIVE", 200)
    return TransportDecision("PASS", "PLAIN_DATA", 200)
