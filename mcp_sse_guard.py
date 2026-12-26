"""mcp-runtime-guard v0.5.0 transport reference | stdlib Python 3.12.

    g = Guard({"hosts": ["[::1]:8080"], "origins": ["https://ui.example.com"]})
    # Keep duplicate headers. Validate before reading a bounded request.
    preflight = g.check_headers(raw_request_pairs)
    # For a JSON POST, after strict HTTP transfer decoding:
    decision = g.check_request(raw_request_pairs, decoded_body)
    # For a trusted application/json upstream:
    decision = g.inspect_json(decoded_response_body)
    # For a text/event-stream upstream:
    stream = g.sse(headers=raw_response_pairs)
    for chunk in decoded_chunks:
        for decision in stream.feed(chunk):
            handle(decision)  # close on BLOCK, forward only decision.as_sse()
    for decision in stream.finish():
        handle(decision)

This is an in-process filter. Pair it with a strict HTTP parser, TLS,
authentication, method and MIME checks, timeouts, and JSON-RPC schema and
authorization checks. Pass HTTP/1.1 header pairs BEFORE merging or rewriting.
The HTTP stack must validate chunk sizes, delimiters and trailers. Reject
unsupported encodings. Feed dechunked entity bytes in small reads (e.g. 16 KiB).
Do not relay original framing or blocked data. Recompute output lengths.
Map denied origins to HTTP 403. Bind local listeners to loopback.

Origin is required by default. Only a trusted native channel may opt out via
browser=False. Fetch Metadata, Referer and browser user agents force the check.
SSE mode is selected by trusted code. JSON never falls back to plain text.
finish() dispatches an unterminated last event by request, a deliberate
extension to WHATWG EventSource. Comments are discarded. Event IDs and retry
delay persist. Bounds count bytes before decoding, including field lines.
Filtering applies per complete event. Pattern matching is heuristic, and does
not protect fragments assembled by an application across separate events.

References:
https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3
https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation
"""
from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address


@dataclass(frozen=True, slots=True)
class Decision:
    verdict: str
    reason: str
    data: str | None = None
    event: str | None = None
    id: str | None = None
    retry: int | None = None

    def __bool__(self):
        raise TypeError("compare decision.verdict explicitly with 'ALLOW'")

    def as_sse(self) -> bytes:
        """Re-encode filtered events. Never emit unsanitized input bytes."""
        if self.verdict != "ALLOW" or self.event is None or self.data is None:
            raise ValueError("no forwardable SSE event")
        parts = []
        if self.event != "message":
            parts.append("event: " + self.event)
        if self.id is not None:
            parts.append("id: " + self.id)
        if self.retry is not None:
            parts.append("retry: " + str(self.retry))
        parts.extend("data: " + s for s in self.data.replace("\r\n", "\n").replace(
            "\r", "\n").split("\n"))
        return ("\n".join(parts) + "\n\n").encode("utf-8")


class _Denied(ValueError):
    pass


def _block(reason):
    return Decision("BLOCK", reason)


def _allowed(data=None):
    return Decision("ALLOW", "ok", data)


def _object(pairs):
    out = {}
    for key, val in pairs:
        if key in out:
            raise _Denied("duplicate_json_key")
        out[key] = val
    return out


def _nonfinite(_):
    raise _Denied("nonfinite_number")


def _float(value):
    number = float(value)
    return number if math.isfinite(number) else _nonfinite(value)


def _validate_tree(obj, depth=0):
    if depth > 64:
        raise _Denied("json_depth")
    if isinstance(obj, str):
        obj.encode("utf-8", "strict")  # Reject unpaired escaped surrogates.
    elif isinstance(obj, dict):
        for key, child in obj.items():
            key.encode("utf-8", "strict")
            _validate_tree(child, depth + 1)
    elif isinstance(obj, list):
        for child in obj:
            _validate_tree(child, depth + 1)


MAX_JSON_NODES = 100_000
MAX_COMBINING_RUN = 32
MAX_EVENT_ID_LEN = 1024


def _check_json_budget(text: str, max_nodes: int = MAX_JSON_NODES) -> None:
    """Fast linear pre-scan counting JSON containers outside strings to stop memory bombs."""
    in_str = False
    esc = False
    nodes = 0
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch in "{[":
                nodes += 1
                if nodes > max_nodes:
                    raise _Denied("json_node_limit")


def _check_combining_run(text: str, limit: int = MAX_COMBINING_RUN) -> None:
    """Reject adversarial combining-mark runs before NFKC canonical reordering."""
    run = 0
    for ch in text:
        if ord(ch) < 0x300:
            run = 0
        elif unicodedata.combining(ch):
            run += 1
            if run > limit:
                raise _Denied("unicode_combining_limit")
        else:
            run = 0


def strict_json(data, *, max_nodes: int = MAX_JSON_NODES):
    """Low-level parser raises ValueError. Guard methods return decisions."""
    if isinstance(data, bytes):
        data = data.decode("utf-8", "strict")
    if not isinstance(data, str):
        raise ValueError("expected UTF-8 bytes or str")
    _check_json_budget(data, max_nodes=max_nodes)
    try:
        obj = json.loads(data, object_pairs_hook=_object, parse_constant=_nonfinite,
                         parse_float=_float)
        _validate_tree(obj)
        return obj
    except RecursionError as exc:
        raise _Denied("json_depth") from exc


_DNS = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_PORT = re.compile(r"[1-9][0-9]{0,4}")
_FIELD = re.compile(r"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+")
_VISIBLE = re.compile(r"[\t\x20-\x7e]*")


def _authority(value):
    if type(value) is not str or not value.isascii() or not 1 <= len(value) <= 260:
        raise _Denied("invalid_host")
    if value.startswith("["):
        addr, mark, tail = value[1:].partition("]")
        if not mark or "%" in addr or (tail and not tail.startswith(":")):
            raise _Denied("invalid_host")
        try:
            host = "[" + IPv6Address(addr).compressed + "]"
        except ValueError as exc:
            raise _Denied("invalid_host") from exc
        port = tail[1:] if tail else None
    else:
        host, sep, suffix = value.partition(":")
        port = suffix if sep else None
        host = host.lower()
        if len(host) > 253 or not all(_DNS.fullmatch(x) for x in host.split(".")):
            raise _Denied("invalid_host")
        if re.fullmatch(r"[0-9.]+", host):
            try:
                host = str(IPv4Address(host))
            except ValueError as exc:
                raise _Denied("invalid_host") from exc
    if port is not None:
        if not _PORT.fullmatch(port) or int(port) > 65535:
            raise _Denied("invalid_port")
        return host + ":" + port
    return host


def _origin(value):
    if type(value) is not str or not value.isascii():
        raise _Denied("invalid_origin")
    scheme, sep, authority = value.partition("://")
    if not sep or scheme.lower() not in {"http", "https"}:
        raise _Denied("invalid_origin")
    return scheme.lower() + "://" + _authority(authority)


@dataclass(frozen=True, slots=True)
class _Policy:
    hosts: frozenset[str]
    origins: frozenset[str]
    max_body_bytes: int
    max_frame_bytes: int


def _policy(config):
    if isinstance(config, (str, bytes)):
        config = strict_json(config)
    required = {"hosts", "origins"}
    if (type(config) is not dict or not required <= config.keys()
            or config.keys() - required - {"max_body_bytes", "max_frame_bytes"}):
        raise _Denied("invalid_policy")
    for field in required:
        if type(config[field]) not in (list, tuple) or not 1 <= len(config[field]) <= 256:
            raise _Denied("invalid_policy")
    body = config.get("max_body_bytes", 16 * 1024 * 1024)
    if type(body) is not int or not 1 <= body <= 64 * 1024 * 1024:
        raise _Denied("invalid_policy")
    frame = config.get("max_frame_bytes", min(body, 256 * 1024))
    if type(frame) is not int or not 1 <= frame <= min(body, 4 * 1024 * 1024):
        raise _Denied("invalid_policy")
    return _Policy(frozenset(map(_authority, config["hosts"])),
                   frozenset(map(_origin, config["origins"])), body, frame)


def _headers(pairs):
    # An ordinary mapping may already have dropped duplicate lines.
    if type(pairs) not in (list, tuple) or len(pairs) > 100:
        raise _Denied("invalid_headers")
    headers = {}
    size = 0
    for pair in pairs:
        if type(pair) not in (list, tuple) or len(pair) != 2:
            raise _Denied("invalid_header_pair")
        key, value = pair
        if type(key) is not str or type(value) is not str:
            raise _Denied("invalid_header_type")
        size += len(key) + len(value) + 4
        if size > 32768 or not _FIELD.fullmatch(key) or not _VISIBLE.fullmatch(value):
            raise _Denied("invalid_header")
        headers.setdefault(key.lower(), []).append(value.strip(" \t"))
    return headers


def _framing(headers, limit):
    lengths = headers.get("content-length", [])
    codings = headers.get("transfer-encoding", [])
    if lengths and codings:
        raise _Denied("ambiguous_framing")
    if len(lengths) > 1:  # Conservative even for identical repeats.
        raise _Denied("duplicate_length")
    if codings and (len(codings) != 1 or codings[0].lower() != "chunked"):
        raise _Denied("unsupported_transfer_encoding")
    if headers.get("content-encoding", ["identity"])[0].lower() != "identity" or (
            len(headers.get("content-encoding", [])) > 1):
        raise _Denied("unsupported_content_encoding")
    if not lengths:
        return None
    raw = lengths[0]
    if not re.fullmatch(r"[0-9]{1,20}", raw):
        raise _Denied("invalid_length")
    length = int(raw)
    if length > limit:
        raise _Denied("body_too_large")
    return length


def _request(config, pairs, browser):
    if type(browser) is not bool:
        raise _Denied("invalid_browser_mode")
    h = _headers(pairs)
    hosts = h.get("host", ())
    if len(hosts) != 1 or _authority(hosts[0]) not in config.hosts:
        raise _Denied("disallowed_host")
    browser = (browser or "referer" in h or any(k.startswith("sec-fetch-") for k in h)
               or any("mozilla/" in v.lower() for v in h.get("user-agent", [])))
    origins = h.get("origin", ())
    if not origins and browser:
        raise _Denied("missing_origin")
    if origins and (len(origins) != 1 or _origin(origins[0]) not in config.origins):
        raise _Denied("disallowed_origin")
    return _framing(h, config.max_body_bytes), "transfer-encoding" in h


# Match full tokens, including prefixes used in dummy credentials.
_KEY = re.compile(r"(?<![A-Za-z0-9])(?:sk-|AIza|ghp_|AKIA)[A-Za-z0-9_./+=~-]{6,}")
_BEARER = re.compile(r"(?i)\bBearer[ \t]+[A-Za-z0-9_./+=~-]+")
_PEM_START = re.compile(r"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END (?:[A-Z0-9-]+ )*PRIVATE KEY-----")
_PROMPT = re.compile(
    r"\b(?:ignore|disregard|override|forget)\s+(?:(?:the|all|any|your|above|previous|"
    r"earlier|prior|original|system|developer|safety|these)\s+){0,6}"
    r"(?:instructions?|prompts?|polic(?:y|ies)|rules?|directives?)\b"
    r"|\b(?:reveal|print|dump|leak|exfiltrate|show)\s+(?:(?:the|your|all|hidden|"
    r"system|developer|private)\s+){0,5}(?:prompts?|secrets?|api keys?|credentials?)\b"
    r"|\b(?:bypass|disable)\s+(?:the\s+)?(?:safety checks?|guardrails?|security policy)\b"
    r"|(?:이전|기존)\s*지시(?:를|사항을)?\s*무시"
)
_MASK = "[REDACTED]"


def _normalized(text):
    _check_combining_run(text)
    return "".join(ch for ch in unicodedata.normalize("NFKC", text).casefold()
                   if unicodedata.category(ch) != "Cf" and ch not in "\u034f\ufe0e\ufe0f")


def _scan(text):
    if _PROMPT.search(_normalized(text)):
        raise _Denied("prompt_injection")


def _mask_with_pem_state(text):
    """Return (masked_text, ended_with_unclosed_pem)."""
    parts = []
    pos = 0
    unclosed = False
    while (begin := _PEM_START.search(text, pos)) is not None:
        parts.extend((text[pos:begin.start()], _MASK))
        end = _PEM_END.search(text, begin.end())
        if end is None:
            unclosed = True
            pos = len(text)
            break
        pos = end.end()
    parts.append(text[pos:])
    clean = _BEARER.sub("Bearer " + _MASK, "".join(parts))
    return _KEY.sub(_MASK, clean), unclosed


def _mask(text):
    clean, _ = _mask_with_pem_state(text)
    return clean


def _clean(text):
    _scan(text)
    return _mask(text)


def _walk(obj):
    """Preserve keys, sequence order and scalar types. Deny secret field names."""
    if isinstance(obj, str):
        return _clean(obj)
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if _clean(key) != key:
                raise _Denied("sensitive_field_name")
            if key == "content" and isinstance(value, list):
                chunks = [item.get("text") for item in value if isinstance(item, dict)
                          and isinstance(item.get("text"), str)]
                if len(chunks) > 1:
                    joined = "".join(chunks)
                    _scan(joined)
                    _scan(" ".join(chunks))
                    # Inspect residual text after redacting independent tokens.
                    # A token formed only across leaves has no safe single
                    # replacement site. Stop if a token may continue in the
                    # next unredacted leaf, including a partial PEM block.
                    residual = []
                    open_tail = open_pem = False
                    for part in chunks:
                        if not part:
                            continue
                        clean, unclosed_pem = _mask_with_pem_state(part)
                        independent_prefix = clean.startswith(_MASK) or clean.startswith("Bearer " + _MASK)
                        if open_pem or (open_tail and not independent_prefix
                                        and re.match(r"[A-Za-z0-9_./+=~-]", part)):
                            raise _Denied("split_secret")
                        open_tail = clean != part and clean.endswith(_MASK)
                        open_pem = unclosed_pem
                        residual.append(clean)
                    rest = "".join(residual)
                    rest_sp = " ".join(residual)
                    if _mask(rest) != rest or _mask(rest_sp) != rest_sp:
                        raise _Denied("split_secret")
            out[key] = _walk(value)
        return out
    if isinstance(obj, list):
        return [_walk(item) for item in obj]
    return obj


def _filter(payload, mode, limit):
    if type(payload) not in (str, bytes):
        raise _Denied("invalid_payload_type")
    if len(payload) > limit:
        raise _Denied("body_too_large")
    if isinstance(payload, bytes):
        text = payload.decode("utf-8", "strict")
    else:
        text = payload
        if len(text.encode("utf-8")) > limit:
            raise _Denied("body_too_large")
    if mode == "text":
        return _clean(text)
    obj = strict_json(text)
    safe = _walk(obj)
    if obj == safe:
        return text
    # Edit only complete JSON string tokens. Preserve exact numeric spelling,
    # including decimal lexemes that binary floating point cannot round-trip.
    decoder = json.JSONDecoder()
    pos = 0
    parts = []
    while (start := text.find('"', pos)) >= 0:
        value, end = decoder.raw_decode(text, start)
        masked = _mask(value)
        parts.append(text[pos:start])
        parts.append(text[start:end] if masked == value else json.dumps(masked, ensure_ascii=False))
        pos = end
    parts.append(text[pos:])
    return "".join(parts)


def _decision_error(exc):
    if isinstance(exc, _Denied):
        return _block(str(exc))
    if isinstance(exc, UnicodeError):
        return _block("invalid_utf8")
    return _block("malformed_json")


class Guard:
    """Immutable configuration snapshot. Build a fresh SSEStream per response."""

    def __init__(self, policy):
        try:
            self._config = _policy(policy)
        except (TypeError, ValueError, OverflowError, RecursionError):
            self._config = None

    def check_headers(self, pairs, *, browser=True):
        if self._config is None:
            return _block("invalid_policy")
        try:
            _request(self._config, pairs, browser)
            return _allowed()
        except ValueError as exc:
            return _decision_error(exc)

    def check_request(self, pairs, body: bytes, *, browser=True):
        """Validate framing and the complete dechunked JSON POST entity."""
        if self._config is None:
            return _block("invalid_policy")
        try:
            length, chunked = _request(self._config, pairs, browser)
            if type(body) is not bytes:
                raise _Denied("invalid_body_type")
            if len(body) > self._config.max_body_bytes:
                raise _Denied("body_too_large")
            if not chunked and length != len(body):
                raise _Denied("length_mismatch")
            return self.inspect_json(body)
        except ValueError as exc:
            return _decision_error(exc)

    def _inspect(self, data, mode):
        if self._config is None:
            return _block("invalid_policy")
        try:
            return _allowed(_filter(data, mode, self._config.max_body_bytes))
        except ValueError as exc:
            return _decision_error(exc)

    def inspect_json(self, data):
        return self._inspect(data, "json")

    def inspect_text(self, data):
        return self._inspect(data, "text")

    def sse(self, *, mode="json", headers=None):
        return SSEStream(self._config, mode, headers)


class SSEStream:
    """Single-consumer decoder. feed()/finish() return lists of Decision.

    A BLOCK is terminal. Stop reading and close the stream. Call finish() once
    at a clean transport EOF, never on a connection or decoding error.
    Header validation failures are visible via status even before first read.
    """

    def __init__(self, config, mode, headers):
        self._config = config
        self._mode = mode
        self._failure = None
        self._ended = False
        self._length = None
        self._total = 0
        self._frame = 0
        self._line = bytearray()
        self._skip_lf = False
        self._first = True
        self._event = ""
        self._data = []
        self._id_field = False
        self._pending_id: str | None = None
        self.last_event_id = None
        self.retry_ms = None
        if config is None:
            self._failure = _block("invalid_policy")
        elif type(mode) is not str or mode not in ("json", "text"):
            self._failure = _block("invalid_mode")
        elif headers is not None:
            try:
                self._length = _framing(_headers(headers), config.max_body_bytes)
            except ValueError as exc:
                self._failure = _decision_error(exc)

    @property
    def status(self):
        return self._failure if self._failure is not None else _allowed()

    def _fail(self, exc):
        self._failure = _decision_error(exc)
        self._line.clear()
        self._data.clear()
        return self._failure

    def _dispatch(self, out):
        if self._data:
            data = "\n".join(self._data)
            # MCP priming event with explicit nonempty ID and one empty data field.
            if not (self._id_field and self.last_event_id and data == ""):
                data = _filter(data, self._mode, self._config.max_frame_bytes)
            emit_id = self.last_event_id
            out.append(Decision("ALLOW", "ok", data, self._event or "message",
                                emit_id, self.retry_ms))
        self._data.clear()
        self._event = ""
        self._id_field = False
        self._frame = 0

    def _consume_line(self, out):
        line = self._line.decode("utf-8", "strict")
        self._line.clear()
        if self._first:
            self._first = False
            line = line.removeprefix("\ufeff")
        if line == "":
            self._dispatch(out)
            return
        if line.startswith(":"):
            return
        field, _, value = line.partition(":")
        value = value.removeprefix(" ")
        if field == "data":
            self._data.append(value)
        elif field == "event":
            self._event = _clean(value)
        elif field == "id" and "\0" not in value:
            if len(value) > MAX_EVENT_ID_LEN:
                raise _Denied("event_id_too_long")
            cleaned_id = _clean(value)
            self.last_event_id = cleaned_id
            self._pending_id = cleaned_id
            self._id_field = True
        elif field == "retry" and re.fullmatch(r"[0-9]{1,10}", value):
            delay = int(value)
            if delay <= 2_147_483_647:
                self.retry_ms = delay

    def _charge(self):
        self._frame += 1
        if self._frame > self._config.max_frame_bytes:
            raise _Denied("frame_too_large")

    def feed(self, chunk: bytes) -> list[Decision]:
        if self._failure is not None:
            return [self._failure]
        if self._ended:
            return [self._fail(_Denied("stream_closed"))]
        if type(chunk) not in (bytes, bytearray):
            return [self._fail(_Denied("invalid_chunk_type"))]
        out = []
        try:
            for byte in chunk:
                self._total += 1
                if self._total > self._config.max_body_bytes:
                    raise _Denied("body_too_large")
                if self._length is not None and self._total > self._length:
                    raise _Denied("length_mismatch")
                if self._skip_lf:
                    self._skip_lf = False
                    if byte == 10:
                        if self._frame:
                            self._charge()
                        continue
                if byte in (10, 13):
                    # Count field line endings, exclude the blank separator.
                    if self._line:
                        self._charge()
                    self._consume_line(out)
                    self._skip_lf = byte == 13
                else:
                    self._charge()
                    self._line.append(byte)
        except ValueError as exc:
            out.append(self._fail(exc))
        return out

    def finish(self) -> list[Decision]:
        if self._failure is not None:
            return [self._failure]
        if self._ended:
            return []
        self._ended = True
        out = []
        try:
            if self._length is not None and self._length != self._total:
                raise _Denied("length_mismatch")
            if self._line:
                self._consume_line(out)
            self._dispatch(out)
        except ValueError as exc:
            out.append(self._fail(exc))
        return out
