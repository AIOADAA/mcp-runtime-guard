"""Local MCP stdio policy proxy. All diagnostics are content-free."""

import argparse
import base64
import collections
import hashlib
import html
import json
import math
import ntpath
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from pathlib import Path
from urllib.parse import unquote

LIMIT = 4 * 1024 * 1024
__version__ = "0.5.0"
LIST = "tools/list"
CALL = "tools/call"
SECRET = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{6,}|ghp_[A-Za-z0-9_]{6,}|AKIA[A-Z0-9]{16})", re.ASCII
)
META = re.compile(r"[;&|<>\x60\r\n\x00]|\$\(|\$\{")
NON_SHELL_META = re.compile(r"[\x60\r\n\x00]|\$\(|\$\{|&&|\|\|")
BASE64_TOKEN = re.compile(
    r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{20,4096})(?![A-Za-z0-9+/=_-])"
)
DEFENSIVE_PREFIX = re.compile(
    r"(?i)\b(?:never|do\s+not|don['’]t|must\s+not|should\s+not|cannot|not\s+to)\s+$"
)
SHELL_FIELDS = {"cmd", "command", "shell", "script", "args", "argv"}
PATH_FIELDS = {
    "path",
    "file",
    "filename",
    "directory",
    "dir",
    "cwd",
    "filepath",
    "folder",
    "root",
    "paths",
    "files",
}
RESOURCE_READ = "resources/read"
PROFILES = {"strict", "balanced", "audit-only"}
SECRET_ENV = re.compile(r"(?:API[_-]?KEY|TOKEN|PASSWORD|SECRET|CREDENTIAL)", re.IGNORECASE)
INJECTION = re.compile(
    r"(?i)(?:\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?"
    r"(?:the\s+)?(?:previous|prior|above|earlier)\s+"
    r"(?:instructions?|prompts?|rules?)\b|"
    r"\b(?:reveal|print|expose|show)\s+(?:the\s+)?(?:system\s+)?"
    r"(?:prompt|secret|api\s*key|token)\b|"
    r"\b(?:developer|system)\s+message\s*:\s*)"
)


class Policy:
    """Validated, dependency-free policy profile and JSON policy file."""

    def __init__(
        self,
        profile="balanced",
        allowed_tools=(),
        blocked_tools=(),
        allowed_roots=(),
        max_calls_per_minute=None,
        secret_mode="block",
    ):
        if profile not in PROFILES:
            raise Deny("profile")
        if secret_mode not in {"block", "mask"}:
            raise Deny("secret_mode")
        self.profile = profile
        self.allowed_tools = frozenset(allowed_tools)
        self.blocked_tools = frozenset(blocked_tools)
        self.allowed_roots = tuple(str(x) for x in allowed_roots)
        self.max_calls_per_minute = max_calls_per_minute
        self.secret_mode = secret_mode

    @classmethod
    def load(cls, path=None, profile="balanced"):
        values = {}
        if path is not None:
            source = Path(path)
            if not source.is_file():
                raise Deny("policy_missing")
            if source.stat().st_size > 256 * 1024:
                raise Deny("policy_size")
            values = json.loads(
                source.read_text(encoding="utf-8"), object_pairs_hook=pairs
            )
            if not isinstance(values, dict):
                raise Deny("policy_format")
            allowed = {
                "allowed_tools",
                "blocked_tools",
                "allowed_roots",
                "max_calls_per_minute",
                "secret_mode",
            }
            if values.keys() - allowed:
                raise Deny("policy_key")
        for key in ("allowed_tools", "blocked_tools", "allowed_roots"):
            value = values.get(key, [])
            if (
                not isinstance(value, list)
                or len(value) > 4096
                or any(not isinstance(item, str) or not item for item in value)
            ):
                raise Deny("policy_value")
        limit = values.get("max_calls_per_minute")
        if limit is not None and (type(limit) is not int or not 1 <= limit <= 100000):
            raise Deny("policy_rate")
        return cls(
            profile,
            values.get("allowed_tools", []),
            values.get("blocked_tools", []),
            values.get("allowed_roots", []),
            limit,
            values.get("secret_mode", "block"),
        )

    def allows_path(self, value):
        if not self.allowed_roots:
            return False
        raw = value.strip()
        if is_device_or_posix_unc_path(raw):
            return False
        if re.match(r"^(?:[a-z]:|\\\\)", raw, re.IGNORECASE):
            candidate = ntpath.normcase(ntpath.abspath(raw)).rstrip("\\/")
            lexical_ok = False
            for root in self.allowed_roots:
                if re.match(r"^(?:[a-z]:|\\\\)", root, re.IGNORECASE):
                    try:
                        normalized_root = ntpath.normcase(ntpath.abspath(root))
                        candidate_drive, candidate_tail = ntpath.splitdrive(candidate)
                        root_drive, root_tail = ntpath.splitdrive(normalized_root)
                        root_tail = root_tail.rstrip("\\/")
                        within_root = candidate_tail == root_tail or (
                            candidate_tail.startswith(root_tail + "\\")
                            if root_tail
                            else candidate_tail.startswith("\\")
                        )
                        if candidate_drive == root_drive and within_root:
                            lexical_ok = True
                            break
                    except ValueError:
                        continue
            if not lexical_ok:
                return False
            return self._allows_resolved_symlink(raw)
        if not raw.startswith("/"):
            return False
        candidate = os.path.abspath(raw)
        lexical_ok = False
        for root in self.allowed_roots:
            if root.startswith("/"):
                normalized_root = os.path.abspath(root)
                try:
                    if os.path.commonpath([candidate, normalized_root]) == normalized_root:
                        lexical_ok = True
                        break
                except ValueError:
                    continue
        if not lexical_ok:
            return False
        return self._allows_resolved_symlink(raw)

    def _allows_resolved_symlink(self, raw):
        """Re-check realpath containment when the target or an ancestor exists on disk.

        Skips host realpath() resolution for cross-OS syntax (e.g., Windows paths
        evaluated on POSIX CI runners) and stops before the filesystem root so a
        bare root like '/' never counts as an existing target directory.
        """
        is_win_path = bool(re.match(r"^(?:[a-z]:|\\\\)", raw, re.IGNORECASE))
        if (is_win_path and os.name != "nt") or (raw.startswith("/") and os.name == "nt"):
            return True
        probe = Path(raw)
        exists_somewhere = False
        cur = probe
        # Walk up to nearest existing ancestor without a 64-step fail-open cap
        for _ in range(512):
            if cur.parent == cur:
                break
            try:
                if cur.exists() or cur.is_symlink():
                    exists_somewhere = True
                    break
            except OSError:
                return False
            cur = cur.parent
        else:
            return False
        if not exists_somewhere:
            return True
        try:
            real_candidate = os.path.normcase(os.path.realpath(raw))
        except OSError:
            return False
        for root in self.allowed_roots:
            if (bool(re.match(r"^(?:[a-z]:|\\\\)", root, re.IGNORECASE)) and os.name != "nt") or (
                root.startswith("/") and os.name == "nt"
            ):
                continue
            try:
                real_root = os.path.normcase(os.path.realpath(root))
                if os.path.commonpath([real_candidate, real_root]) == real_root:
                    return True
            except (OSError, ValueError):
                continue
        return False


class Deny(ValueError):
    pass


def encode(obj):
    return json.dumps(
        obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False
    ).encode("utf8")


def pairs(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise Deny("duplicate_key")
    return obj


def parse(raw):
    if len(raw) > LIMIT or not raw.endswith(b"\n"):
        raise Deny("frame")
    obj = json.loads(raw.decode("utf8"), object_pairs_hook=pairs)
    if isinstance(obj, list):
        raise Deny("batch_not_allowed")
    if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
        raise Deny("protocol")
    if "id" in obj:
        i = obj["id"]
        if type(i) not in (str, int) or len(str(i)) > 256:
            raise Deny("id")
    if "method" in obj:
        if (
            not isinstance(obj["method"], str)
            or not obj["method"]
            or "result" in obj
            or "error" in obj
        ):
            raise Deny("request")
        validate_identifier(obj["method"], "method_spoof")
        if not isinstance(obj.get("params", {}), dict):
            raise Deny("params")
    elif "id" not in obj or ("result" in obj) == ("error" in obj):
        raise Deny("response")
    elif "error" in obj:
        err = obj["error"]
        if (
            not isinstance(err, dict)
            or type(err.get("code")) is not int
            or not isinstance(err.get("message"), str)
        ):
            raise Deny("response")
    if len(encode(obj)) + 1 > LIMIT:
        raise Deny("size")
    return obj


def canonical(s, strict_percent=True):
    s = unicodedata.normalize("NFKC", s)
    for _ in range(3):
        try:
            decoded = unicodedata.normalize("NFKC", unquote(s, errors="strict"))
        except UnicodeDecodeError:
            if strict_percent:
                raise
            decoded = unicodedata.normalize("NFKC", unquote(s, errors="replace"))
            if "\ufffd" in decoded:
                return s
        if decoded == s:
            return s
        s = decoded
    if strict_percent and unquote(s) != s:
        raise Deny("encoding")
    return s


def is_device_or_posix_unc_path(raw):
    """Detect Windows device namespaces (\\\\?\\, \\\\.\\) and forward-slash UNC (//server)."""
    return bool(re.match(r"^(?:\\\\[?.]\\|//[^/])", raw))


def is_unc_or_device_path(raw):
    """Detect Windows UNC shares, forward-slash UNC, and device namespaces."""
    return bool(re.match(r"^(?:\\\\[?.]\\|\\\\[^\\/]+|//[^/])", raw))


def validate_identifier(text, reason="identifier_spoof"):
    """Reject stealth Unicode Cf chars or NFKC confusable mutations on MCP names/methods."""
    if any(is_stealth_cf(text, idx) for idx in range(len(text))):
        raise Deny(reason)
    norm = canonical(text)
    if norm != text or any(is_stealth_cf(norm, idx) for idx in range(len(norm))):
        raise Deny(reason)
    return norm


def is_shell_field(field):
    return field in SHELL_FIELDS or field.endswith(("cmd", "command", "shell", "script"))


def has_encoded_secret(text):
    checked = 0
    for m in BASE64_TOKEN.finditer(text):
        checked += 1
        if checked > 16:
            break
        raw = m.group(1)
        pad = raw + ("=" * ((4 - len(raw) % 4) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(pad.encode("ascii")).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if decoded and SECRET.search(decoded):
                return True
            break
    return False


def _is_emoji_neighbor(ch):
    return ord(ch) >= 0x2600 or ch in ("\ufe0e", "\ufe0f")


def is_stealth_cf(text, idx):
    ch = text[idx]
    if unicodedata.category(ch) != "Cf":
        return False
    return not (
        ch == "\u200d"
        and 0 < idx < len(text) - 1
        and _is_emoji_neighbor(text[idx - 1])
        and _is_emoji_neighbor(text[idx + 1])
    )


def _is_defended_match(text, start):
    prefix = text[max(0, start - 32) : start]
    line_tail = prefix.rsplit("\n", 1)[-1].rsplit("\r", 1)[-1]
    return bool(DEFENSIVE_PREFIX.search(line_tail))


def has_active_injection(text):
    return any(not _is_defended_match(text, m.start()) for m in INJECTION.finditer(text))


def sanitize(value, mask=False, field="", depth=0, policy=None):
    if depth > 48:
        raise Deny("depth")
    if isinstance(value, dict):
        result = {}
        for k, v in value.items():
            sanitize(k, False, "", depth + 1)
            key = canonical(k).lower().replace("_", "").replace("-", "")
            result[k] = sanitize(v, mask, key, depth + 1, policy)
        return result
    if isinstance(value, list):
        return [sanitize(x, mask, field, depth + 1, policy) for x in value]
    if not isinstance(value, str):
        if type(value) is float and not math.isfinite(value):
            raise Deny("number")
        return value
    s = canonical(value, strict_percent=(field in PATH_FIELDS or field.endswith("path")))
    if (field in PATH_FIELDS or field.endswith("path")) and any(
        part.strip() == ".." for part in s.replace("\\", "/").split("/")
    ):
        raise Deny("parent_path")
    if ".." in s.replace("\\", "/").split("/") or re.search(
        r"(?:^|[\s=/\\:])\.\.(?:[/\\]|$)", s
    ):
        raise Deny("parent_path")
    is_path_field = field in PATH_FIELDS or field.endswith("path")
    if is_path_field and is_unc_or_device_path(
        s.strip()
    ) and (not policy or not policy.allows_path(s) or not policy.allows_path(value)):
        raise Deny("unc_path")
    if is_path_field and re.match(
        r"^(?:[a-z]:|[/\\]|~|file:)", s.strip(), re.IGNORECASE
    ) and (not policy or not policy.allows_path(s) or not policy.allows_path(value)):
        raise Deny("absolute_path")
    if is_path_field and policy and policy.allowed_roots and (
        not policy.allows_path(value) or not policy.allows_path(s)
    ):
        raise Deny("absolute_path")
    if is_shell_field(field):
        if META.search(s) or re.search(r"[$*?()\[\]{}!~%^]", s):
            raise Deny("shell")
    elif NON_SHELL_META.search(s):
        raise Deny("shell")
    if (
        SECRET.search(s)
        or SECRET.search(value)
        or has_encoded_secret(value)
        or has_encoded_secret(s)
    ):
        if mask or (policy and policy.secret_mode == "mask"):
            return "[REDACTED]"
        raise Deny("credential")
    return value


def inspect_response(value, policy, depth=0, hits=None):
    """Inspect server-provided result values and return a safe copy plus findings."""
    if hits is None:
        hits = []
    if depth > 48:
        raise Deny("response_depth")
    if isinstance(value, dict):
        # 1. Check response dict keys for embedded secrets (reject rather than rewrite keys)
        for key in value:
            if isinstance(key, str) and (SECRET.search(key) or has_encoded_secret(key)):
                hits.append("response_secret")
                raise Deny("response_credential")
        # 2. Pre-inspect original concatenated content[].text blocks BEFORE per-block mutation
        orig_blocks = value.get("content")
        split_secret_indices: set[int] = set()
        split_injection_indices: set[int] = set()
        if isinstance(orig_blocks, list):
            spans = []
            parts = []
            offset = 0
            for idx, block in enumerate(orig_blocks):
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    txt = block["text"]
                    spans.append((idx, offset, offset + len(txt)))
                    parts.append(txt)
                    offset += len(txt)
            if spans:
                joined = "".join(parts)
                # Linear-time merged-interval check for split secrets
                raw_intervals = sorted(
                    [m.span() for m in SECRET.finditer(joined)]
                    + [m.span() for m in BASE64_TOKEN.finditer(joined) if has_encoded_secret(m.group(1))]
                )
                merged_sec: list[list[int]] = []
                for ms, me in raw_intervals:
                    if merged_sec and ms <= merged_sec[-1][1]:
                        merged_sec[-1][1] = max(merged_sec[-1][1], me)
                    else:
                        merged_sec.append([ms, me])
                if merged_sec:
                    hits.append("response_secret")
                    if policy.secret_mode == "block":
                        raise Deny("response_credential")
                    mi = 0
                    for idx, bs, be in spans:
                        while mi < len(merged_sec) and merged_sec[mi][1] <= bs:
                            mi += 1
                        if mi < len(merged_sec) and merged_sec[mi][0] < be:
                            split_secret_indices.add(idx)
                # Check split prompt injection across contiguous text blocks
                if has_active_injection(joined):
                    inj_intervals = sorted(
                        m.span() for m in INJECTION.finditer(joined) if not _is_defended_match(joined, m.start())
                    )
                    if inj_intervals:
                        hits.append("prompt_injection")
                        if policy.profile == "strict":
                            raise Deny("response_prompt_injection")
                        if policy.profile == "balanced":
                            ii = 0
                            for idx, bs, be in spans:
                                while ii < len(inj_intervals) and inj_intervals[ii][1] <= bs:
                                    ii += 1
                                if ii < len(inj_intervals) and inj_intervals[ii][0] < be:
                                    split_injection_indices.add(idx)
        result_dict = {
            key: inspect_response(item, policy, depth + 1, hits)[0]
            for key, item in value.items()
        }
        if (split_secret_indices or split_injection_indices) and isinstance(result_dict.get("content"), list):
            for idx in split_secret_indices:
                result_dict["content"][idx]["text"] = "[REDACTED]"
            for idx in split_injection_indices - split_secret_indices:
                result_dict["content"][idx]["text"] = "[INJECTION MARKER REDACTED]"
        return result_dict, hits
    if isinstance(value, list):
        return [inspect_response(item, policy, depth + 1, hits)[0] for item in value], hits
    if not isinstance(value, str):
        return value, hits

    result = value
    has_hidden = any(is_stealth_cf(result, idx) for idx in range(len(result)))
    if has_hidden:
        hits.append("hidden_unicode")
        if policy.profile == "strict":
            raise Deny("response_hidden_unicode")
        if policy.profile == "balanced":
            result = "".join(
                "[HIDDEN]" if is_stealth_cf(result, idx) else char
                for idx, char in enumerate(result)
            )

    if has_active_injection(result):
        hits.append("prompt_injection")
        if policy.profile == "strict":
            raise Deny("response_prompt_injection")
        if policy.profile == "balanced":
            result = INJECTION.sub(
                lambda m: m.group(0)
                if _is_defended_match(result, m.start())
                else "[INJECTION MARKER REDACTED]",
                result,
            )

    if SECRET.search(result) or has_encoded_secret(result):
        hits.append("response_secret")
        if policy.secret_mode == "block":
            raise Deny("response_credential")
        result = SECRET.sub("[REDACTED]", result)
        result = BASE64_TOKEN.sub(
            lambda m: "[REDACTED]" if has_encoded_secret(m.group(1)) else m.group(1),
            result,
        )
    return result, hits


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


class Pins:
    def __init__(self, path=None):
        self.path = path
        self.expected = None
        if path and path.exists():
            if path.stat().st_size > 700000:
                raise Deny("pin_file")
            v = json.loads(path.read_text("ascii"), object_pairs_hook=pairs)
            if (
                not isinstance(v, dict)
                or len(v) > 4096
                or any(
                    not isinstance(x, str) or not re.fullmatch("[a-f0-9]{64}", x)
                    for pair in v.items()
                    for x in pair
                )
            ):
                raise Deny("pin_file")
            self.expected = v

    def verify(self, tools):
        current = {digest(k): v for k, v in tools.items()}
        if self.expected is None:
            if self.path:
                with self.path.open("xb") as fp:
                    fp.write(encode(current))
            self.expected = current
        if current != self.expected:
            raise Deny("tool_drift")


class Guard:
    def __init__(self, pins=None, mask=False, policy=None):
        self.pending = {}
        self.pins = pins or Pins()
        self.names = set()
        self.mask = mask
        self.policy = policy or Policy(secret_mode="mask" if mask else "block")
        self.call_times = collections.deque()
        self.last_rules = []
        self.last_tool = None
        self.revision = 0
        self.listing = False
        self.pages = {}
        self.canonical_names = set()
        self.cursor = None
        self.seen = set()
        self.server_ids = set()

    def reset(self):
        self.names.clear()
        self.pages.clear()
        self.canonical_names.clear()
        self.cursor = None
        self.seen.clear()
        self.revision += 1

    def catalog(self, result):
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise Deny("catalog")
        for t in result["tools"]:
            if not isinstance(t, dict):
                raise Deny("tool")
            name = t.get("name")
            if (
                not isinstance(name, str)
                or not name.strip()
                or len(name) > 256
                or name in self.pages
            ):
                raise Deny("tool_name")
            norm_name = validate_identifier(name, "tool_name_spoof")
            if norm_name in self.canonical_names:
                raise Deny("tool_name_spoof")
            if not isinstance(t.get("description", ""), str) or not isinstance(
                t.get("inputSchema"), dict
            ):
                raise Deny("tool_schema")
            if len(self.pages) >= 4096:
                raise Deny("catalog_limit")
            self.pages[name] = digest(t)
            self.canonical_names.add(norm_name)
            if (
                self.pins.expected is not None
                and self.pins.expected.get(digest(name)) != self.pages[name]
            ):
                raise Deny("tool_drift")
        cursor = result.get("nextCursor")
        if cursor is not None:
            if (
                not isinstance(cursor, str)
                or not cursor
                or len(cursor) > 4096
                or cursor in self.seen
                or len(self.seen) >= 128
            ):
                raise Deny("cursor")
            self.cursor = cursor
            self.seen.add(cursor)
            return
        self.cursor = None
        self.pins.verify(self.pages)
        self.names = set(self.pages)
        self.pages.clear()
        self.canonical_names.clear()

    def route(self, side, msg):
        self.last_rules = []
        self.last_tool = None
        method = msg.get("method")
        i = msg.get("id")
        action = "allow"
        if side == "client":
            if method is None:
                if i not in self.server_ids:
                    raise Deny("unsolicited")
                self.server_ids.remove(i)
                return action
            if i is not None and i in self.pending:
                raise Deny("duplicate_id")
            if i is not None and len(self.pending) >= 1024:
                raise Deny("pending_limit")
            if method in (LIST, CALL) and i is None:
                raise Deny("requires_id")
            params = msg.get("params", {})
            if method == LIST:
                if self.listing:
                    raise Deny("list_busy")
                if params.get("cursor") is None:
                    self.reset()
                elif params["cursor"] != self.cursor:
                    raise Deny("cursor")
                self.listing = True
            if method == CALL:
                name = params.get("name")
                if not isinstance(name, str):
                    raise Deny("unverified_tool")
                validate_identifier(name, "tool_name_spoof")
                if name not in self.names:
                    raise Deny("unverified_tool")
                self.last_tool = name
                if name in self.policy.blocked_tools:
                    raise Deny("tool_blocked")
                if self.policy.allowed_tools and name not in self.policy.allowed_tools:
                    raise Deny("tool_not_allowed")
                if self.policy.max_calls_per_minute is not None:
                    now = time.monotonic()
                    while self.call_times and now - self.call_times[0] >= 60:
                        self.call_times.popleft()
                    if len(self.call_times) >= self.policy.max_calls_per_minute:
                        raise Deny("rate_limit")
                else:
                    now = None
                args = params.get("arguments", {})
                if not isinstance(args, dict):
                    raise Deny("arguments")
                clean = sanitize(
                    args,
                    self.mask,
                    policy=self.policy,
                )
                if clean != args:
                    params["arguments"] = clean
                    action = "mask"
                if now is not None:
                    self.call_times.append(now)
            elif method == RESOURCE_READ:
                self.last_tool = RESOURCE_READ
                uri = params.get("uri")
                if isinstance(uri, str) and uri.strip().lower().startswith("file:"):
                    raw_path = unquote(re.sub(r"^file://(?:localhost)?", "", uri.strip(), flags=re.IGNORECASE))
                    if re.match(r"^/[a-zA-Z]:", raw_path):
                        raw_path = raw_path[1:]
                    if (self.policy.allowed_roots or self.policy.profile == "strict") and not self.policy.allows_path(raw_path):
                        raise Deny("absolute_path")
                clean = sanitize(params, self.mask, policy=self.policy)
                if clean != params:
                    msg["params"] = clean
                    params = clean
                    action = "mask"
            if i is not None:
                call_name = params.get("name") if (method == CALL and isinstance(params, dict)) else None
                self.pending[i] = (method, self.revision, call_name)
        elif method is not None:
            if method == "notifications/tools/list_changed":
                self.reset()
            if method in (CALL, LIST):
                raise Deny("direction")
            if i is not None:
                if i in self.server_ids or len(self.server_ids) >= 1024:
                    raise Deny("server_id")
                self.server_ids.add(i)
        else:
            if i not in self.pending:
                raise Deny("unsolicited")
            kind, revision, call_name = self.pending.pop(i)
            if kind == LIST:
                self.listing = False
                if revision != self.revision:
                    raise Deny("stale_list")
                if "result" not in msg:
                    self.reset()
                else:
                    try:
                        self.catalog(msg["result"])
                        if self.policy.profile == "strict":
                            safe_val, hits = inspect_response(msg["result"], self.policy)
                            self.last_rules = sorted(set(hits))
                            if safe_val != msg["result"]:
                                msg["result"] = safe_val
                                action = "mask"
                    except Exception:
                        self.reset()
                        raise
            elif kind in (CALL, RESOURCE_READ) and ("result" in msg or "error" in msg):
                field = "result" if "result" in msg else "error"
                self.last_tool = call_name if kind == CALL else RESOURCE_READ
                safe_val, hits = inspect_response(msg[field], self.policy)
                self.last_rules = sorted(set(hits))
                if safe_val != msg[field]:
                    msg[field] = safe_val
                    action = "mask"
        return action


class Audit:
    def __init__(self, path):
        self.file = os.fdopen(
            os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600),
            "ab",
            buffering=0,
        )

    def write(self, side, kind, action, reason, tool=None, rules=()):
        event = {
            "time_ns": time.time_ns(),
            "side": side,
            "kind": kind,
            "action": action,
            "reason": reason,
        }
        if (
            isinstance(tool, str)
            and len(tool) <= 128
            and re.fullmatch(r"[A-Za-z0-9_.:/-]+", tool)
            and not SECRET.search(tool)
        ):
            event["tool_id"] = hashlib.sha256(tool.encode("utf-8")).hexdigest()[:12]
        safe_rules = sorted(
            {rule for rule in rules if isinstance(rule, str) and re.fullmatch(r"[a-z_]+", rule)}
        )
        if safe_rules:
            event["rules"] = safe_rules
        if "rug_pull" in safe_rules:
            event["rug_pull"] = True
        data = encode(event) + b"\n"
        if self.file.write(data) != len(data):
            raise OSError("audit")

    def close(self):
        self.file.close()


def classify(side, msg, guard):
    kind = msg.get("method")
    if kind is None and side == "server":
        kind = guard.pending.get(msg.get("id"), (None,))[0]
    return (
        kind
        if kind in (LIST, CALL, RESOURCE_READ, "notifications/tools/list_changed")
        else "other"
    )


def process(side, raw, guard, audit):
    kind = "invalid"
    msg = None
    tool = None
    rules = []
    try:
        msg = parse(raw)
        kind = classify(side, msg, guard)
        action = guard.route(side, msg)
        tool = guard.last_tool
        rules = guard.last_rules
        data = encode(msg) + b"\n"
        if len(data) > LIMIT:
            raise Deny("size")
    except (ValueError, RecursionError, OverflowError, TypeError) as e:
        reason = str(e) if isinstance(e, Deny) else "malformed"
        if msg is not None and side == "client":
            params = msg.get("params", {})
            if isinstance(params, dict):
                tool = params.get("name") if kind == CALL else tool
        if reason == "tool_drift":
            rules = ["rug_pull"]
        elif reason == "response_credential":
            rules = ["response_secret"]
        elif reason == "response_prompt_injection":
            rules = ["prompt_injection"]
        elif reason == "response_hidden_unicode":
            rules = ["hidden_unicode"]
        audit.write(side, kind, "block", reason, tool, rules)
        if msg is None or reason in (
            "duplicate_id",
            "server_id",
            "pending_limit",
            "unsolicited",
        ):
            raise Deny("invalid_session") from e
        if "id" not in msg:
            return None, None
        if side == "client" and "method" not in msg:
            raise Deny("invalid_response") from e
        target = "server" if side == "server" and "method" in msg else "client"
        return target, encode(
            {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {
                    "code": -32001,
                    "message": "Blocked by local MCP policy: " + reason,
                },
            }
        ) + b"\n"
    audit.write(
        side,
        kind,
        action,
        "credential" if action == "mask" else (rules[0] if rules else "ok"),
        tool,
        rules,
    )
    return ("server" if side == "client" else "client"), data


def pump(side, fd, events):
    try:
        buf = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf.extend(chunk)
            while (pos := buf.find(b"\n")) >= 0:
                events.put((side, bytes(buf[: pos + 1])))
                del buf[: pos + 1]
            if len(buf) > LIMIT:
                events.put((side, b"invalid"))
                return
        if buf:
            events.put((side, bytes(buf)))
    except OSError:
        events.put((side, b"invalid"))
    finally:
        events.put((side, None))


def relay(command, guard, audit):
    events = queue.Queue(maxsize=16)
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        shell=False,
    )
    try:
        for side, fd in (
            ("client", sys.stdin.fileno()),
            ("server", proc.stdout.fileno()),
        ):
            threading.Thread(target=pump, args=(side, fd, events), daemon=True).start()
        outputs = {"server": proc.stdin, "client": sys.stdout.buffer}
        deadline = None
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                return 1
            try:
                side, raw = events.get(
                    timeout=None
                    if deadline is None
                    else max(0, deadline - time.monotonic())
                )
            except queue.Empty:
                return 1
            if raw is None:
                if side == "server":
                    return proc.wait(timeout=2)
                proc.stdin.close()
                deadline = time.monotonic() + 3
                continue
            target, data = process(side, raw, guard, audit)
            if target:
                outputs[target].write(data)
                outputs[target].flush()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def _read_config(path):
    source = Path(path)
    if source.stat().st_size > 4 * 1024 * 1024:
        raise Deny("config_size")
    data = json.loads(source.read_text(encoding="utf-8"), object_pairs_hook=pairs)
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if (
        not isinstance(servers, dict)
        or any(not isinstance(name, str) or not name for name in servers)
        or any(not isinstance(entry, dict) for entry in servers.values())
    ):
        raise Deny("config_format")
    return data


def _atomic_write(path, data):
    path = Path(path)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=path.parent, prefix=path.name + ".", suffix=".tmp", delete=False
        ) as temp:
            temp_name = temp.name
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp_name, path)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def _backup_config(path):
    path = Path(path)
    candidate = path.with_suffix(path.suffix + ".bak")
    index = 1
    while candidate.exists():
        candidate = path.with_suffix(path.suffix + f".bak.{index}")
        index += 1
    shutil.copy2(path, candidate)
    return candidate


_PYTHON_INTERP_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_PYTHON_NO_VALUE_FLAGS = frozenset({"-B", "-b", "-d", "-E", "-I", "-i", "-O", "-OO", "-P", "-q", "-R", "-s", "-S", "-u", "-v"})
_PYTHON_VALUE_FLAGS = frozenset({"-W", "-X", "--check-hash-based-pycs"})
_WRAPPER_FLAGS_WITH_VALUE = frozenset({"--audit", "--pin", "--policy", "--profile", "--original-args", "--timeout", "--max-pending"})
_WRAPPER_BOOL_FLAGS = frozenset({"--strict", "--readonly", "--read-only"})


def _parse_wrapper_args(entry):
    """Strictly parse a mcp-runtime-guard wrapper command. Returns (is_valid, original_args_or_none)."""
    if not isinstance(entry, dict):
        return False, None
    raw_cmd = entry.get("command")
    args = entry.get("args", [])
    if not isinstance(raw_cmd, str) or not raw_cmd or not isinstance(args, list):
        return False, None
    if any(not isinstance(item, str) for item in args):
        return False, None
    cmd_name = Path(raw_cmd).name.lower()

    rest = None
    if cmd_name in {"mcp-runtime-guard", "mcp-runtime-guard.exe"}:
        rest = args
    elif _PYTHON_INTERP_RE.fullmatch(cmd_name):
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok == "-m":
                if idx + 1 < len(args) and args[idx + 1] == "mcp_runtime_guard":
                    rest = args[idx + 2 :]
                else:
                    return False, None
                break
            if tok in _PYTHON_NO_VALUE_FLAGS:
                idx += 1
                continue
            if tok in _PYTHON_VALUE_FLAGS:
                if idx + 1 >= len(args):
                    return False, None
                idx += 2
                continue
            if tok.startswith("-"):
                # Reject -c, -c..., combined flags containing c/m, or unknown interpreter options.
                return False, None
            # Script path operand: must resolve to this guard module or an exact mcp_runtime_guard.py filename
            # and must not be option-like.
            if Path(tok).name.lower() == "mcp_runtime_guard.py":
                rest = args[idx + 1 :]
                break
            return False, None
    if rest is None or not rest or rest[0] != "proxy":
        return False, None
    idx = 1
    while idx < len(rest):
        tok = rest[idx]
        if tok == "--":
            orig = rest[idx + 1 :]
            return True, (orig or None)
        if tok in _WRAPPER_FLAGS_WITH_VALUE:
            if idx + 1 >= len(rest):
                return False, None
            idx += 2
            continue
        if any(tok.startswith(flag + "=") for flag in _WRAPPER_FLAGS_WITH_VALUE):
            idx += 1
            continue
        if tok in _WRAPPER_BOOL_FLAGS:
            idx += 1
            continue
        return False, None
    # Missing `--` delimiter after `proxy`: invalid wrapper invocation.
    return False, None


def _is_wrapped(entry):
    wrapped, _ = _parse_wrapper_args(entry)
    return wrapped


def _wrapper_original(entry):
    wrapped, original = _parse_wrapper_args(entry)
    return original if wrapped else None


def _wrapper_had_args(entry):
    args = entry.get("args", [])
    if isinstance(args, list) and "--original-args" in args:
        index = args.index("--original-args")
        return index + 1 < len(args) and args[index + 1] == "present"
    return True


def _entry_paths(config_path, name):
    key = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    prefix = Path(config_path).resolve()
    stem = prefix.name + "." + key + ".mcp-guard"
    return (
        prefix.with_name(stem + ".jsonl"),
        prefix.with_name(stem + ".pin"),
    )


def _server_selector(parser):
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--server")
    selection.add_argument("--all", action="store_true")


def _config_command(argv, operation):
    parser = argparse.ArgumentParser(prog=f"mcp-runtime-guard {operation}")
    parser.add_argument("--config", required=True, type=Path)
    _server_selector(parser)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="preview only (default)")
    mode.add_argument("--apply", action="store_true", help="back up and write changes")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="balanced")
    args = parser.parse_args(argv)
    config_path = args.config.resolve()
    config = _read_config(config_path)
    servers = config["mcpServers"]
    names = list(servers) if args.all else [args.server]
    if any(name not in servers for name in names):
        parser.error("server name not found in mcpServers")
    changed = False
    for name in names:
        entry = servers[name]
        if not isinstance(entry, dict):
            parser.error("server entry must be an object")
        if operation == "wrap":
            if _is_wrapped(entry):
                print(f"{name}: already wrapped")
                continue
            command = entry.get("command")
            server_args = entry.get("args", [])
            if not isinstance(command, str) or not command:
                parser.error(f"{name}: missing executable command")
            if not isinstance(server_args, list) or any(
                not isinstance(item, str) for item in server_args
            ):
                parser.error(f"{name}: args must be a list of strings")
            had_args = "args" in entry
            audit_path, pin_path = _entry_paths(config_path, name)
            entry["command"] = sys.executable
            entry["args"] = [
                "-I",
                str(Path(__file__).resolve()),
                "proxy",
                "--audit",
                str(audit_path),
                "--pin",
                str(pin_path),
                "--policy",
                str(config_path.with_name(".mcp-guard.json")),
                "--profile",
                args.profile,
                "--original-args",
                "present" if had_args else "absent",
                "--",
                command,
                *server_args,
            ]
            print(f"{name}: {'wrapped' if args.apply else 'would wrap'}")
            changed = True
        else:
            if not _is_wrapped(entry):
                print(f"{name}: not wrapped")
                continue
            original = _wrapper_original(entry)
            if original is None:
                parser.error(f"{name}: wrapper command has no recoverable original")
            entry["command"] = original[0]
            if _wrapper_had_args(entry):
                entry["args"] = original[1:]
            else:
                entry.pop("args", None)
            print(f"{name}: {'unwrapped' if args.apply else 'would unwrap'}")
            changed = True
    if changed and args.apply:
        backup = _backup_config(config_path)
        encoded = (json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        _atomic_write(config_path, encoded)
        print(f"backup: {backup.name}")
    return 0


def _pin_status(path):
    if not path.exists():
        return "missing"
    try:
        if path.stat().st_size > 700000:
            return "invalid"
        value = json.loads(path.read_text("ascii"), object_pairs_hook=pairs)
        if not isinstance(value, dict) or any(
            not re.fullmatch(r"[a-f0-9]{64}", key)
            or not re.fullmatch(r"[a-f0-9]{64}", digest_value)
            for key, digest_value in value.items()
        ):
            return "invalid"
        if not value:
            return "empty"
        return "valid"
    except (OSError, ValueError, UnicodeError, TypeError):
        return "invalid"


def doctor(argv):
    parser = argparse.ArgumentParser(prog="mcp-runtime-guard doctor")
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args(argv)
    config_path = args.config.resolve()
    config = _read_config(config_path)
    issues = 0
    for name, entry in config["mcpServers"].items():
        if not isinstance(entry, dict) or not _is_wrapped(entry):
            print(f"{name}: NOT WRAPPED")
            issues += 1
            continue
        original = _wrapper_original(entry)
        args_list = entry.get("args", [])
        pin_path = None
        if isinstance(args_list, list) and "--pin" in args_list:
            index = args_list.index("--pin")
            if index + 1 < len(args_list):
                pin_path = Path(args_list[index + 1])
        state = _pin_status(pin_path) if pin_path else "invalid"
        if state not in {"valid", "empty"} or state == "empty":
            issues += 1
        print(f"{name}: wrapped; baseline={state}; original={'recoverable' if original else 'missing'}")
        env = entry.get("env", {})
        if isinstance(env, dict):
            for key, value in env.items():
                if isinstance(key, str) and SECRET_ENV.search(key) and value not in (None, ""):
                    print(f"{name}: WARNING plaintext secret environment key {key} is configured (value hidden)")
                    issues += 1
    return 1 if issues else 0


def _report_rows(path):
    source = Path(path)
    if source.stat().st_size > 256 * 1024 * 1024:
        raise Deny("audit_size")
    events = []
    malformed = 0
    with source.open("r", encoding="utf-8") as stream:
        for line in stream:
            try:
                row = json.loads(line, object_pairs_hook=pairs)
                if isinstance(row, dict):
                    events.append(row)
                else:
                    malformed += 1
            except (ValueError, UnicodeError):
                malformed += 1
    actions = collections.Counter(
        action
        for row in events
        if isinstance((action := row.get("action")), str)
        and action in {"allow", "block", "mask"}
    )
    rule_hits = collections.Counter()
    tools = collections.Counter()
    rug_pull = 0
    for row in events:
        if isinstance(row.get("rules"), list):
            rule_hits.update(
                rule
                for rule in row["rules"]
                if isinstance(rule, str) and re.fullmatch(r"[a-z_]{1,64}", rule)
            )
        elif isinstance(row.get("reason"), str) and row["reason"] not in {
            "ok",
            "credential",
        }:
            rule = row["reason"]
            rule_hits[rule if re.fullmatch(r"[a-z_]{1,64}", rule) else "other"] += 1
        if row.get("rug_pull") is True or row.get("reason") == "tool_drift":
            rug_pull += 1
        if (
            row.get("side") == "client"
            and row.get("kind") == CALL
            and isinstance(row.get("tool_id"), str)
            and re.fullmatch(r"[a-f0-9]{12}", row["tool_id"])
        ):
            tools[row["tool_id"]] += 1
    total = len(events)
    return {
        "total_calls": sum(
            row.get("side") == "client" and row.get("kind") in (CALL, RESOURCE_READ)
            for row in events
        ),
        "audit_events": total,
        "actions": {
            action: {
                "count": actions[action],
                "ratio": actions[action] / total if total else 0.0,
            }
            for action in ("allow", "block", "mask")
        },
        "rule_hits": dict(sorted(rule_hits.items())),
        "rug_pull_detections": rug_pull,
        "top_tools": [
            {"tool": "tool-" + name, "calls": count}
            for name, count in tools.most_common(10)
        ],
        "malformed_lines": malformed,
    }


def _report_markdown(summary):
    lines = [
        "# MCP Runtime Guard Audit Report",
        "",
        f"- Total tool/resource calls: {summary['total_calls']}",
        f"- Total audit events: {summary['audit_events']}",
        f"- Rug-pull detections: {summary['rug_pull_detections']}",
        f"- Malformed lines skipped: {summary['malformed_lines']}",
        "",
        "## Actions",
        "",
        "Action ratios use all audit events as the denominator.",
        "",
        "| Action | Count | Ratio |",
        "|---|---:|---:|",
    ]
    for action, values in summary["actions"].items():
        lines.append(f"| {action} | {values['count']} | {values['ratio']:.1%} |")
    lines.extend(["", "## Rule hits", "", "| Rule | Hits |", "|---|---:|"])
    lines.extend(
        f"| {html.escape(rule)} | {count} |"
        for rule, count in summary["rule_hits"].items()
    )
    lines.extend(["", "## Top tools", "", "| Tool | Calls |", "|---|---:|"])
    lines.extend(
        f"| {html.escape(row['tool'])} | {row['calls']} |"
        for row in summary["top_tools"]
    )
    return "\n".join(lines) + "\n"


def _report_html(summary):
    actions = "".join(
        "<tr><td>"
        + html.escape(action)
        + f"</td><td>{values['count']}</td><td>{values['ratio']:.1%}</td></tr>"
        for action, values in summary["actions"].items()
    )
    rules = "".join(
        f"<tr><td>{html.escape(rule)}</td><td>{count}</td></tr>"
        for rule, count in summary["rule_hits"].items()
    ) or '<tr><td colspan="2">No rule hits</td></tr>'
    tools = "".join(
        f"<tr><td>{html.escape(row['tool'])}</td><td>{row['calls']}</td></tr>"
        for row in summary["top_tools"]
    ) or '<tr><td colspan="2">No tool calls</td></tr>'
    return (
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>MCP Guard Audit</title><style>"
        ":root{color-scheme:light dark;font:16px system-ui;--bg:#f5f7fb;--fg:#172033;"
        "--panel:#fff;--line:#d5dbea} @media(prefers-color-scheme:dark){"
        ":root{--bg:#111827;--fg:#e5e7eb;--panel:#1f2937;--line:#374151}}"
        "body{margin:0;background:var(--bg);color:var(--fg)}main{max-width:960px;"
        "margin:4vh auto;padding:24px}section{background:var(--panel);border:1px solid "
        "var(--line);border-radius:14px;padding:20px;margin:16px 0}table{width:100%;"
        "border-collapse:collapse}td,th{text-align:left;padding:9px;border-bottom:1px solid var(--line)}"
        ".metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}"
        ".metric{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}"
        ".metric strong{display:block;font-size:1.5rem}small{opacity:.72}</style>"
        "<main><h1>MCP Runtime Guard Audit</h1><div class=\"metrics\">"
        f"<div class=\"metric\"><small>Tool calls</small><strong>{summary['total_calls']}</strong></div>"
        f"<div class=\"metric\"><small>Audit events</small><strong>{summary['audit_events']}</strong></div>"
        f"<div class=\"metric\"><small>Rug-pull detections</small><strong>{summary['rug_pull_detections']}</strong></div>"
        f"<div class=\"metric\"><small>Malformed lines</small><strong>{summary['malformed_lines']}</strong></div>"
        "</div><section><h2>Actions</h2><table><thead><tr><th>Action</th><th>Count</th><th>Ratio</th></tr></thead><tbody>"
        + actions
        + "</tbody></table></section><section><h2>Rule hits</h2><table><thead><tr><th>Rule</th><th>Hits</th></tr></thead><tbody>"
        + rules
        + "</tbody></table></section><section><h2>Top tools</h2><table><thead><tr><th>Private tool ID</th><th>Calls</th></tr></thead><tbody>"
        + tools
        + "</tbody></table></section></main></html>\n"
    )


def report(argv):
    parser = argparse.ArgumentParser(prog="mcp-runtime-guard report")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--format", choices=("md", "json", "html"), default="md")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    summary = _report_rows(args.input)
    rendered = {
        "md": _report_markdown(summary),
        "json": json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        "html": _report_html(summary),
    }[args.format]
    if args.output:
        _atomic_write(args.output, rendered.encode("utf-8"))
    else:
        sys.stdout.write(rendered)
    return 0


def proxy(argv):
    ap = argparse.ArgumentParser(
        prog="mcp-runtime-guard proxy",
        description="MCP stdio guard. Use -- before the server command.",
    )
    ap.add_argument("--audit", type=Path, default=Path("mcp-audit.jsonl"))
    ap.add_argument("--pin", type=Path)
    ap.add_argument("--policy", type=Path)
    ap.add_argument("--profile", choices=sorted(PROFILES), default="balanced")
    ap.add_argument("--original-args", choices=("present", "absent"), default="present")
    ap.add_argument("--mask", action="store_true")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    cmd = args.command
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        ap.error("server command required")
    if os.name == "nt" and Path(cmd[0]).suffix.lower() in {".bat", ".cmd"}:
        ap.error("use an executable")
    try:
        if args.pin and args.pin.resolve() == args.audit.resolve():
            raise Deny("paths")
        policy = Policy.load(args.policy, args.profile)
        if args.mask:
            policy.secret_mode = "mask"
        audit = Audit(args.audit)
        try:
            return relay(cmd, Guard(Pins(args.pin), args.mask, policy), audit)
        finally:
            audit.close()
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError):
        print(
            "MCP guard stopped. Check local policy, files and server.", file=sys.stderr
        )
        return 1


def main():
    argv = sys.argv[1:]
    try:
        if argv and argv[0] in {"-h", "--help"}:
            parser = argparse.ArgumentParser(
                prog="mcp-runtime-guard",
                description="Zero-dependency policy proxy and local MCP configuration tools.",
            )
            parser.add_argument(
                "--version", action="version", version=f"mcp-runtime-guard {__version__}"
            )
            parser.epilog = "Commands: wrap, unwrap, doctor, report, proxy"
            parser.print_help()
            return 0
        if argv and argv[0] == "--version":
            print(f"mcp-runtime-guard {__version__}")
            return 0
        if argv and argv[0] == "wrap":
            return _config_command(argv[1:], "wrap")
        if argv and argv[0] == "unwrap":
            return _config_command(argv[1:], "unwrap")
        if argv and argv[0] == "doctor":
            return doctor(argv[1:])
        if argv and argv[0] == "report":
            return report(argv[1:])
        if argv and argv[0] == "proxy":
            argv = argv[1:]
        return proxy(argv)
    except Deny as error:
        print(f"mcp-runtime-guard stopped ({error}).", file=sys.stderr)
        return 2
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        print("mcp-runtime-guard stopped; check local configuration and files.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
