"""Local MCP stdio policy proxy. All diagnostics are content-free."""

import argparse
import hashlib
import json
import math
import os
import queue
import re
import subprocess
import sys
import threading
import time
import unicodedata
from pathlib import Path
from urllib.parse import unquote

LIMIT = 4 * 1024 * 1024
LIST = "tools/list"
CALL = "tools/call"
SECRET = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{6,}|ghp_[A-Za-z0-9_]{6,}|AKIA[A-Z0-9]{16})", re.ASCII
)
META = re.compile(r"[;&|<>\x60\r\n\x00]|\$\(|\$\{")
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
        if not isinstance(obj.get("params", {}), dict):
            raise Deny("params")
    elif "id" not in obj or ("result" in obj) == ("error" in obj):
        raise Deny("response")
    if len(encode(obj)) + 1 > LIMIT:
        raise Deny("size")
    return obj


def canonical(s):
    s = unicodedata.normalize("NFKC", s)
    for _ in range(3):
        decoded = unicodedata.normalize("NFKC", unquote(s, errors="strict"))
        if decoded == s:
            return s
        s = decoded
    if unquote(s) != s:
        raise Deny("encoding")
    return s


def sanitize(value, mask=False, field="", depth=0):
    if depth > 48:
        raise Deny("depth")
    if isinstance(value, dict):
        result = {}
        for k, v in value.items():
            sanitize(k, False, "", depth + 1)
            key = canonical(k).lower().replace("_", "").replace("-", "")
            result[k] = sanitize(v, mask, key, depth + 1)
        return result
    if isinstance(value, list):
        return [sanitize(x, mask, field, depth + 1) for x in value]
    if not isinstance(value, str):
        if type(value) is float and not math.isfinite(value):
            raise Deny("number")
        return value
    s = canonical(value)
    if (field in PATH_FIELDS or field.endswith("path")) and any(
        part.strip() == ".." for part in s.replace("\\", "/").split("/")
    ):
        raise Deny("parent_path")
    if ".." in s.replace("\\", "/").split("/") or re.search(
        r"(?:^|[\s=/\\:])\.\.(?:[/\\]|$)", s
    ):
        raise Deny("parent_path")
    if (field in PATH_FIELDS or field.endswith("path")) and re.match(
        r"^(?:[a-z]:|[/\\]|~|file:)", s.strip(), re.IGNORECASE
    ):
        raise Deny("absolute_path")
    if META.search(s) or field in SHELL_FIELDS and re.search(r"[$*?()\[\]{}!~%^]", s):
        raise Deny("shell")
    if SECRET.search(s) or SECRET.search(value):
        if mask:
            return "[REDACTED]"
        raise Deny("credential")
    return value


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
    def __init__(self, pins=None, mask=False):
        self.pending = {}
        self.pins = pins or Pins()
        self.names = set()
        self.mask = mask
        self.revision = 0
        self.listing = False
        self.pages = {}
        self.cursor = None
        self.seen = set()
        self.server_ids = set()

    def reset(self):
        self.names.clear()
        self.pages.clear()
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
            if not isinstance(t.get("description", ""), str) or not isinstance(
                t.get("inputSchema"), dict
            ):
                raise Deny("tool_schema")
            if len(self.pages) >= 4096:
                raise Deny("catalog_limit")
            self.pages[name] = digest(t)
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

    def route(self, side, msg):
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
                if (
                    not isinstance(params.get("name"), str)
                    or params["name"] not in self.names
                ):
                    raise Deny("unverified_tool")
                args = params.get("arguments", {})
                if not isinstance(args, dict):
                    raise Deny("arguments")
                clean = sanitize(args, self.mask)
                if clean != args:
                    params["arguments"] = clean
                    action = "mask"
            if i is not None:
                self.pending[i] = (method, self.revision)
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
            kind, revision = self.pending.pop(i)
            if kind == LIST:
                self.listing = False
                if revision != self.revision:
                    raise Deny("stale_list")
                if "result" not in msg:
                    self.reset()
                else:
                    try:
                        self.catalog(msg["result"])
                    except Exception:
                        self.reset()
                        raise
        return action


class Audit:
    def __init__(self, path):
        self.file = os.fdopen(
            os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600),
            "ab",
            buffering=0,
        )

    def write(self, side, kind, action, reason):
        data = (
            encode(
                {
                    "time_ns": time.time_ns(),
                    "side": side,
                    "kind": kind,
                    "action": action,
                    "reason": reason,
                }
            )
            + b"\n"
        )
        if self.file.write(data) != len(data):
            raise OSError("audit")

    def close(self):
        self.file.close()


def classify(side, msg, guard):
    kind = msg.get("method")
    if kind is None and side == "server":
        kind = guard.pending.get(msg.get("id"), (None,))[0]
    return kind if kind in (LIST, CALL, "notifications/tools/list_changed") else "other"


def process(side, raw, guard, audit):
    kind = "invalid"
    msg = None
    try:
        msg = parse(raw)
        kind = classify(side, msg, guard)
        action = guard.route(side, msg)
        data = encode(msg) + b"\n"
    except (ValueError, RecursionError, OverflowError, TypeError) as e:
        reason = str(e) if isinstance(e, Deny) else "malformed"
        audit.write(side, kind, "block", reason)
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
    audit.write(side, kind, action, "credential" if action == "mask" else "ok")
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


def main():
    ap = argparse.ArgumentParser(
        description="MCP stdio guard. Use -- before the server command."
    )
    ap.add_argument("--audit", type=Path, default=Path("mcp-audit.jsonl"))
    ap.add_argument("--pin", type=Path)
    ap.add_argument("--mask", action="store_true")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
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
        audit = Audit(args.audit)
        try:
            return relay(cmd, Guard(Pins(args.pin), args.mask), audit)
        finally:
            audit.close()
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError):
        print(
            "MCP guard stopped. Check local policy, files and server.", file=sys.stderr
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
