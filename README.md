# mcp-runtime-guard

A local policy proxy for newline-delimited MCP stdio, Python 3.11+, MIT. No runtime packages, telemetry or network calls from the proxy. The child server retains its own permissions and network access.

## Run

Use a dedicated, private directory for audit and pin files. Substitute real absolute paths. Each server and configuration needs its own pin. Start the first session with a trusted server and review its catalog. A missing pin enrolls the first complete catalog automatically.

```powershell
python .\mcp_runtime_guard.py --audit C:\private\demo.jsonl --pin C:\private\demo.pin -- python C:\servers\demo.py
```

For clients with a JSON stdio settings file, replace the original launch command and keep server arguments after the separator.

```json
{
  "mcpServers": {
    "demo": {
      "command": "C:/Python312/python.exe",
      "args": ["-I", "C:/guards/mcp_runtime_guard.py", "--audit", "C:/private/demo.jsonl", "--pin", "C:/private/demo.pin", "--", "C:/Python312/python.exe", "C:/servers/demo.py"]
    }
  }
}
```

Codex TOML equivalent

```toml
[mcp_servers.demo]
command = "C:/Python312/python.exe"
args = ["-I", "C:/guards/mcp_runtime_guard.py", "--audit", "C:/private/demo.jsonl", "--pin", "C:/private/demo.pin", "--", "C:/Python312/python.exe", "C:/servers/demo.py"]
```

Use an executable with discrete arguments. The proxy launches without a shell, discards child stderr and reserves stdout for protocol messages. It inherits the environment. Only supply the environment variables needed by the child. For pip installs the console entry point is mcp-runtime-guard.

## Policy and limits

* A complete tools/list must precede calls. Canonical SHA-256 hashes cover the whole tool definition including descriptions and schemas. The proxy compares names as a set. It checks each page before forwarding it, verifies completeness at the last page and suspends calls during refresh. A list_changed notification invalidates authorization. A missing or altered tool blocks the affected response. Restarting without --pin forgets trust. For a deliberate update, review the new release separately and choose a new pin path. Protect pins from the child with OS permissions.
* Nested arguments are checked for parent traversal, absolute paths in path fields, common shell metacharacters and token-shaped strings (sk-, ghp_, AKIA). Strict defaults can reject legitimate prose, queries and paths. Optional --mask replaces entire matching string values with [REDACTED]. Keys and other violations remain blocked. Policy errors use code -32001. Ambiguous or malformed frames can terminate the session.
* Audit JSONL includes only time_ns, side, allowlisted message kind, action and constant reason. It excludes IDs, names, arguments, results and exception text. Allow means a policy decision, not successful execution. Rotate logs externally. Audit failure stops forwarding.
* Strict JSON-RPC 2.0, UTF-8 LF, one object per line, 4 MiB maximum, string/integer IDs, up to 1024 outstanding requests per direction, 4096 tools. No batches, HTTP, SSE or Content-Length framing. Tool metadata changes are visible only when listed. First-use trust does not certify descriptions. Other methods and tool results do not receive argument filtering. This is not process isolation, filesystem confinement, complete shell parsing or universal secret detection.
* Run tests with python -m pytest -q and ruff check after installing development tools pytest and ruff. Tests use local mock servers. Real client compatibility should be tested before deployment.

[한국어 안내](README.ko.md)
