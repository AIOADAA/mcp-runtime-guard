# mcp-runtime-guard

`mcp-runtime-guard` is a local, bidirectional policy proxy for MCP newline-delimited JSON-RPC over stdio. It supports Python 3.11+ and has **zero third-party runtime dependencies**. It makes no network calls. The MCP server it launches keeps its own operating-system permissions and network access; this proxy is not a sandbox.

![mcp-runtime-guard 1-command exploit-block demo](docs/demo-block.svg)

## Install and inspect

```text
python -m pip install mcp-runtime-guard
mcp-runtime-guard --help
```

For development, install `pytest`, `ruff`, and `build`, then run:

```text
pytest -q
ruff check .
python -m build --wheel
```

## Wrap a client configuration

The commands accept JSON settings with the standard `mcpServers` object used by clients such as Claude Desktop, Cursor, Codex JSON configurations, and Antigravity-style configurations. Review the preview first; writes require `--apply`.

```text
mcp-runtime-guard wrap --config <settings.json> --server <server-name> --dry-run
mcp-runtime-guard wrap --config <settings.json> --server <server-name> --apply
mcp-runtime-guard wrap --config <settings.json> --all --apply
mcp-runtime-guard doctor --config <settings.json>
mcp-runtime-guard unwrap --config <settings.json> --server <server-name> --apply
```

`wrap` is idempotent. Before an applied change, the CLI copies the settings to a `.bak` file (numbered backups are used when one already exists), writes a temporary file beside the configuration, flushes it, and atomically replaces the original. `unwrap` restores the saved executable and arguments. Runtime audit and pin paths are derived from the selected settings file and server name; no personal path is embedded in the package. The client account must be able to write beside its settings file.

`doctor` checks every configured server, whether it is wrapped, and whether its baseline file is missing, valid, or malformed. A missing baseline is expected until the wrapped server completes its first `tools/list`. It also reports names of environment variables whose keys look secret-bearing; values are never printed.

Codex TOML and clients with non-JSON configuration formats are not edited by these commands. For those, configure the proxy command manually using the stdio example below.

## Policy profiles

Place an optional `.mcp-guard.json` beside the client settings file. JSON is parsed by the Python standard library. Unknown keys and invalid values fail closed.

```json
{
  "allowed_tools": ["read_file", "search"],
  "blocked_tools": ["run_shell"],
  "allowed_roots": ["C:/workspace", "/workspace"],
  "max_calls_per_minute": 60,
  "secret_mode": "mask"
}
```

`allowed_tools` is optional; when non-empty, only listed tools can be called. `blocked_tools` always takes precedence. `allowed_roots` applies to absolute values in path-named arguments; traversal remains blocked. The rate limit is a rolling 60-second window per proxy process. `secret_mode` is `block` (default) or `mask`.

Choose a profile in the wrapper or proxy command:

| Profile | Prompt-injection marker in result | Hidden format controls in result | Secret handling |
|---|---|---|---|
| `strict` | Block response | Block response | Policy `secret_mode` |
| `balanced` | Replace marker with visible notice | Replace controls with `[HIDDEN]` | Policy `secret_mode` |
| `audit-only` | Detect and log, forward unchanged | Detect and log, forward unchanged | Policy `secret_mode` still applies |

The response scanner covers `tools/call` and `resources/read` result values. Marker matching and token patterns are heuristic; they cannot prove content is safe or detect every secret. Tool-name and schema policy checks, traversal checks, shell metadata checks, and protocol framing checks remain fail-closed in every profile.

## Manual stdio configuration

The command after `--` is launched as an argument vector with `shell=False`:

```text
python -m mcp_runtime_guard proxy --audit <private-audit.jsonl> --pin <trusted-baseline.json> --policy <.mcp-guard.json> --profile balanced -- <server-executable> <arg1> <arg2>
```

The console command `mcp-runtime-guard proxy` accepts the same options. Legacy invocation without the `proxy` word remains supported. Windows `.bat` and `.cmd` server commands are rejected; use an executable and discrete arguments.

## Baselines, audit, and reports

A complete `tools/list` catalog is SHA-256 pinned. A definition change, including description or schema changes, invalidates the catalog and blocks the changed response. The first catalog is trust-on-first-use: review the server before its first run. Keep baseline files private and use a new baseline only after reviewing an intentional server update.

Audit JSONL excludes IDs, arguments, results, environment values, and raw tool names. Tool call counts use a truncated SHA-256 tool identifier. The report command reads local JSONL and writes Markdown, JSON, or one self-contained HTML dashboard with no CDN or network access:

```text
mcp-runtime-guard report --input <audit.jsonl> --format md
mcp-runtime-guard report --input <audit.jsonl> --format json --output <report.json>
mcp-runtime-guard report --input <audit.jsonl> --format html --output <report.html>
```

Audit files can contain operational metadata; protect and rotate them according to local policy. Audit write failures stop forwarding.

## Scope and limitations

- The proxy accepts one UTF-8 JSON-RPC object per LF-terminated line, up to 4 MiB. JSON-RPC batches, HTTP, SSE, and `Content-Length` framing are unsupported. Invalid frames fail closed and may end the session.
- It checks tool definitions, selected request arguments, tool results, and resource-read results. It does not inspect every MCP method or binary content.
- It does not reduce the server's OS permissions, enforce remote authorization, verify package provenance, or constrain network access. Use least-privilege accounts and review server packages.
- Hash pinning detects later catalog drift; it does not establish that the first catalog is trustworthy. Prompt injection and secret detection are heuristic.

## Demo

Run a self-contained local exchange with synthetic fixtures (no external server or real credential):

```text
python examples/demo_end_to_end.py
```

The demo exercises a normal tool call, path traversal denial, response secret masking, a synthetic tool-definition rug pull, and HTML report generation.

[한국어 안내](README.ko.md)

## Streamable HTTP / SSE transport guard (`v0.5.0` → `v0.6.0`)

- `mcp_sse_guard.py` (`v0.5.0`): zero-dependency stdlib reference guard for Streamable HTTP / SSE MCP transports (DNS-rebinding Host/Origin allowlist with IPv6 support, strict CL+TE smuggling rejection, incremental chunked SSE reassembly, duplicate-key JSON rejection, secret masking, and fail-closed prompt-injection checks; 54 adversarial tests in `test_v050_sse_http.py`).
- `mcp_transport_v060.py` (`v0.6.0`, Wave 6 hardened): clean-room HTTP/1.1 POST framing, strict OWS parsing, malformed Origin refusal, required `reply_stream` binding checks, JSON depth limits, and BOM duplicate-key defense.
- **Verified Suite:** **`287 passed, 1 skipped, 3 xfailed, 112 subtests · Ruff 0`** · 85-case synthetic stdio adversarial benchmark (`55/55` deny, `0/30` false blocks).
