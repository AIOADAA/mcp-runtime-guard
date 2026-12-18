# Changelog

All notable changes to `mcp-runtime-guard` are documented in this file.

## [0.2.0] - 2026-12-18

### Added
- `wrap`, `unwrap`, and `doctor` commands for standard `mcpServers` JSON configuration files, with dry-run previews, numbered `.bak` copies, atomic replacement, and idempotent wrapping.
- `strict`, `balanced`, and `audit-only` profiles plus `.mcp-guard.json` tool allow/deny lists, path roots, rolling call limits, and secret block/mask policy.
- Response inspection for `tools/call` and `resources/read` results, including prompt-injection markers, hidden format controls, and token-shaped secret values.
- A local audit report CLI with Markdown, JSON, and self-contained responsive HTML output; audit events include redacted rule hits and truncated private tool identifiers.
- 83 additional parametrized and end-to-end test cases, a synthetic end-to-end demo, an OWASP MCP threat mapping, and Windows/Ubuntu CI across Python 3.11, 3.12, and 3.13 with offline wheel installation smoke checks.

### Security and compatibility
- Preserved the original stdio proxy invocation and its 55 regression tests.
- Runtime dependencies remain empty; all runtime behavior uses Python's standard library.
- Invalid frame recovery is fail-closed: ambiguous or malformed sessions may terminate rather than continue with uncertain protocol state.

## [0.1.0] - 2026-12-17

### Added
- Bidirectional MCP `stdio` JSON-RPC 2.0 policy proxy (`mcp_runtime_guard.py`) with zero external runtime dependencies.
- Persistent SHA-256 tool description and `inputSchema` baseline pinning (`tools/list` rug-pull detection across restarts).
- Strict duplicate-key JSON rejection, 3-pass NFKC + URL-unquote path traversal blocking, shell metacharacter filtering, and secret leak `BLOCK` / `MASK` modes.
- Content-free JSONL operational audit trail.
- Automated test suite (`55 passed` in `test_proxy.py`), offline wheel build verification, and GitHub Actions CI matrix (Python 3.11 & 3.12).
