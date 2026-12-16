# Changelog

All notable changes to `mcp-runtime-guard` are documented in this file.

## [0.1.0] - 2026-12-17

### Added
- Bidirectional MCP `stdio` JSON-RPC 2.0 policy proxy (`mcp_runtime_guard.py`) with zero external runtime dependencies.
- Persistent SHA-256 tool description and `inputSchema` baseline pinning (`tools/list` rug-pull detection across restarts).
- Strict duplicate-key JSON rejection, 3-pass NFKC + URL-unquote path traversal blocking, shell metacharacter filtering, and secret leak `BLOCK` / `MASK` modes.
- Content-free JSONL operational audit trail.
- Automated test suite (`55 passed` in `test_proxy.py`), offline wheel build verification, and GitHub Actions CI matrix (Python 3.11 & 3.12).
