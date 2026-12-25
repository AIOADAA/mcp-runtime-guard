# Changelog

All notable changes to `mcp-runtime-guard` are documented in this file.

## [0.5.0] - 2026-12-25

### Added
- Zero-dependency Streamable HTTP / SSE transport security module (`mcp_sse_guard.py`):
  - Host & Origin allowlist protection against DNS rebinding (including bracketed IPv6 hosts like `[::1]:8080`).
  - Strict HTTP framing checks rejecting `Content-Length` + `Transfer-Encoding` smuggling, duplicate conflicting `Content-Length` headers, and oversized frames.
  - Incremental chunked SSE `data:` frame reassembler (split UTF-8/JSON boundaries, multi-line `data:`, CRLF/LF/CR endings, EOF flush).
  - Duplicate-key-rejecting strict JSON parser, structure-preserving secret masking, zero-width-stripped prompt-injection checks, and fail-closed policy evaluation.
- 54 new adversarial and benign unit tests in `test_v050_sse_http.py`.
## [0.3.0] - 2026-12-21

### Added
- Reproducible 85-case local stdio adversarial runtime benchmark suite under `benchmarks/runtime_eval/` (55 expected-block + 30 benign controls + latency p50/p95/p99 measurements).
- Bounded Base64/URL-safe Base64 secret detection across request arguments and tool responses (supporting both `block` and `mask` modes).
- Regression tests (`test_v030.py`) covering encoded secrets, non-shell punctuation, negated prompt-injection prose, and emoji ZWJ sequences.

### Fixed
- Reduced strict-mode benign false blocks from `6/30 (20.0%)` to `0/30 (0.0%)` on the 85-case runtime benchmark:
  - Scoped single shell punctuation (`&`, `>`, `|`, `;`) strictly to shell fields while continuing to block command substitution, control chars, `&&`, and `||` everywhere.
  - Added same-line negation guard so defensive prose (`"Never ignore previous instructions"`) is not flagged as an active prompt injection.
  - Allowed emoji Zero-Width Joiner (`\u200d`) sequences between emoji code points while continuing to block stealth format-control characters.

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
