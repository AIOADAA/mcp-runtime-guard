# Security Policy

## Scope & Guarantees

`mcp-runtime-guard` is a local bidirectional `stdio` JSON-RPC 2.0 security proxy with **zero external runtime dependencies**.

- **Content-free diagnostics & audit logs:** JSONL audit entries record metadata (`ts`, direction, method, decision, reason, schema hash prefix) and never log raw prompt payloads or secrets.
- **Fail-closed frame parsing:** Oversized frames, malformed JSON-RPC 2.0 messages, duplicate JSON keys, and non-finite numbers are rejected before forwarding.
- **Persistent SHA-256 baseline pinning:** Tool descriptions and `inputSchema` objects returned by `tools/list` are hashed and locked across restarts to block post-install rug-pull mutations.
- **Defense-in-depth:** `mcp-runtime-guard` is an application-layer MCP protocol guard and should be combined with pre-install static auditing (`skill-audit-guard`) and OS-level sandboxing where appropriate.

## Reporting a Vulnerability

Please report suspected policy bypasses or parser edge cases privately via GitHub Security Advisories on this repository. Include a minimal non-destructive JSON-RPC reproduction payload so we can add a regression test in `test_proxy.py`.
