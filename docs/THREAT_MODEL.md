# MCP Runtime Guard threat model

This mapping uses the OWASP MCP Top 10 labels and the OWASP MCP Security Cheat Sheet as reviewed on 2026-12-18. OWASP describes the MCP Top 10 as a living project; check the linked source for later revisions.

Sources: [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10) · [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)

## Trust boundaries

The guard sits between one local MCP client and one child server over stdio. Client input, server tool definitions, server results, local policy files, and baseline files are separate trust inputs. The proxy can inspect protocol JSON and selected text fields, but it does not sandbox the server or control the model's final decisions.

| OWASP MCP risk | Guard control | Coverage and limit |
|---|---|---|
| **MCP1:2025 — Token Mismanagement & Secret Exposure** | Detect token-shaped values in request arguments and `tools/call` / `resources/read` results; block or mask according to `secret_mode`; omit argument and result content from audit logs. | Pattern-based coverage only. It cannot identify arbitrary credentials, secrets encoded or split across values, or exposure by the child process itself. |
| **MCP2:2025 — Privilege Escalation via Scope Creep** | Optional `allowed_tools`, `blocked_tools`, path `allowed_roots`, and per-process rolling call limit. The server command is launched without a shell. | These are proxy checks, not operating-system authorization. The child retains its account's complete filesystem and network permissions. |
| **MCP03:2025 — Tool Poisoning** | SHA-256 pinning covers the full tool definition, including description, default, enum, required fields, and schema; changed catalogs are blocked. Result strings are scanned for common injection markers and hidden format controls. | First-use pinning is trust-on-first-use. A malicious initial catalog or subtle semantic poisoning without a known marker can pass. |
| **MCP4:2025 — Software Supply Chain Attacks & Dependency Tampering** | The guard itself has no third-party runtime packages; baseline hashes detect later tool-definition changes. | It does not verify MCP server package publishers, signatures, dependencies, or source provenance. Review and pin server packages separately. |
| **MCP5:2025 — Command Injection & Execution** | Child process launch uses an argument vector with `shell=False`; request fields commonly used for commands are checked for shell metadata. Path traversal and absolute paths outside configured roots are denied. | It is not a complete shell parser and does not prove that a child tool's own command construction is safe. Other protocols and fields may carry commands. |
| **MCP6:2025 — Prompt Injection via Contextual Payloads** | `strict` blocks known instruction-marker phrases and hidden format controls in tool/resource results; `balanced` visibly masks them; `audit-only` records findings while forwarding them. | Natural-language prompt injection is open-ended. This lexical scanner is a signal and filtering layer, not a semantic classifier or model boundary. |
| **MCP07:2025 — Insufficient Authentication & Authorization** | Optional tool allow/deny lists provide a local execution policy for stdio calls. | No user identity, OAuth, remote transport authentication, per-user authorization, or approval UI is implemented. |
| **MCP8:2025 — Lack of Audit and Telemetry** | Append-only JSONL events record side, message class, action, constant reason, rule names, and a truncated non-reversible tool identifier. `report` summarizes actions, findings, rug pulls, and top tool identifiers. | Logs intentionally omit payloads and IDs. There is no remote collection, alerting, tamper-proof storage, or automatic rotation. Protect and rotate files locally. |
| **MCP9:2025 — Shadow MCP Servers** | `wrap --all` and `doctor` inventory the servers in one selected JSON configuration and report unwrapped entries. | This is not machine-wide discovery; other client configs, manually launched servers, and remote endpoints are outside the selected file. |
| **MCP10:2025 — Context Injection & Over-Sharing** | Response scanning detects selected prompt markers, hidden controls, and token-shaped secrets before MCP results reach the client. | The guard does not minimize arbitrary sensitive fields, isolate conversation memory, inspect all methods, or control what the client/model retains. |

## Fail-closed behavior

Malformed or duplicate-key JSON, invalid UTF-8, oversized frames, unsolicited responses, unknown tools, denied policy values, invalid baselines, and detected strict-profile response findings are blocked. Unsupported JSON-RPC batches and non-stdio transports are rejected rather than interpreted. Some protocol faults terminate the session to avoid ambiguous recovery.

## Operational assumptions

- The client settings file and `.mcp-guard.json` are trusted local inputs and are writable only by the intended user.
- The first complete tool catalog is reviewed before accepting its baseline.
- The Python interpreter and the child server executable are trusted and protected from replacement.
- The child server runs under a least-privilege OS account; the proxy does not enforce this assumption.
- Audit and baseline files are stored with access controls appropriate to operational metadata.

## Synthetic validation

Tests and `examples/demo_end_to_end.py` use inert synthetic strings and local mock servers. No real credential, remote MCP server, or attack command is required for the demonstration.
