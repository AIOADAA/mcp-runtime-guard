# `mcp-runtime-guard v0.4.0` — 40-Case Adversarial Contract Evaluation

Evaluates the **real** `mcp_runtime_guard.py v0.4.0` implementation (`parse`, `Guard`, `process`, `Policy`, `Pins`) in-memory against all 40 scenarios adapted from the external 5-family adversarial specification (`test_astra_contract.py`).

- **Command:** `pytest -q test_astra_contract.py`
- **No network, subprocesses, or host filesystem access.**

## Summary by Family

| Family | Cases | Passed | Expected XFail (Scope Boundary) | Notes |
|---|---:|---:|---:|---|
| **B** — JSON-RPC Batches (`B01`–`B08`) | 8 | 8 | 0 | All batch arrays (empty, single, mixed, notice+call, nested, replies) blocked with `batch_not_allowed`; coalesced lines and array args allowed. |
| **U** — Unicode Confusables & `Cf` (`U01`–`U08`) | 8 | 8 | 0 | Fullwidth, superscript, bidi override/isolate, and RLM blocked with `tool_name_spoof`; Hangul and RTL note text allowed. |
| **P** — UNC, Device & Symlink Paths (`P01`–`P08`) | 8 | 5 | 3 | Windows UNC, forward-slash UNC, and `\\?\UNC\...` blocked with `unc_path`; relative paths allowed. `P04`–`P06` require resolving a virtual POSIX symlink graph, which is out of scope for stateless string-level `sanitize()`. |
| **S** — Split Frames & Secret Detection (`S01`–`S08`) | 8 | 8 | 0 | Every internal cut, bytewise reply, JSON-escaped secret, UTF-8 split, adjacent `content[].text` split, and 3-piece split blocked. Near-match and plain UTF-8 allowed. |
| **D** — Delayed Rug-Pull / Schema Drift (`D01`–`D08`) | 8 | 8 | 0 | Nested type, `required`, `additionalProperties`, added/removed property, and array item drift all blocked with `tool_drift`; key reordering and identical relisting allowed. |
| **Total** | **40** | **37** | **3** | **0 unexpected failures.** |

## Real Bug Discovered & Fixed (`S05`)

During the initial run of `test_astra_contract.py`, splitting a synthetic secret strictly inside its prefix across two adjacent MCP text blocks:

```json
{"content":[{"type":"text","text":"sk-F"},{"type":"text","text":"ICTION_PLUM_729"}]}
```

bypassed `inspect_response()` because each string was scanned individually. `inspect_response()` now concatenates adjacent `content[].text` blocks within each response dict to check `SECRET` and Base64-encoded secrets:

- In `secret_mode="block"`: raises `Deny("response_credential")`.
- In `secret_mode="mask"`: redacts only the blocks whose character spans overlap a detected secret match.

Also fixed the standalone `mcp-runtime-guard --version` branch, which still printed `0.3.0` instead of `f"mcp-runtime-guard {__version__}"`.

## Intentional Architectural Differences vs. Reference Proxy

1. **Error Reporting:** On policy denial, `mcp-runtime-guard` returns a JSON-RPC `-32001` error (for addressable requests) and writes a content-free JSONL audit line, rather than silently dropping frames.
2. **Session Quarantine After Drift (`D01`–`D06`):** On `tool_drift`, `Guard` resets verified tool names (`unverified_tool` until relist) and permits recovery only if a subsequent `tools/list` matches the pinned SHA-256 baseline, instead of permanently locking the session.
3. **Symlink Graph Resolution (`P04`–`P06`):** `v0.4.0` used lexical normalization (`abspath`/`normcase`). **`v0.4.1` upgrade:** `Policy.allows_path()` now re-checks `os.path.realpath()` containment whenever the target or an ancestor exists on disk, blocking real filesystem symlink escapes while keeping purely virtual paths lexically checked. Virtual POSIX symlink graphs without host files remain outside the stateless proxy unit suite (`3 xfail`).
