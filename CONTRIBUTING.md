# Contributing to mcp-runtime-guard

Thank you for helping test and improve `mcp-runtime-guard` (MIT, zero external dependencies).

## Scope & Safety Rules
- **Synthetic fixtures only:** Never submit real API keys, production MCP server configs, private prompts, or unredacted logs in issues or PRs.
- **No external network execution:** All tests and benchmark cases must use invented values and an inert local mock stdio peer.
- **Vulnerability disclosure:** Do not post exploitable real-world issues publicly; see `SECURITY.md` for private reporting.

## Running Checks Locally
```bash
python -m pytest -q
ruff check .
python benchmarks/runtime_eval/reproduce.py
```

## Good First Contributions
- Report a benign workflow falsely blocked by policy (`reproduction.yml` issue template).
- Report an evasion or edge case using a minimal synthetic test case.
- Reproduce the `benchmarks/runtime_eval/` suite on a different OS or Python version and share mismatches honestly.
