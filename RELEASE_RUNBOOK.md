# Release & Handoff Runbook (`mcp-runtime-guard`)

Purpose: Keep build, verification, release, and rollback steps reproducible by any maintainer (closes bus-factor=1 documentation gap).

## 1. Pre-Release Verification
```bash
git status
python -m pytest -q
ruff check .
python benchmarks/runtime_eval/reproduce.py
```
- Confirm `0` test failures, `0` Ruff errors, and check `reproduce.py` output includes exact `git_sha` and Python version.

## 2. Version & Tagging
1. Update `__version__` in `mcp_runtime_guard.py` and `version` in `pyproject.toml`.
2. Add a concise entry in `CHANGELOG.md` listing security/policy changes and any known limitations.
3. Build cleanly and check wheel/sdist:
   ```bash
   python -m build
   ```
4. Commit and tag (only when ready to publish):
   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin main --tags
   ```

## 3. Rollback Procedure
- Pin downstream configs back to the previous verified tag (`git checkout v0.3.0`).
- If a default policy change breaks benign workflows or loses a reviewed signal, revert the single policy commit, add a regression test, and release a patch version.
- Never delete historical pin or audit JSONL files during rollback.
