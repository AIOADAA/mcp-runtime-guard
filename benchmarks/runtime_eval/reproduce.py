"""One-command reproducible benchmark runner for mcp-runtime-guard.

Prints exact git SHA, Python version, guard __version__, and case-level summary
without touching external networks or real credentials.
"""
from __future__ import annotations

import json
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVAL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import mcp_runtime_guard as guard  # noqa: E402


def git_sha() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return out.strip()
    except Exception:
        return "unknown"


def main() -> int:
    run_script = EVAL_DIR / "run.py"
    cases_path = EVAL_DIR / "cases.json"
    cases = json.loads(cases_path.read_text(encoding="utf-8")) if cases_path.is_file() else []
    meta = {
        "guard_version": getattr(guard, "__version__", "unknown"),
        "git_sha": git_sha(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "synthetic_cases_present": len(cases),
    }
    print(json.dumps(meta, indent=2))
    if not run_script.is_file():
        print("Missing run.py", file=sys.stderr)
        return 1
    import tempfile

    target = ROOT / "mcp_runtime_guard.py"
    with tempfile.TemporaryDirectory(prefix="mcp_repro_") as tmp_out:
        proc = subprocess.run(
            [
                sys.executable,
                str(run_script),
                "--target",
                str(target),
                "--out",
                str(Path(tmp_out) / "eval"),
                "--pairs",
                "100",
                "--warmup",
                "20",
            ],
            cwd=ROOT,
        )
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
