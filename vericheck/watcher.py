"""#1 Live File Watch Mode (`vericheck watch`).

Monitors a Python file or directory and automatically re-runs VeriCheck on every save:
- If `--spec <name>` is provided for a single file: runs `verify_file` (with Hypothesis + Z3 + Cache).
- Otherwise (directory or file without spec): runs instant fast static gates
  (Secrets + Taint + ReDoS + Async + Dead-Code) on changed files in milliseconds.
"""

from __future__ import annotations

import datetime
import time
from pathlib import Path

from .async_checker import scan_async_issues
from .complexity import scan_redos
from .dead_code import scan_dead_code
from .reporter import format_terminal_report
from .scanner import _iter_python_files
from .secrets_scanner import scan_secrets
from .taint import scan_taint
from .verifier import verify_file


def _snapshot_mtimes(target: Path) -> dict[Path, float]:
    snap: dict[Path, float] = {}
    for fp in _iter_python_files(target):
        try:
            snap[fp] = fp.stat().st_mtime
        except OSError:
            pass
    return snap


def _run_fast_file_checks(fp: Path) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    sec = scan_secrets(fp)
    tnt = scan_taint(fp)
    rds = scan_redos(fp)
    asy = scan_async_issues(fp)
    dcd = scan_dead_code(fp)
    total_issues = len(sec.findings) + len(tnt.findings) + len(rds.findings) + len(asy.findings) + len(dcd.findings)
    badge = "[CLEAN]" if total_issues == 0 else f"[{total_issues} ISSUE(S)]"
    print(
        f"[{ts}] {badge} {fp.name} | secrets={len(sec.findings)} taint={len(tnt.findings)} "
        f"redos={len(rds.findings)} async={len(asy.findings)} dead_code={len(dcd.findings)}"
    )
    for f in sec.findings:
        print(f"    ! [SECRET:{f.kind}] L{f.lineno} {f.masked_preview}")
    for f in tnt.findings:
        print(f"    ! [TAINT:{f.severity}] L{f.lineno} {f.source_chain}")
    for f in rds.findings:
        print(f"    ! [REDOS] L{f.lineno} {f.pattern!r}")
    for f in asy.findings:
        print(f"    ! [ASYNC:{f.kind}] L{f.lineno} {f.detail}")
    for f in dcd.findings[:5]:
        print(f"    - [DEAD:{f.kind}] L{f.lineno} {f.symbol}")


def run_watch_loop(
    target_path: str | Path,
    spec_name: str | None = None,
    interval: float = 0.8,
    timeout: float = 6.0,
    once: bool = False,
) -> int:
    """Poll target Python file(s) and re-verify automatically on modification."""
    root = Path(target_path).resolve()
    print(f"VeriCheck Watch Mode active on: {root}  (poll={interval}s, Ctrl+C to stop)")

    def _trigger(changed_files: list[Path]) -> None:
        if spec_name and root.is_file():
            rep = verify_file(root, spec_name, per_condition_timeout=timeout)
            print(format_terminal_report(rep))
        else:
            for fp in changed_files:
                _run_fast_file_checks(fp)

    prev = _snapshot_mtimes(root)
    _trigger(list(prev.keys())[:10] if not root.is_file() else [root])
    if once:
        return 0

    try:
        while True:
            time.sleep(interval)
            cur = _snapshot_mtimes(root)
            changed = [fp for fp, mt in cur.items() if fp not in prev or prev[fp] != mt]
            if changed:
                _trigger(changed)
            prev = cur
    except KeyboardInterrupt:
        print("\nVeriCheck Watch Mode stopped.")
        return 0
