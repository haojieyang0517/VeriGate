"""#2 Concurrency Race Condition & Double-Spend / Oversell Detector (`verigate race-check`).

Combines:
1. Strictly read-only AST static analysis for the top Vibe Coding concurrency bugs:
   - CHECK_THEN_ACT_TOCTOU: async check-then-act across `await` without an async lock.
   - ORM_READ_MODIFY_WRITE_NO_LOCK: DB read-modify-write without `for_update` / `Lock` / atomic guard.
   - SHARED_GLOBAL_MUTATION: mutating `global` state without lock protection.
   - NON_ATOMIC_FILE_CHECK_WRITE: `exists()` followed by `open(..., 'w')` / `unlink()` TOCTOU.
2. Dynamic barrier-synchronized interleaving fuzzer (`fuzz_concurrent_invariant`) to
   reproduce concrete double-spend / oversell counterexamples in milliseconds.
"""

from __future__ import annotations

import ast
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .scanner import _iter_python_files

LOCK_MARKERS = ("lock", "semaphore", "with_for_update", "select_for_update", "for_update", "atomic", "transaction")
DB_READ_METHODS = {"get", "first", "one", "scalar", "fetchone", "find_one", "query", "filter"}
DB_WRITE_METHODS = {"commit", "save", "update", "add", "execute", "insert", "delete"}
STATE_KEYWORDS = ("balance", "stock", "inventory", "credit", "quota", "count", "amount", "wallet", "seats", "tokens")


@dataclass
class RaceFinding:
    severity: str       # HIGH / MEDIUM / LOW
    kind: str           # CHECK_THEN_ACT_TOCTOU / ORM_READ_MODIFY_WRITE_NO_LOCK / SHARED_GLOBAL_MUTATION / NON_ATOMIC_FILE_CHECK_WRITE
    file: str
    line: int
    function: str
    detail: str


@dataclass
class RaceReport:
    target_path: str
    files_scanned: int
    passed: bool
    findings: list[RaceFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _has_lock_protection(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, (ast.With, ast.AsyncWith)):
            for item in sub.items:
                if any(m in ast.unparse(item.context_expr).lower() for m in LOCK_MARKERS):
                    return True
        if isinstance(sub, ast.Call):
            if any(m in ast.unparse(sub.func).lower() for m in LOCK_MARKERS):
                return True
    return False


def _has_shared_mutation(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.AugAssign):
            if isinstance(sub.target, (ast.Attribute, ast.Subscript)):
                return True
        if isinstance(sub, ast.Assign):
            for t in sub.targets:
                if isinstance(t, (ast.Attribute, ast.Subscript)):
                    if any(k in ast.unparse(t).lower() for k in STATE_KEYWORDS):
                        return True
    return False


def scan_race_conditions(target_path: str | Path) -> RaceReport:
    """Strictly read-only AST scan for TOCTOU, double-spend, oversell, and shared-state races."""
    start = time.perf_counter()
    target = Path(target_path).resolve()
    py_files = [target] if target.is_file() else _iter_python_files(target)

    findings: list[RaceFinding] = []

    for fp in py_files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src)
        except Exception:
            continue

        rel = str(fp)

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            has_lock = _has_lock_protection(node)
            if has_lock:
                continue

            # 1. Async Check-Then-Act across `await` (classic async double-spend / oversell)
            if isinstance(node, ast.AsyncFunctionDef):
                has_if_check = any(isinstance(sub, ast.If) for sub in ast.walk(node))
                has_await = any(isinstance(sub, ast.Await) for sub in ast.walk(node))
                if has_if_check and has_await and _has_shared_mutation(node):
                    findings.append(
                        RaceFinding(
                            severity="HIGH",
                            kind="CHECK_THEN_ACT_TOCTOU",
                            file=rel,
                            line=node.lineno,
                            function=node.name,
                            detail=(
                                f"Async function `{node.name}` checks a condition, yields at `await`, "
                                "and mutates shared state without an `asyncio.Lock` (double-spend/oversell risk)."
                            ),
                        )
                    )

            # 2. ORM / DB Read-Modify-Write on financial/inventory fields without row lock
            called_attrs: set[str] = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                    called_attrs.add(sub.func.attr.lower())
            body_low = ast.unparse(node).lower()
            if (
                (called_attrs & DB_READ_METHODS)
                and (called_attrs & DB_WRITE_METHODS)
                and any(k in body_low for k in STATE_KEYWORDS)
                and _has_shared_mutation(node)
            ):
                findings.append(
                    RaceFinding(
                        severity="HIGH",
                        kind="ORM_READ_MODIFY_WRITE_NO_LOCK",
                        file=rel,
                        line=node.lineno,
                        function=node.name,
                        detail=(
                            f"Function `{node.name}` performs read-modify-write on sensitive state "
                            "without `with_for_update()` / `select_for_update()` / lock protection."
                        ),
                    )
                )

            # 3. Unsynchronized `global` mutation
            global_names: set[str] = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Global):
                    global_names.update(sub.names)
            if global_names:
                mutated = False
                for sub in ast.walk(node):
                    if isinstance(sub, ast.AugAssign) and isinstance(sub.target, ast.Name) and sub.target.id in global_names:
                        mutated = True
                    elif isinstance(sub, ast.Assign):
                        for t in sub.targets:
                            if isinstance(t, ast.Name) and t.id in global_names:
                                mutated = True
                if mutated:
                    findings.append(
                        RaceFinding(
                            severity="MEDIUM",
                            kind="SHARED_GLOBAL_MUTATION",
                            file=rel,
                            line=node.lineno,
                            function=node.name,
                            detail=(
                                f"Function `{node.name}` mutates global variable(s) {sorted(global_names)} "
                                "without a threading/asyncio lock."
                            ),
                        )
                    )

            # 4. File exists() followed by write/unlink TOCTOU
            has_exists = any(
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr == "exists"
                for sub in ast.walk(node)
            )
            has_file_mut = any(
                isinstance(sub, ast.Call)
                and (
                    (isinstance(sub.func, ast.Attribute) and sub.func.attr in {"unlink", "remove", "write_text"})
                    or (
                        isinstance(sub.func, ast.Name)
                        and sub.func.id == "open"
                        and len(sub.args) >= 2
                        and isinstance(sub.args[1], ast.Constant)
                        and any(m in str(sub.args[1].value) for m in ("w", "a", "x"))
                    )
                )
                for sub in ast.walk(node)
            )
            if has_exists and has_file_mut:
                findings.append(
                    RaceFinding(
                        severity="MEDIUM",
                        kind="NON_ATOMIC_FILE_CHECK_WRITE",
                        file=rel,
                        line=node.lineno,
                        function=node.name,
                        detail=(
                            f"Function `{node.name}` checks file `.exists()` before writing/unlinking "
                            "(use atomic `open(..., 'x')` or `os.replace` to prevent TOCTOU)."
                        ),
                    )
                )

    high_count = sum(1 for f in findings if f.severity == "HIGH")
    return RaceReport(
        target_path=str(target),
        files_scanned=len(py_files),
        passed=high_count == 0,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 4),
    )


def fuzz_concurrent_invariant(
    state_factory: Callable[[], Any],
    action: Callable[[Any], Any],
    invariant: Callable[[Any], bool],
    workers: int = 8,
    rounds: int = 10,
) -> dict[str, Any]:
    """Barrier-synchronized multi-thread fuzzer to catch double-spend / oversell races."""
    start = time.perf_counter()
    for r in range(1, rounds + 1):
        state = state_factory()
        barrier = threading.Barrier(workers)
        errors: list[str] = []

        def _worker() -> None:
            try:
                barrier.wait(timeout=2.0)
                action(state)
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=_worker) for _ in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        if not bool(invariant(state)):
            return {
                "race_detected": True,
                "verdict": "RACE_DETECTED",
                "failed_round": r,
                "workers": workers,
                "final_state": repr(state),
                "worker_errors": errors,
                "elapsed_seconds": round(time.perf_counter() - start, 4),
            }

    return {
        "race_detected": False,
        "verdict": "NO_RACE_OBSERVED",
        "rounds_tested": rounds,
        "workers": workers,
        "elapsed_seconds": round(time.perf_counter() - start, 4),
    }
