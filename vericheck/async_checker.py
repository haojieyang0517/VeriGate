"""#2 Python `asyncio` Deadlock, Lock-Order Cycle & Blocking-Call Static Checker (`vericheck async-check`).

Strictly read-only AST analyzer detecting 4 high-impact concurrency bugs in async Python:
1. LOCK_ORDER_CYCLE     : Circular lock acquisition graph (A -> B and B -> A) causing deadlocks.
2. EVENT_LOOP_BLOCKING  : Synchronous blocking calls (time.sleep, requests.*, subprocess.run) inside `async def`.
3. UNAWAITED_COROUTINE  : Calling a local `async def` function as a bare statement without `await`.
4. UNSAFE_LOCK_ACQUIRE  : Raw `.acquire()` without a paired `try ... finally: .release()`.
"""

from __future__ import annotations

import ast
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .scanner import _iter_python_files

BLOCKING_CALLS: dict[tuple[str, str], str] = {
    ("time", "sleep"): "time.sleep() blocks the entire asyncio event loop; use `await asyncio.sleep()`.",
    ("requests", "get"): "Synchronous requests.get() blocks event loop; use aiohttp/httpx or run_in_executor.",
    ("requests", "post"): "Synchronous requests.post() blocks event loop; use aiohttp/httpx or run_in_executor.",
    ("requests", "put"): "Synchronous requests.put() blocks event loop; use aiohttp/httpx or run_in_executor.",
    ("requests", "delete"): "Synchronous requests.delete() blocks event loop; use aiohttp/httpx or run_in_executor.",
    ("requests", "request"): "Synchronous requests.request() blocks event loop.",
    ("subprocess", "run"): "Synchronous subprocess.run() blocks event loop; use asyncio.create_subprocess_exec().",
    ("subprocess", "call"): "Synchronous subprocess.call() blocks event loop.",
    ("subprocess", "check_output"): "Synchronous subprocess.check_output() blocks event loop.",
    ("urllib", "urlopen"): "Synchronous urlopen() blocks event loop.",
}


@dataclass
class AsyncFinding:
    file_path: str
    lineno: int
    function_name: str
    severity: str       # HIGH / MEDIUM
    kind: str           # LOCK_ORDER_CYCLE / EVENT_LOOP_BLOCKING / UNAWAITED_COROUTINE / UNSAFE_LOCK_ACQUIRE
    detail: str


@dataclass
class AsyncCheckReport:
    target_path: str
    files_scanned: int
    async_functions_scanned: int
    lock_order_edges: list[str] = field(default_factory=list)
    findings: list[AsyncFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_lock_name(expr: ast.AST) -> str | None:
    try:
        text = ast.unparse(expr)
    except Exception:
        return None
    low = text.lower()
    if "lock" in low or "sem" in low or "mutex" in low:
        return text
    return None


def _collect_lock_edges(
    stmts: list[ast.stmt],
    held_locks: list[str],
    edges: dict[tuple[str, str], tuple[str, int, str]],
    rel: str,
    fn_name: str,
) -> None:
    """Walk nested `with` / `async with` blocks to record lock acquisition order edges."""
    for stmt in stmts:
        if isinstance(stmt, (ast.AsyncWith, ast.With)):
            acquired: list[str] = []
            for item in stmt.items:
                lname = _extract_lock_name(item.context_expr)
                if lname:
                    for prev in held_locks + acquired:
                        if prev != lname:
                            edges.setdefault((prev, lname), (rel, getattr(stmt, "lineno", 0), fn_name))
                    acquired.append(lname)
            _collect_lock_edges(stmt.body, held_locks + acquired, edges, rel, fn_name)
        else:
            for attr in ("body", "orelse", "finalbody"):
                child = getattr(stmt, attr, None)
                if isinstance(child, list):
                    _collect_lock_edges(child, held_locks, edges, rel, fn_name)
            if isinstance(stmt, ast.Try):
                for h in stmt.handlers:
                    _collect_lock_edges(h.body, held_locks, edges, rel, fn_name)


def _find_cycles(edges: dict[tuple[str, str], tuple[str, int, str]]) -> list[list[str]]:
    adj: dict[str, list[str]] = {}
    for u, v in edges:
        adj.setdefault(u, []).append(v)

    cycles: list[list[str]] = []
    seen_sets: set[frozenset[str]] = set()

    def _dfs(node: str, path: list[str], on_stack: set[str]) -> None:
        for nxt in adj.get(node, []):
            if nxt in on_stack:
                idx = path.index(nxt)
                cyc = path[idx:] + [nxt]
                key = frozenset(cyc)
                if key not in seen_sets:
                    seen_sets.add(key)
                    cycles.append(cyc)
            elif nxt not in path:
                _dfs(nxt, path + [nxt], on_stack | {nxt})

    for start in list(adj.keys()):
        _dfs(start, [start], {start})
    return cycles


def scan_async_issues(target_path: str | Path) -> AsyncCheckReport:
    """Strictly read-only asyncio deadlock, lock-order cycle & blocking-call scan."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    files = _iter_python_files(root)

    findings: list[AsyncFinding] = []
    lock_edges: dict[tuple[str, str], tuple[str, int, str]] = {}
    async_func_count = 0

    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=str(fp))
        except Exception:
            continue
        rel = fp.name if root.is_file() else str(fp.relative_to(root))

        # Collect all async def names in this file for unawaited-coroutine checks
        local_async_names: set[str] = {
            n.name for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
        }

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _collect_lock_edges(node.body, [], lock_edges, rel, node.name)

            if not isinstance(node, ast.AsyncFunctionDef):
                continue
            async_func_count += 1

            # Check blocking calls, unawaited coroutines, and raw acquire()
            try_finally_lines: set[int] = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Try) and sub.finalbody:
                    if any(
                        isinstance(fc, ast.Call) and isinstance(fc.func, ast.Attribute) and fc.func.attr == "release"
                        for fs in sub.finalbody
                        for fc in ast.walk(fs)
                    ):
                        for ln in range(sub.lineno, getattr(sub, "end_lineno", sub.lineno) + 1):
                            try_finally_lines.add(ln)

            for sub in ast.walk(node):
                # 1. Blocking call inside async def
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                    if isinstance(sub.func.value, ast.Name):
                        pair = (sub.func.value.id, sub.func.attr)
                        if pair in BLOCKING_CALLS:
                            findings.append(
                                AsyncFinding(
                                    file_path=rel,
                                    lineno=getattr(sub, "lineno", node.lineno),
                                    function_name=node.name,
                                    severity="HIGH",
                                    kind="EVENT_LOOP_BLOCKING",
                                    detail=BLOCKING_CALLS[pair],
                                )
                            )
                    # 2. Raw .acquire() without try...finally: .release()
                    if sub.func.attr == "acquire":
                        ln = getattr(sub, "lineno", node.lineno)
                        if ln not in try_finally_lines:
                            findings.append(
                                AsyncFinding(
                                    file_path=rel,
                                    lineno=ln,
                                    function_name=node.name,
                                    severity="MEDIUM",
                                    kind="UNSAFE_LOCK_ACQUIRE",
                                    detail="Raw .acquire() without `try...finally: .release()`; prefer `async with lock:`.",
                                )
                            )

                # 3. Bare call statement to a local async def without await
                if isinstance(sub, ast.Expr) and isinstance(sub.value, ast.Call):
                    callee = None
                    if isinstance(sub.value.func, ast.Name):
                        callee = sub.value.func.id
                    elif isinstance(sub.value.func, ast.Attribute) and isinstance(sub.value.func.value, ast.Name) and sub.value.func.value.id == "self":
                        callee = sub.value.func.attr
                    if callee and callee in local_async_names:
                        findings.append(
                            AsyncFinding(
                                file_path=rel,
                                lineno=getattr(sub, "lineno", node.lineno),
                                function_name=node.name,
                                severity="HIGH",
                                kind="UNAWAITED_COROUTINE",
                                detail=f"Async function `{callee}()` called without `await` (coroutine silently discarded).",
                            )
                        )

    # 4. Detect cycles in global lock-order graph
    for cyc in _find_cycles(lock_edges):
        first_edge = (cyc[0], cyc[1])
        rel, ln, fn_name = lock_edges.get(first_edge, ("<project>", 1, "<global>"))
        findings.append(
            AsyncFinding(
                file_path=rel,
                lineno=ln,
                function_name=fn_name,
                severity="HIGH",
                kind="LOCK_ORDER_CYCLE",
                detail=f"Circular lock acquisition order detected: {' -> '.join(cyc)} (deadlock risk).",
            )
        )

    edge_strs = [f"{u} -> {v} ({loc[0]}:{loc[1]})" for (u, v), loc in sorted(lock_edges.items())]
    return AsyncCheckReport(
        target_path=str(root),
        files_scanned=len(files),
        async_functions_scanned=async_func_count,
        lock_order_edges=edge_strs,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
