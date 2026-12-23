"""#3 Python High-Frequency Pitfalls & Resource-Leak Scanner (`vericheck pitfalls`).

Strictly read-only AST detector for 5 classic real-world Python / AI-generated bugs:
1. UNCLOSED_RESOURCE      : Bare `open(...)` outside a `with` / `async with` context manager.
2. MUTABLE_DEFAULT_ARG    : Mutable literal default (`[]`, `{}`, `set()`) in `def` signature.
3. LOOP_LATE_BINDING      : `lambda` inside a loop capturing the loop variable without default binding.
4. FLOAT_EXACT_EQUALITY   : Direct `==` or `!=` comparison against a non-zero float literal.
5. PANDAS_CHAINED_ASSIGN  : Chained subscript assignment `df[...][...] = ...` (SettingWithCopy / memory retention).
"""

from __future__ import annotations

import ast
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .scanner import _iter_python_files


@dataclass
class PitfallFinding:
    file_path: str
    lineno: int
    function_name: str
    severity: str       # HIGH / MEDIUM
    kind: str           # UNCLOSED_RESOURCE / MUTABLE_DEFAULT_ARG / LOOP_LATE_BINDING / FLOAT_EXACT_EQUALITY / PANDAS_CHAINED_ASSIGN
    detail: str


@dataclass
class PitfallsReport:
    target_path: str
    files_scanned: int
    findings: list[PitfallFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_mutable_default(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Dict, ast.Set)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"list", "dict", "set"}:
        return True
    return False


def _collect_with_open_lines(tree: ast.AST) -> set[int]:
    """Collect line numbers of `open()` calls properly managed inside `with` / `async with` items."""
    safe_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                for sub in ast.walk(item.context_expr):
                    if isinstance(sub, ast.Call):
                        safe_lines.add(getattr(sub, "lineno", -1))
    return safe_lines


def _inspect_function(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    rel: str,
    safe_open_lines: set[int],
) -> list[PitfallFinding]:
    findings: list[PitfallFinding] = []

    # 1. Mutable default arguments
    all_defaults = list(fn.args.defaults) + [d for d in fn.args.kw_defaults if d is not None]
    for d in all_defaults:
        if _is_mutable_default(d):
            findings.append(
                PitfallFinding(
                    file_path=rel,
                    lineno=getattr(d, "lineno", fn.lineno),
                    function_name=fn.name,
                    severity="HIGH",
                    kind="MUTABLE_DEFAULT_ARG",
                    detail=f"Mutable default argument `{ast.unparse(d)}` is shared across calls; use `None` instead.",
                )
            )

    for node in ast.walk(fn):
        # 2. Bare open() outside `with`
        if isinstance(node, ast.Call):
            is_open = (isinstance(node.func, ast.Name) and node.func.id == "open") or (
                isinstance(node.func, ast.Attribute) and node.func.attr == "open"
                and isinstance(node.func.value, ast.Name) and node.func.value.id in {"io", "codecs", "aiofiles"}
            )
            if is_open:
                ln = getattr(node, "lineno", fn.lineno)
                if ln not in safe_open_lines:
                    findings.append(
                        PitfallFinding(
                            file_path=rel,
                            lineno=ln,
                            function_name=fn.name,
                            severity="MEDIUM",
                            kind="UNCLOSED_RESOURCE",
                            detail="File `open()` called outside a `with` context manager (risk of FD leak).",
                        )
                    )

        # 3. Loop variable late-binding in lambda
        if isinstance(node, (ast.For, ast.AsyncFor)) and isinstance(node.target, ast.Name):
            loop_var = node.target.id
            for sub in ast.walk(node):
                if isinstance(sub, ast.Lambda):
                    bound_args = {a.arg for a in sub.args.args}
                    if loop_var not in bound_args:
                        used_names = {n.id for n in ast.walk(sub.body) if isinstance(n, ast.Name)}
                        if loop_var in used_names:
                            findings.append(
                                PitfallFinding(
                                    file_path=rel,
                                    lineno=getattr(sub, "lineno", node.lineno),
                                    function_name=fn.name,
                                    severity="HIGH",
                                    kind="LOOP_LATE_BINDING",
                                    detail=f"Lambda captures loop variable `{loop_var}` by reference (late binding); bind via `{loop_var}={loop_var}`.",
                                )
                            )

        # 4. Exact float equality comparison against non-zero float literal
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            comp = node.comparators[0]
            if isinstance(comp, ast.Constant) and type(comp.value) is float and comp.value != 0.0:
                findings.append(
                    PitfallFinding(
                        file_path=rel,
                        lineno=getattr(node, "lineno", fn.lineno),
                        function_name=fn.name,
                        severity="MEDIUM",
                        kind="FLOAT_EXACT_EQUALITY",
                        detail=f"Exact float equality against `{comp.value}`; prefer `math.isclose(...)`.",
                    )
                )

        # 5. Pandas chained subscript assignment: df[...][...] = ...
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Subscript):
                    # Heuristic: flag when outer/inner slices look like DataFrame column/mask indexing
                    if isinstance(tgt.slice, ast.Constant) and isinstance(tgt.slice.value, str):
                        findings.append(
                            PitfallFinding(
                                file_path=rel,
                                lineno=getattr(node, "lineno", fn.lineno),
                                function_name=fn.name,
                                severity="MEDIUM",
                                kind="PANDAS_CHAINED_ASSIGN",
                                detail="Chained subscript assignment `x[...]['col'] = ...` may trigger SettingWithCopyWarning or retain parent memory; use `.loc[...]`.",
                            )
                        )

    return findings


def scan_pitfalls(target_path: str | Path) -> PitfallsReport:
    """Strictly read-only scan for high-frequency Python pitfalls & resource leaks."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    files = _iter_python_files(root)
    findings: list[PitfallFinding] = []

    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=str(fp))
        except Exception:
            continue
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        safe_open_lines = _collect_with_open_lines(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                findings.extend(_inspect_function(node, rel, safe_open_lines))

    return PitfallsReport(
        target_path=str(root),
        files_scanned=len(files),
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
