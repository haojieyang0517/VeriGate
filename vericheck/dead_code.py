"""#3 AST Dead-Code & Unreachable Branch Detector (`vericheck dead-code`, Vulture style).

Strictly read-only AST reference-graph analyzer catching common AI vibe-coding bloat:
1. UNREACHABLE_CODE   : Statements after `return` / `raise` / `break` / `continue`.
2. EMPTY_EXCEPT_PASS  : Swallowing exceptions silently via `except ...: pass`.
3. UNUSED_IMPORT      : Imported symbols never referenced in the file.
4. UNUSED_FUNCTION    : Private/helper functions defined but never referenced anywhere in project.
"""

from __future__ import annotations

import ast
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .scanner import _iter_python_files


@dataclass
class DeadCodeFinding:
    file_path: str
    lineno: int
    kind: str           # UNREACHABLE_CODE / EMPTY_EXCEPT_PASS / UNUSED_IMPORT / UNUSED_FUNCTION
    symbol: str
    confidence: int     # 60 - 100
    detail: str


@dataclass
class DeadCodeReport:
    target_path: str
    files_scanned: int
    findings: list[DeadCodeFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _check_unreachable(stmts: list[ast.stmt], rel: str, findings: list[DeadCodeFinding]) -> None:
    terminated = False
    for stmt in stmts:
        if terminated:
            findings.append(
                DeadCodeFinding(
                    file_path=rel,
                    lineno=getattr(stmt, "lineno", 0),
                    kind="UNREACHABLE_CODE",
                    symbol=type(stmt).__name__,
                    confidence=100,
                    detail="Unreachable statement after return/raise/break/continue.",
                )
            )
            break
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            terminated = True
        else:
            for attr in ("body", "orelse", "finalbody"):
                child = getattr(stmt, attr, None)
                if isinstance(child, list):
                    _check_unreachable(child, rel, findings)
            if isinstance(stmt, ast.Try):
                for h in stmt.handlers:
                    _check_unreachable(h.body, rel, findings)


def scan_dead_code(target_path: str | Path) -> DeadCodeReport:
    """Strictly read-only dead-code, unreachable-branch & unused-import scanner."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    files = _iter_python_files(root)
    findings: list[DeadCodeFinding] = []

    # Project-wide identifier reference set for cross-file unused helper detection
    global_refs: set[str] = set()
    parsed_files: list[tuple[Path, str, ast.Module]] = []

    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=str(fp))
        except Exception:
            continue
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        parsed_files.append((fp, rel, tree))
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                global_refs.add(node.id)
            elif isinstance(node, ast.Attribute):
                global_refs.add(node.attr)

    for fp, rel, tree in parsed_files:
        # Local references in this file (excluding import lines themselves)
        local_refs: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                local_refs.add(node.id)
            elif isinstance(node, ast.Attribute):
                local_refs.add(node.attr)

        # 1. Check unused top-level imports (skip __init__.py re-exports)
        if fp.name != "__init__.py":
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        bound = alias.asname or alias.name.split(".")[0]
                        if bound not in local_refs and not bound.startswith("_"):
                            findings.append(
                                DeadCodeFinding(
                                    file_path=rel,
                                    lineno=node.lineno,
                                    kind="UNUSED_IMPORT",
                                    symbol=bound,
                                    confidence=90,
                                    detail=f"Imported module '{bound}' is never referenced in {fp.name}.",
                                )
                            )
                elif isinstance(node, ast.ImportFrom):
                    if node.module == "__future__":
                        continue
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        bound = alias.asname or alias.name
                        if bound not in local_refs and not bound.startswith("_"):
                            findings.append(
                                DeadCodeFinding(
                                    file_path=rel,
                                    lineno=node.lineno,
                                    kind="UNUSED_IMPORT",
                                    symbol=bound,
                                    confidence=90,
                                    detail=f"Imported symbol '{bound}' is never referenced in {fp.name}.",
                                )
                            )

        # 2. Check unreachable statements & empty except: pass
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _check_unreachable(node.body, rel, findings)
            elif isinstance(node, ast.ExceptHandler):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    findings.append(
                        DeadCodeFinding(
                            file_path=rel,
                            lineno=node.lineno,
                            kind="EMPTY_EXCEPT_PASS",
                            symbol="except: pass",
                            confidence=85,
                            detail="Silent `except: pass` hides runtime failures.",
                        )
                    )

        # 3. Check unused private/internal top-level helper functions
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("_") and not node.name.startswith("__"):
                    if not node.decorator_list and node.name not in global_refs:
                        findings.append(
                            DeadCodeFinding(
                                file_path=rel,
                                lineno=node.lineno,
                                kind="UNUSED_FUNCTION",
                                symbol=node.name,
                                confidence=75,
                                detail=f"Internal helper '{node.name}()' is never called in scanned files.",
                            )
                        )

    return DeadCodeReport(
        target_path=str(root),
        files_scanned=len(files),
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
