"""#5 Safe Deterministic Autofix Engine (`verigate fix --dry-run / --apply`).

Applies only unambiguous, syntax-safe fixes with full `unified_diff` preview:
1. Removes unused single-line top-level `import` statements (respecting `# noqa`).
2. Rewrites mutable literal default arguments (`x=[]` / `x={}`) to `x=None` with
   an explicit `if x is None: x = ...` guard at the top of the function body.
"""

from __future__ import annotations

import ast
import difflib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .dead_code import scan_dead_code
from .scanner import _iter_python_files


@dataclass
class FileFixResult:
    file_path: str
    changes_count: int
    applied: bool
    diff_text: str


@dataclass
class AutofixReport:
    target_path: str
    files_scanned: int
    files_modified: int
    total_changes: int
    applied: bool
    results: list[FileFixResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_safe_fixes_for_file(fp: Path) -> tuple[str, str, int]:
    """Return (original_source, fixed_source, change_count) for a single Python file."""
    orig = fp.read_text(encoding="utf-8", errors="replace")
    if fp.name == "__init__.py":
        return orig, orig, 0

    try:
        tree = ast.parse(orig, filename=str(fp))
    except SyntaxError:
        return orig, orig, 0

    lines = orig.splitlines(keepends=True)
    changes = 0

    # 1. Remove unused single-target top-level imports (skip `# noqa`)
    dc = scan_dead_code(fp)
    unused_import_lines: set[int] = {
        f.lineno for f in dc.findings if f.kind == "UNUSED_IMPORT"
    }
    remove_line_indices: set[int] = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)) and node.lineno in unused_import_lines:
            # Only remove if the whole import statement is a single name on a single line
            end_ln = getattr(node, "end_lineno", node.lineno)
            if len(node.names) == 1 and end_ln == node.lineno:
                line_text = lines[node.lineno - 1]
                if "noqa" not in line_text.lower():
                    remove_line_indices.add(node.lineno - 1)
                    changes += 1

    # 2. Rewrite simple mutable defaults `arg=[]` or `arg={}` on single-line def headers
    insert_after_line: dict[int, list[str]] = {}
    replace_line: dict[int, str] = {}

    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        defaults = node.args.defaults
        if not defaults:
            continue
        pos_args = node.args.args
        offset = len(pos_args) - len(defaults)
        def_ln = node.lineno - 1
        def_line_text = lines[def_ln]

        # Only touch clean single-line `def ...:` headers to guarantee safe formatting
        if not def_line_text.rstrip().endswith(":"):
            continue

        guards: list[str] = []
        new_def_line = def_line_text
        for idx, d in enumerate(defaults):
            if isinstance(d, ast.List) and len(d.elts) == 0:
                lit = "[]"
            elif isinstance(d, ast.Dict) and len(d.keys) == 0:
                lit = "{}"
            else:
                continue
            arg_name = pos_args[offset + idx].arg
            for pattern in (f"{arg_name}={lit}", f"{arg_name} = {lit}"):
                if pattern in new_def_line:
                    new_def_line = new_def_line.replace(pattern, f"{arg_name}=None", 1)
                    guards.append(f"    if {arg_name} is None:\n        {arg_name} = {lit}\n")
                    changes += 1
                    break

        if guards:
            replace_line[def_ln] = new_def_line
            insert_after_line[def_ln] = guards

    if changes == 0:
        return orig, orig, 0

    new_lines: list[str] = []
    for idx, line in enumerate(lines):
        if idx in remove_line_indices:
            continue
        new_lines.append(replace_line.get(idx, line))
        if idx in insert_after_line:
            new_lines.extend(insert_after_line[idx])

    fixed = "".join(new_lines)
    # Final safety guard: verify fixed source still parses cleanly
    try:
        ast.parse(fixed)
    except SyntaxError:
        return orig, orig, 0

    return orig, fixed, changes


def run_autofix(target_path: str | Path, apply: bool = False) -> AutofixReport:
    """Preview (default) or apply safe deterministic autofixes across Python files."""
    root = Path(target_path).resolve()
    files = _iter_python_files(root)
    results: list[FileFixResult] = []
    total_changes = 0
    files_modified = 0

    for fp in files:
        orig, fixed, cnt = _compute_safe_fixes_for_file(fp)
        if cnt == 0 or orig == fixed:
            continue
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        diff = "".join(
            difflib.unified_diff(
                orig.splitlines(keepends=True),
                fixed.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        if apply:
            fp.write_text(fixed, encoding="utf-8")
        files_modified += 1
        total_changes += cnt
        results.append(
            FileFixResult(
                file_path=rel,
                changes_count=cnt,
                applied=apply,
                diff_text=diff,
            )
        )

    return AutofixReport(
        target_path=str(root),
        files_scanned=len(files),
        files_modified=files_modified,
        total_changes=total_changes,
        applied=apply,
        results=results,
    )
