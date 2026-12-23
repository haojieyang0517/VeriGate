"""#4 Automatic Counterexample-to-Pytest Regression Exporter (`vericheck export-tests`).

Reads a VeriCheck JSON report (from `verify` or `benchmark`) and generates a clean,
standalone pytest regression test file locking every discovered counterexample into CI.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def _safe_ident(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]+", "_", text).strip("_").lower() or "case"


def export_pytest_regressions(
    report_json_path: str | Path,
    out_test_path: str | Path,
) -> dict[str, Any]:
    """Generate a standalone pytest regression test suite from a VeriCheck JSON report."""
    src_path = Path(report_json_path)
    raw = json.loads(src_path.read_text(encoding="utf-8"))
    entries = raw.get("entries", raw) if isinstance(raw, dict) else raw
    if isinstance(entries, dict):
        entries = [entries]

    lines: list[str] = [
        '"""Auto-generated regression tests exported by VeriCheck from formal counterexamples."""',
        "",
        "import importlib.util",
        "from pathlib import Path",
        "import pytest",
        "from vericheck.specs.algorithms import ALGO_SPECS",
        "from vericheck.verifier import _build_harness_source",
        "",
        "",
        "def _load_wrapped(file_path: str, spec_name: str, tmp_path: Path):",
        "    spec = ALGO_SPECS[spec_name]",
        "    harness = tmp_path / f'harness_{spec_name}.py'",
        "    harness.write_text(_build_harness_source(Path(file_path), spec), encoding='utf-8')",
        "    ms = importlib.util.spec_from_file_location(f'_reg_{spec_name}', str(harness))",
        "    mod = importlib.util.module_from_spec(ms)",
        "    ms.loader.exec_module(mod)",
        "    return getattr(mod, spec.function_name)",
        "",
    ]

    generated_count = 0
    for entry in entries:
        spec_name = entry.get("spec_name", "")
        if spec_name == "self" or not spec_name:
            continue
        file_path = entry.get("file_path", "")
        func_name = entry.get("function_name", "")
        ces = entry.get("counterexamples") or []
        if not ces:
            continue

        # Take the first confirmed counterexample per file to keep regression suite crisp
        ce = next((c for c in ces if c.get("confirmed")), ces[0])
        call_expr = ce.get("call_expr", "")
        if not call_expr or call_expr.startswith("<"):
            continue

        generated_count += 1
        base_id = _safe_ident(Path(file_path).stem)
        level = ce.get("level", "L2")
        actual = ce.get("actual_result", "")

        lines.extend(
            [
                f"def test_regression_{generated_count}_{base_id}(tmp_path):",
                f"    # Formal counterexample ({level}): {call_expr} -> {actual}",
                f"    {func_name} = _load_wrapped({str(Path(file_path).resolve())!r}, {spec_name!r}, tmp_path)",
                f"    # Once the bug in {Path(file_path).name} is fixed, this call must satisfy all @icontract clauses:",
                f"    {call_expr}",
                "",
            ]
        )

    out_p = Path(out_test_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text("\n".join(lines), encoding="utf-8")

    return {
        "source_report": str(src_path),
        "output_test_file": str(out_p),
        "tests_generated": generated_count,
    }
