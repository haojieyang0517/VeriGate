"""#3 AST Mutation Testing (`vericheck mutate`).

Mutates a verified Python implementation (comparing `<` <-> `<=`, `+` <-> `-`, `and` <-> `or`,
constant boundary tweaks) and checks whether the formal specification kills every mutant.
Runs each mutant in an isolated subprocess with a hard timeout so infinite-loop mutants
(e.g., mutating `left = mid + 1` to `left = mid - 1`) are cleanly killed as TIMEOUT.
"""

from __future__ import annotations

import ast
import copy
import json
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .specs.algorithms import get_spec
from .verifier import _build_harness_source

_COMPARE_SWAPS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
}

_BINOP_SWAPS: dict[type[ast.operator], type[ast.operator]] = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
}

_BOOLOP_SWAPS: dict[type[ast.boolop], type[ast.boolop]] = {
    ast.And: ast.Or,
    ast.Or: ast.And,
}


@dataclass
class MutantOutcome:
    mutant_id: int
    lineno: int
    mutation_desc: str
    killed: bool
    killed_by: str | None = None    # HYPOTHESIS / POSTAMBLE / TIMEOUT / RUNTIME_ERROR
    counterexample: str | None = None
    elapsed_seconds: float = 0.0


@dataclass
class MutationReport:
    file_path: str
    spec_name: str
    total_mutants: int
    killed_mutants: int
    survived_mutants: int
    mutation_score: float           # 0.0 - 100.0
    elapsed_seconds: float
    outcomes: list[MutantOutcome] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _generate_mutants(source: str, func_name: str, max_mutants: int = 20) -> list[tuple[int, str, str]]:
    """Generate (lineno, description, mutated_source) tuples inside target function."""
    tree = ast.parse(source)
    target_idx = -1
    for idx, node in enumerate(tree.body):
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            target_idx = idx
            break
    if target_idx == -1:
        raise ValueError(f"Function '{func_name}' not found")

    mutants: list[tuple[int, str, str]] = []
    fn_node = tree.body[target_idx]

    sites: list[tuple[int, str, int]] = []
    all_nodes = list(ast.walk(fn_node))
    for i, node in enumerate(all_nodes):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in _COMPARE_SWAPS:
            sites.append((i, "compare", getattr(node, "lineno", 0)))
        elif isinstance(node, ast.BinOp) and type(node.op) in _BINOP_SWAPS:
            sites.append((i, "binop", getattr(node, "lineno", 0)))
        elif isinstance(node, ast.BoolOp) and type(node.op) in _BOOLOP_SWAPS:
            sites.append((i, "boolop", getattr(node, "lineno", 0)))
        elif isinstance(node, ast.Constant) and type(node.value) is int and node.value in (-1, 0, 1):
            sites.append((i, "const", getattr(node, "lineno", 0)))

    for site_idx, kind, lineno in sites[:max_mutants]:
        tree_copy = copy.deepcopy(tree)
        fn_copy = tree_copy.body[target_idx]
        target_node = list(ast.walk(fn_copy))[site_idx]
        desc = ""

        if kind == "compare" and isinstance(target_node, ast.Compare):
            old_op = type(target_node.ops[0])
            new_op = _COMPARE_SWAPS[old_op]
            target_node.ops[0] = new_op()
            desc = f"Compare {old_op.__name__} -> {new_op.__name__}"
        elif kind == "binop" and isinstance(target_node, ast.BinOp):
            old_op = type(target_node.op)
            new_op = _BINOP_SWAPS[old_op]
            target_node.op = new_op()
            desc = f"BinOp {old_op.__name__} -> {new_op.__name__}"
        elif kind == "boolop" and isinstance(target_node, ast.BoolOp):
            old_op = type(target_node.op)
            new_op = _BOOLOP_SWAPS[old_op]
            target_node.op = new_op()
            desc = f"BoolOp {old_op.__name__} -> {new_op.__name__}"
        elif kind == "const" and isinstance(target_node, ast.Constant) and type(target_node.value) is int:
            old_v = target_node.value
            new_v = 1 if old_v == 0 else 0
            target_node.value = new_v
            desc = f"IntConstant {old_v} -> {new_v}"
        else:
            continue

        try:
            mutated_src = ast.unparse(tree_copy)
            mutants.append((lineno, desc, mutated_src))
        except Exception:
            continue

    return mutants


_SUBPROCESS_RUNNER = """
import json, sys
from pathlib import Path
from vericheck.fast_probe import run_hypothesis_fast_probe
from vericheck.specs.algorithms import get_spec
from vericheck.verifier import _run_postamble_tests

harness = Path(sys.argv[1])
spec = get_spec(sys.argv[2])
max_ex = int(sys.argv[3])

res = {"killed": False, "killed_by": None, "ce": None}
try:
    hypo = run_hypothesis_fast_probe(harness, spec, max_examples=max_ex)
    if hypo:
        res = {"killed": True, "killed_by": "HYPOTHESIS", "ce": f"{hypo[0].call_expr} -> {hypo[0].actual_result}"}
    else:
        _, _, fails = _run_postamble_tests(harness, spec)
        if fails:
            res = {"killed": True, "killed_by": "POSTAMBLE", "ce": f"{fails[0].call_expr} -> {fails[0].actual_result}"}
except Exception as exc:
    res = {"killed": True, "killed_by": "RUNTIME_ERROR", "ce": f"{type(exc).__name__}: {exc}"}
print(json.dumps(res, ensure_ascii=False))
"""


def run_mutation_test(
    file_path: str | Path,
    spec_name: str,
    max_mutants: int = 15,
    max_examples: int = 60,
    per_mutant_timeout: float = 3.0,
) -> MutationReport:
    """Generate AST mutants of `file_path` and test each in an isolated timed subprocess."""
    start = time.perf_counter()
    path = Path(file_path)
    spec = get_spec(spec_name)
    source = path.read_text(encoding="utf-8", errors="replace")
    pkg_root = str(Path(__file__).resolve().parent.parent)

    mutants = _generate_mutants(source, spec.function_name, max_mutants=max_mutants)
    outcomes: list[MutantOutcome] = []

    with tempfile.TemporaryDirectory(prefix="vericheck_mut_") as tmp_dir:
        tmp = Path(tmp_dir)
        for mid, (lineno, desc, mut_src) in enumerate(mutants, 1):
            t0 = time.perf_counter()
            mut_file = tmp / f"mut_{mid}.py"
            mut_file.write_text(mut_src, encoding="utf-8")
            harness_file = tmp / f"harness_mut_{mid}.py"
            harness_file.write_text(_build_harness_source(mut_file, spec), encoding="utf-8")

            killed = False
            killed_by: str | None = None
            ce_str: str | None = None

            try:
                proc = subprocess.run(
                    [sys.executable, "-c", _SUBPROCESS_RUNNER, str(harness_file), spec.name, str(max_examples)],
                    cwd=pkg_root,
                    capture_output=True,
                    text=True,
                    timeout=per_mutant_timeout,
                    encoding="utf-8",
                    errors="replace",
                )
                last_line = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()][-1]
                data = json.loads(last_line)
                killed = bool(data["killed"])
                killed_by = data["killed_by"]
                ce_str = data["ce"]
            except subprocess.TimeoutExpired:
                killed = True
                killed_by = "TIMEOUT/INFINITE_LOOP"
                ce_str = f"Exceeded {per_mutant_timeout}s (infinite loop mutant killed)"
            except Exception as exc:
                killed = True
                killed_by = "RUNTIME_ERROR"
                ce_str = f"{type(exc).__name__}: {exc}"

            outcomes.append(
                MutantOutcome(
                    mutant_id=mid,
                    lineno=lineno,
                    mutation_desc=desc,
                    killed=killed,
                    killed_by=killed_by,
                    counterexample=ce_str,
                    elapsed_seconds=round(time.perf_counter() - t0, 3),
                )
            )

    total = len(outcomes)
    killed_cnt = sum(1 for o in outcomes if o.killed)
    survived_cnt = total - killed_cnt
    score = round(100.0 * killed_cnt / total, 1) if total > 0 else 100.0

    return MutationReport(
        file_path=str(path),
        spec_name=spec_name,
        total_mutants=total,
        killed_mutants=killed_cnt,
        survived_mutants=survived_cnt,
        mutation_score=score,
        elapsed_seconds=round(time.perf_counter() - start, 3),
        outcomes=outcomes,
    )
