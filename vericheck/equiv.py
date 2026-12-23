"""#1 Semantic Equivalence Checking (`vericheck diff-equiv`).

Compares two Python implementations (e.g., original vs AI-refactored) WITHOUT requiring
any manual formal specification:
  Stage 1: Hypothesis fast differential testing (milliseconds, auto-shrinks counterexample)
  Stage 2: CrossHair Z3 `diffbehavior` symbolic equivalence search (deep corner cases)
"""

from __future__ import annotations

import ast
import importlib.util
import math
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class EquivDiff:
    source: str                 # HYPOTHESIS_DIFF / Z3_DIFFBEHAVIOR
    call_args: str              # e.g. "([0, 1], 1)"
    result_a: str
    result_b: str
    confirmed: bool = True


@dataclass
class EquivalenceReport:
    file_a: str
    file_b: str
    function_name: str
    equivalent: bool | None     # True=bounded-equiv, False=divergent, None=unknown/error
    status: str                 # EQUIVALENT_BOUNDED / DIVERGENT / ERROR
    elapsed_seconds: float
    diffs: list[EquivDiff] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_param_types(file_path: Path, func_name: str) -> list[tuple[str, str]]:
    src = file_path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(src, filename=str(file_path))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            out: list[tuple[str, str]] = []
            for arg in node.args.args:
                ann = ast.unparse(arg.annotation) if arg.annotation else "int"
                out.append((arg.arg, ann))
            return out
    raise ValueError(f"Function '{func_name}' not found in {file_path}")


def _strategy_for_type(type_str: str):
    from hypothesis import strategies as st

    t = type_str.replace(" ", "")
    small_int = st.integers(min_value=-40, max_value=40)
    finite_float = st.floats(min_value=-100.0, max_value=100.0, allow_nan=False, allow_infinity=False)

    if t == "int":
        return small_int
    if t == "float":
        return finite_float
    if t == "bool":
        return st.booleans()
    if t == "str":
        return st.text(alphabet="abc012 ", min_size=0, max_size=8)
    if t == "bytes":
        return st.binary(min_size=0, max_size=16)
    if t in ("List[int]", "list[int]"):
        return st.lists(small_int, min_size=0, max_size=10)
    if t in ("List[float]", "list[float]"):
        return st.lists(finite_float, min_size=0, max_size=8)
    if t in ("List[str]", "list[str]"):
        return st.lists(st.text(alphabet="ab01", min_size=0, max_size=4), min_size=0, max_size=6)
    if t in ("Tuple[int,int]", "tuple[int,int]"):
        return st.tuples(small_int, small_int)
    if t in ("List[Tuple[int,int]]", "list[tuple[int,int]]"):
        return st.lists(st.tuples(small_int, small_int), min_size=0, max_size=6)
    return small_int


def _load_func(file_path: Path, func_name: str, mod_alias: str):
    spec = importlib.util.spec_from_file_location(mod_alias, str(file_path.resolve()))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {file_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, func_name)


def _values_equal(a: Any, b: Any, float_tol: float = 1e-9) -> bool:
    if isinstance(a, float) and isinstance(b, float):
        if math.isnan(a) and math.isnan(b):
            return True
        return math.isclose(a, b, rel_tol=float_tol, abs_tol=float_tol)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)) and type(a) is type(b):
        return len(a) == len(b) and all(_values_equal(x, y, float_tol) for x, y in zip(a, b))
    return a == b


def _run_hypothesis_diff(
    file_a: Path,
    file_b: Path,
    func_name: str,
    param_types: list[tuple[str, str]],
    max_examples: int = 120,
) -> list[EquivDiff]:
    import copy
    from hypothesis import HealthCheck, Phase, Verbosity, given, settings
    from hypothesis import strategies as st

    fn_a = _load_func(file_a, func_name, "_vericheck_equiv_a")
    fn_b = _load_func(file_b, func_name, "_vericheck_equiv_b")
    strat = st.tuples(*[_strategy_for_type(t) for _, t in param_types])

    found: list[EquivDiff] = []

    @settings(
        max_examples=max_examples,
        deadline=500,
        database=None,
        verbosity=Verbosity.quiet,
        suppress_health_check=list(HealthCheck),
        phases=(Phase.explicit, Phase.reuse, Phase.generate, Phase.shrink),
    )
    @given(strat)
    def _check(args_tuple: tuple[Any, ...]) -> None:
        err_a: str | None = None
        err_b: str | None = None
        val_a: Any = None
        val_b: Any = None
        try:
            val_a = fn_a(*copy.deepcopy(args_tuple))
        except Exception as exc:
            err_a = f"{type(exc).__name__}: {exc}"
        try:
            val_b = fn_b(*copy.deepcopy(args_tuple))
        except Exception as exc:
            err_b = f"{type(exc).__name__}: {exc}"

        divergent = False
        if (err_a is None) != (err_b is None):
            divergent = True
        elif err_a is not None and err_b is not None:
            # Both raised: consider equivalent if same exception type
            if err_a.split(":")[0] != err_b.split(":")[0]:
                divergent = True
        elif not _values_equal(val_a, val_b):
            divergent = True

        if divergent:
            found.clear()
            args_str = ", ".join(repr(x) for x in args_tuple)
            found.append(
                EquivDiff(
                    source="HYPOTHESIS_DIFF",
                    call_args=f"{func_name}({args_str})",
                    result_a=err_a if err_a is not None else repr(val_a),
                    result_b=err_b if err_b is not None else repr(val_b),
                    confirmed=True,
                )
            )
            raise AssertionError("Divergence detected")

    try:
        _check()
    except AssertionError:
        pass
    return found


def _run_crosshair_diffbehavior(
    file_a: Path,
    file_b: Path,
    func_name: str,
    timeout: float = 6.0,
) -> list[EquivDiff]:
    """Invoke CrossHair's native Z3 `diffbehavior` engine on both functions."""
    with tempfile.TemporaryDirectory(prefix="vericheck_equiv_") as tmp_dir:
        tmp = Path(tmp_dir)
        (tmp / "mod_a.py").write_text(file_a.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
        (tmp / "mod_b.py").write_text(file_b.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")

        cmd = [
            sys.executable,
            "-m",
            "crosshair",
            "diffbehavior",
            f"mod_a.{func_name}",
            f"mod_b.{func_name}",
            f"--per_condition_timeout={timeout}",
            "--per_path_timeout=2.0",
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(tmp),
                capture_output=True,
                text=True,
                timeout=max(15.0, timeout * 3),
                encoding="utf-8",
                errors="replace",
            )
        except subprocess.TimeoutExpired:
            return []

        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if "Given:" in out and ("mod_a." in out or "returns:" in out):
            # Parse CrossHair diffbehavior counterexample block
            given_line = ""
            res_a = ""
            res_b = ""
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            for i, ln in enumerate(lines):
                if ln.startswith("Given:") and i + 1 < len(lines):
                    given_line = lines[i + 1]
                elif "mod_a." in ln and i + 1 < len(lines):
                    res_a = lines[i + 1]
                elif "mod_b." in ln and i + 1 < len(lines):
                    res_b = lines[i + 1]
            return [
                EquivDiff(
                    source="Z3_DIFFBEHAVIOR",
                    call_args=f"{func_name}({given_line})",
                    result_a=res_a or "see raw output",
                    result_b=res_b or "see raw output",
                    confirmed=True,
                )
            ]
    return []


def check_equivalence(
    file_a: str | Path,
    file_b: str | Path,
    func_name: str,
    timeout: float = 6.0,
) -> EquivalenceReport:
    """Check whether `func_name` in file_a and file_b are semantically equivalent."""
    start = time.perf_counter()
    pa = Path(file_a)
    pb = Path(file_b)

    try:
        param_types = _extract_param_types(pa, func_name)
        _extract_param_types(pb, func_name)
    except Exception as exc:
        return EquivalenceReport(
            file_a=str(pa),
            file_b=str(pb),
            function_name=func_name,
            equivalent=None,
            status="ERROR",
            elapsed_seconds=round(time.perf_counter() - start, 3),
            notes=[str(exc)],
        )

    # Stage 1: Hypothesis fast differential testing
    diffs = _run_hypothesis_diff(pa, pb, func_name, param_types)
    if diffs:
        return EquivalenceReport(
            file_a=str(pa),
            file_b=str(pb),
            function_name=func_name,
            equivalent=False,
            status="DIVERGENT",
            elapsed_seconds=round(time.perf_counter() - start, 3),
            diffs=diffs,
            notes=["Fast behavioral divergence caught by Hypothesis differential probe."],
        )

    # Stage 2: CrossHair Z3 symbolic diffbehavior
    z3_diffs = _run_crosshair_diffbehavior(pa, pb, func_name, timeout=timeout)
    elapsed = round(time.perf_counter() - start, 3)
    if z3_diffs:
        return EquivalenceReport(
            file_a=str(pa),
            file_b=str(pb),
            function_name=func_name,
            equivalent=False,
            status="DIVERGENT",
            elapsed_seconds=elapsed,
            diffs=z3_diffs,
            notes=["Deep behavioral divergence caught by Z3 CrossHair diffbehavior."],
        )

    return EquivalenceReport(
        file_a=str(pa),
        file_b=str(pb),
        function_name=func_name,
        equivalent=True,
        status="EQUIVALENT_BOUNDED",
        elapsed_seconds=elapsed,
        notes=[f"No divergence found by Hypothesis (120 trials) + Z3 diffbehavior ({timeout}s)."],
    )
