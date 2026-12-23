"""#2 Metamorphic Testing Engine (`vericheck metamorphic`).

Verifies universal mathematical symmetries/invariants without needing a full formal oracle:
- idempotent               : f(f(x)) == f(x)
- permutation_invariant    : f(reversed(x)) == f(x)
- monotone_non_decreasing  : x <= y ==> f(x) <= f(y)
- additive_shift           : f([v + k]) == [r + k for r in f(x)]  (or scalar f(x + k) == f(x) + k)
- roundtrip_inverse        : |inv(f(x)) - x| <= tol
"""

from __future__ import annotations

import copy
import importlib.util
import math
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .equiv import _extract_param_types, _strategy_for_type, _values_equal

AVAILABLE_RELATIONS = (
    "idempotent",
    "permutation_invariant",
    "monotone_non_decreasing",
    "additive_shift",
    "roundtrip_inverse",
)


@dataclass
class RelationResult:
    relation: str
    passed: bool
    counterexample: str | None = None
    detail: str = ""
    elapsed_seconds: float = 0.0


@dataclass
class MetamorphicReport:
    file_path: str
    function_name: str
    inverse_name: str | None
    all_passed: bool
    results: list[RelationResult] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _load_module(file_path: Path):
    spec = importlib.util.spec_from_file_location("_vericheck_meta_mod", str(file_path.resolve()))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {file_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _check_single_relation(
    fn: Any,
    inv_fn: Any | None,
    func_name: str,
    relation: str,
    param_types: list[tuple[str, str]],
    max_examples: int = 100,
    tol: float = 1e-4,
) -> RelationResult:
    from hypothesis import HealthCheck, Phase, Verbosity, given, settings
    from hypothesis import strategies as st

    t0 = time.perf_counter()
    if relation not in AVAILABLE_RELATIONS:
        return RelationResult(relation=relation, passed=False, detail=f"Unknown relation '{relation}'")

    if relation == "roundtrip_inverse" and inv_fn is None:
        return RelationResult(
            relation=relation,
            passed=False,
            detail="Relation 'roundtrip_inverse' requires --inverse <func_name>",
        )

    first_type = param_types[0][1] if param_types else "int"
    strat = _strategy_for_type(first_type)

    # Normalize intervals if List[Tuple[int, int]]
    if first_type.replace(" ", "") in ("List[Tuple[int,int]]", "list[tuple[int,int]]"):
        small = st.integers(min_value=-30, max_value=30)
        strat = st.lists(
            st.tuples(small, small).map(lambda p: (min(p[0], p[1]), max(p[0], p[1]))),
            min_size=0,
            max_size=8,
        )

    ce_holder: list[tuple[str, str]] = []

    def _fail(ce: str, detail: str) -> None:
        ce_holder.clear()
        ce_holder.append((ce, detail))
        raise AssertionError(detail)

    cfg = settings(
        max_examples=max_examples,
        deadline=500,
        database=None,
        verbosity=Verbosity.quiet,
        suppress_health_check=list(HealthCheck),
        phases=(Phase.explicit, Phase.reuse, Phase.generate, Phase.shrink),
    )

    try:
        if relation == "idempotent":
            @cfg
            @given(strat)
            def _run(x: Any) -> None:
                y1 = fn(copy.deepcopy(x))
                y2 = fn(copy.deepcopy(y1))
                if not _values_equal(y1, y2, tol):
                    _fail(f"x={x!r}", f"f(x)={y1!r} != f(f(x))={y2!r}")
            _run()

        elif relation == "permutation_invariant":
            @cfg
            @given(strat)
            def _run(x: Any) -> None:
                if not isinstance(x, list):
                    return
                y1 = fn(copy.deepcopy(x))
                rev = list(reversed(x))
                y2 = fn(copy.deepcopy(rev))
                if not _values_equal(y1, y2, tol):
                    _fail(f"x={x!r}, rev={rev!r}", f"f(x)={y1!r} != f(rev)={y2!r}")
            _run()

        elif relation == "monotone_non_decreasing":
            @cfg
            @given(st.tuples(strat, strat))
            def _run(pair: tuple[Any, Any]) -> None:
                a, b = pair
                if not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
                    return
                lo, hi = (a, b) if a <= b else (b, a)
                y_lo, y_hi = fn(lo), fn(hi)
                if y_lo > y_hi:
                    _fail(f"lo={lo!r}, hi={hi!r}", f"f({lo!r})={y_lo!r} > f({hi!r})={y_hi!r}")
            _run()

        elif relation == "additive_shift":
            @cfg
            @given(st.tuples(strat, st.integers(min_value=-20, max_value=20)))
            def _run(pair: tuple[Any, int]) -> None:
                x, k = pair
                if isinstance(x, list) and all(isinstance(v, (int, float)) for v in x):
                    if not x:
                        return
                    y1 = fn(copy.deepcopy(x))
                    shifted = [v + k for v in x]
                    y2 = fn(shifted)
                    if isinstance(y1, list) and isinstance(y2, list):
                        expected = [v + k for v in y1]
                        if not _values_equal(y2, expected, tol):
                            _fail(f"x={x!r}, k={k}", f"f(x+k)={y2!r} != f(x)+k={expected!r}")
                    elif isinstance(y1, (int, float)) and isinstance(y2, (int, float)):
                        if not _values_equal(y2, y1 + k, tol):
                            _fail(f"x={x!r}, k={k}", f"f(x+k)={y2!r} != f(x)+k={y1 + k!r}")
            _run()

        elif relation == "roundtrip_inverse":
            multi_strat = st.tuples(*[_strategy_for_type(t) for _, t in param_types])
            @cfg
            @given(multi_strat)
            def _run(args: tuple[Any, ...]) -> None:
                fwd = fn(*copy.deepcopy(args))
                back = inv_fn(*fwd) if isinstance(fwd, tuple) else inv_fn(fwd)
                expected = args if len(args) > 1 else args[0]
                if not _values_equal(back, expected, tol):
                    _fail(f"args={args!r}", f"inv(f(args))={back!r} != {expected!r} (tol={tol})")
            _run()

    except AssertionError:
        ce, detail = ce_holder[0] if ce_holder else ("<unknown>", "Relation violated")
        return RelationResult(
            relation=relation,
            passed=False,
            counterexample=ce,
            detail=detail,
            elapsed_seconds=round(time.perf_counter() - t0, 3),
        )
    except Exception as exc:
        return RelationResult(
            relation=relation,
            passed=False,
            counterexample="<runtime error>",
            detail=f"{type(exc).__name__}: {exc}",
            elapsed_seconds=round(time.perf_counter() - t0, 3),
        )

    return RelationResult(
        relation=relation,
        passed=True,
        detail=f"Held across {max_examples} Hypothesis trials.",
        elapsed_seconds=round(time.perf_counter() - t0, 3),
    )


def run_metamorphic_check(
    file_path: str | Path,
    func_name: str,
    relations: list[str],
    inverse_name: str | None = None,
    max_examples: int = 100,
    tol: float = 1e-4,
) -> MetamorphicReport:
    """Run one or more metamorphic relations on a target Python function."""
    start = time.perf_counter()
    path = Path(file_path)
    param_types = _extract_param_types(path, func_name)
    mod = _load_module(path)
    fn = getattr(mod, func_name)
    inv_fn = getattr(mod, inverse_name) if inverse_name else None

    results = [
        _check_single_relation(
            fn=fn,
            inv_fn=inv_fn,
            func_name=func_name,
            relation=rel,
            param_types=param_types,
            max_examples=max_examples,
            tol=tol,
        )
        for rel in relations
    ]
    return MetamorphicReport(
        file_path=str(path),
        function_name=func_name,
        inverse_name=inverse_name,
        all_passed=all(r.passed for r in results),
        results=results,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
