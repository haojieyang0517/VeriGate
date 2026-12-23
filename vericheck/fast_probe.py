"""P2 Fast Property-Based Pre-Filter using Hypothesis (Plausible-style fast falsification).

Runs in ~50-250ms before invoking the heavier Z3/CrossHair symbolic engine.
If Hypothesis finds and shrinks a concrete counterexample, we immediately return REFUTED
with 100% concrete confirmation and skip Z3.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from .models import Counterexample, FindingLevel
from .specs.algorithms import AlgorithmSpec


def _build_strategy_for_spec(spec: AlgorithmSpec):
    """Build a domain-valid Hypothesis strategy for built-in algorithm specs."""
    from hypothesis import strategies as st

    small_int = st.integers(min_value=-50, max_value=50)
    if spec.name == "binary_search":
        return st.tuples(
            st.lists(small_int, min_size=0, max_size=12).map(sorted),
            small_int,
        )
    if spec.name == "sort_list":
        return st.tuples(st.lists(small_int, min_size=0, max_size=12))
    if spec.name == "two_sum":
        return st.tuples(st.lists(small_int, min_size=0, max_size=10), small_int)
    if spec.name == "max_subarray_sum":
        return st.tuples(st.lists(small_int, min_size=1, max_size=10))
    if spec.name == "merge_intervals":
        iv = st.tuples(small_int, small_int).map(lambda p: (min(p[0], p[1]), max(p[0], p[1])))
        return st.tuples(st.lists(iv, min_size=0, max_size=8))
    return None


def run_hypothesis_fast_probe(
    harness_path: Path,
    spec: AlgorithmSpec,
    max_examples: int = 80,
) -> list[Counterexample]:
    """Run a fast Hypothesis property check against the icontract-wrapped harness.

    Returns a single shrunk, concretely confirmed Counterexample if falsified, else [].
    """
    try:
        from hypothesis import HealthCheck, Phase, Verbosity, given, settings
    except ImportError:
        return []

    strategy = _build_strategy_for_spec(spec)
    if strategy is None:
        return []

    mod_spec = importlib.util.spec_from_file_location("_vericheck_hypo", str(harness_path))
    if mod_spec is None or mod_spec.loader is None:
        return []
    mod = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(mod)
    wrapped_fn = getattr(mod, spec.function_name)
    raw_impl = getattr(mod, "_impl", wrapped_fn)

    failing_args: list[tuple[Any, ...]] = []
    failing_exc: list[Exception] = []

    @settings(
        max_examples=max_examples,
        deadline=500,
        database=None,
        verbosity=Verbosity.quiet,
        suppress_health_check=list(HealthCheck),
        phases=(Phase.explicit, Phase.reuse, Phase.generate, Phase.shrink),
    )
    @given(strategy)
    def _prop(args_tuple: tuple[Any, ...]) -> None:
        try:
            wrapped_fn(*args_tuple)
        except Exception as exc:
            failing_args.clear()
            failing_args.append(args_tuple)
            failing_exc.clear()
            failing_exc.append(exc)
            raise

    try:
        _prop()
    except Exception:
        if failing_args and failing_exc:
            args = failing_args[0]
            exc = failing_exc[0]
            args_str = ", ".join(repr(a) for a in args)
            call_expr = f"{spec.function_name}({args_str})"
            exc_name = type(exc).__name__
            # Capture raw implementation output for clear reporting
            try:
                raw_val = raw_impl(*args)
                actual_str = f"returned {raw_val!r} (violated {exc_name})"
            except Exception as raw_exc:
                actual_str = f"raised {type(raw_exc).__name__}: {raw_exc}"

            first_line = str(exc).splitlines()[0] if str(exc) else exc_name
            return [
                Counterexample(
                    level=FindingLevel.L1_HYPOTHESIS,
                    call_expr=call_expr,
                    violated_property=first_line,
                    raw_message=str(exc),
                    confirmed=True,
                    actual_result=actual_str,
                )
            ]
    return []
