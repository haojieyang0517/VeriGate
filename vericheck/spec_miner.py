"""#1 Dynamic Invariant Detection & Specification Mining (`vericheck mine-spec`).

Inspired by Daikon & The Fuzzing Book ("Mining Function Specifications"):
Executes a pure Python function on diverse Hypothesis-generated inputs, records
(input, output) traces, and infers mathematical invariants that hold across 100%
of observed runs—emitting ready-to-use `@icontract.ensure(...)` decorators.
"""

from __future__ import annotations

import copy
import math
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .equiv import _extract_param_types, _load_func, _strategy_for_type


@dataclass
class MinedInvariant:
    clause: str            # Ready-to-use @icontract.ensure lambda expression
    description: str
    category: str          # TYPE / NUMERIC / LIST / RELATION


@dataclass
class SpecMiningReport:
    file_path: str
    function_name: str
    samples_collected: int
    exceptions_observed: int
    invariants: list[MinedInvariant] = field(default_factory=list)
    decorator_snippet: str = ""
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def mine_specifications(
    file_path: str | Path,
    func_name: str,
    max_samples: int = 120,
) -> SpecMiningReport:
    """Dynamically mine candidate @icontract postconditions from execution traces."""
    from hypothesis import HealthCheck, Phase, Verbosity, given, settings
    from hypothesis import strategies as st

    start = time.perf_counter()
    path = Path(file_path)
    param_types = _extract_param_types(path, func_name)
    fn = _load_func(path, func_name, "_vericheck_miner")
    param_names = [p for p, _ in param_types]
    strat = st.tuples(*[_strategy_for_type(t) for _, t in param_types])

    traces: list[tuple[tuple[Any, ...], Any]] = []
    exc_count = 0

    @settings(
        max_examples=max_samples,
        deadline=500,
        database=None,
        verbosity=Verbosity.quiet,
        suppress_health_check=list(HealthCheck),
        phases=(Phase.explicit, Phase.generate),
    )
    @given(strat)
    def _collect(args_tuple: tuple[Any, ...]) -> None:
        nonlocal exc_count
        try:
            out = fn(*copy.deepcopy(args_tuple))
            traces.append((args_tuple, out))
        except Exception:
            exc_count += 1

    _collect()

    invariants: list[MinedInvariant] = []
    if not traces:
        return SpecMiningReport(
            file_path=str(path),
            function_name=func_name,
            samples_collected=0,
            exceptions_observed=exc_count,
            elapsed_seconds=round(time.perf_counter() - start, 3),
        )

    outputs = [out for _, out in traces]

    # 1. Return type consistency
    out_types = {type(o).__name__ for o in outputs}
    if len(out_types) == 1:
        tname = next(iter(out_types))
        if tname in ("int", "float", "bool", "str", "list", "tuple", "bytes"):
            invariants.append(
                MinedInvariant(
                    clause=f"lambda result: isinstance(result, {tname})",
                    description=f"返回值类型恒为 {tname}",
                    category="TYPE",
                )
            )

    # 2. Numeric invariants
    if all(isinstance(o, (int, float)) and not isinstance(o, bool) for o in outputs):
        if all(math.isfinite(o) for o in outputs):
            if any(isinstance(o, float) for o in outputs):
                invariants.append(
                    MinedInvariant(
                        clause="lambda result: math.isfinite(result)",
                        description="浮点返回值恒为有限数（非 NaN / Inf）",
                        category="NUMERIC",
                    )
                )
        if all(o >= 0 for o in outputs):
            invariants.append(
                MinedInvariant(
                    clause="lambda result: result >= 0",
                    description="返回值恒非负 (result >= 0)",
                    category="NUMERIC",
                )
            )
        elif all(o >= -1 for o in outputs):
            invariants.append(
                MinedInvariant(
                    clause="lambda result: result >= -1",
                    description="返回值下界恒满足 result >= -1",
                    category="NUMERIC",
                )
            )

    # 3. List output invariants
    if all(isinstance(o, list) for o in outputs):
        # Sortedness
        non_empty_comparable = [o for o in outputs if len(o) >= 2 and all(isinstance(x, (int, float)) for x in o)]
        if non_empty_comparable and all(
            all(o[i] <= o[i + 1] for i in range(len(o) - 1)) for o in non_empty_comparable
        ):
            invariants.append(
                MinedInvariant(
                    clause="lambda result: all(result[i] <= result[i + 1] for i in range(len(result) - 1))",
                    description="输出列表恒为非递减有序",
                    category="LIST",
                )
            )

        # Compare against first list parameter
        for idx, pname in enumerate(param_names):
            if all(isinstance(args[idx], list) for args, _ in traces):
                if all(len(out) == len(args[idx]) for args, out in traces):
                    invariants.append(
                        MinedInvariant(
                            clause=f"lambda {pname}, result: len(result) == len({pname})",
                            description=f"输出长度恒等于输入 {pname} 的长度",
                            category="RELATION",
                        )
                    )
                elif all(len(out) <= len(args[idx]) for args, out in traces):
                    invariants.append(
                        MinedInvariant(
                            clause=f"lambda {pname}, result: len(result) <= len({pname})",
                            description=f"输出长度恒不超过输入 {pname} 的长度",
                            category="RELATION",
                        )
                    )
                if all(
                    len(out) == len(args[idx]) and all(args[idx].count(x) == out.count(x) for x in args[idx])
                    for args, out in traces
                ):
                    invariants.append(
                        MinedInvariant(
                            clause=f"lambda {pname}, result: all({pname}.count(x) == result.count(x) for x in {pname})",
                            description=f"输出与输入 {pname} 保持多重集元素守恒",
                            category="RELATION",
                        )
                    )

    # 4. Scalar result vs list parameter (e.g. search index or max/min)
    if all(isinstance(o, int) and not isinstance(o, bool) for o in outputs):
        for idx, pname in enumerate(param_names):
            if all(isinstance(args[idx], list) for args, _ in traces):
                if all(out == -1 or (0 <= out < len(args[idx])) for args, out in traces):
                    invariants.append(
                        MinedInvariant(
                            clause=f"lambda {pname}, result: result == -1 or (0 <= result < len({pname}))",
                            description=f"返回值恒为 -1 或 {pname} 的合法下标",
                            category="RELATION",
                        )
                    )
                non_empty_num = [
                    (args[idx], out)
                    for args, out in traces
                    if len(args[idx]) > 0 and all(isinstance(x, (int, float)) for x in args[idx])
                ]
                if non_empty_num and all(out >= max(arr) for arr, out in non_empty_num):
                    invariants.append(
                        MinedInvariant(
                            clause=f"lambda {pname}, result: len({pname}) == 0 or result >= max({pname})",
                            description=f"返回值恒 >= max({pname})",
                            category="RELATION",
                        )
                    )

    snippet_lines = [f"@icontract.ensure({inv.clause}, description={inv.description!r})" for inv in invariants]
    return SpecMiningReport(
        file_path=str(path),
        function_name=func_name,
        samples_collected=len(traces),
        exceptions_observed=exc_count,
        invariants=invariants,
        decorator_snippet="\n".join(snippet_lines),
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
