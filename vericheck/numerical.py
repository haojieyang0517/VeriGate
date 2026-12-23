"""#5 Floating-Point Numerical Stability Checker (`vericheck numerical`, Herbie / mpmath style).

Evaluates a mathematical expression in IEEE-754 float64 vs 50-decimal-digit `mpmath`
ground truth across extreme scales (1e-15 .. 1e+15) to detect catastrophic cancellation,
measure bits of precision lost (out of 53 mantissa bits), and suggest Herbie-style rewrites.
"""

from __future__ import annotations

import math
import time
from dataclasses import asdict, dataclass, field
from typing import Any

import mpmath as mp
import sympy as sp


@dataclass
class NumericalSample:
    x_value: float
    float64_val: float
    exact_val: str
    relative_error: float
    bits_lost: float


@dataclass
class NumericalReport:
    expression: str
    variable: str
    stable: bool
    max_relative_error: float
    max_bits_lost: float
    worst_point: NumericalSample | None = None
    rewrite_suggestions: list[str] = field(default_factory=list)
    samples_tested: int = 0
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _suggest_herbie_rewrites(expr_str: str) -> list[str]:
    compact = expr_str.replace(" ", "")
    suggestions: list[str] = []
    if "log(1+" in compact or "log(x+1)" in compact or "log(1.0+" in compact:
        suggestions.append("Use `math.log1p(x)` instead of `math.log(1 + x)` to avoid precision loss near x -> 0.")
    if "exp(x)-1" in compact or "exp(" in compact and "-1" in compact:
        suggestions.append("Use `math.expm1(x)` instead of `math.exp(x) - 1` to avoid catastrophic cancellation near x -> 0.")
    if "sqrt(x+1)-sqrt(x)" in compact or "sqrt(1+x)-sqrt(x)" in compact:
        suggestions.append("Rationalize numerator: rewrite `sqrt(x + 1) - sqrt(x)` as `1.0 / (math.sqrt(x + 1) + math.sqrt(x))`.")
    if "1-cos(" in compact:
        suggestions.append("Rewrite `1 - cos(x)` as `2.0 * math.sin(x / 2.0) ** 2` to avoid cancellation near x -> 0.")
    if not suggestions:
        suggestions.append("Inspect subtractions of nearly equal magnitudes; consider algebraic rationalization, Taylor series near 0, or higher precision.")
    return suggestions


def check_numerical_stability(
    expr_str: str,
    var_name: str = "x",
    bits_lost_threshold: float = 12.0,
) -> NumericalReport:
    """Compare IEEE-754 float64 evaluation against 50-digit mpmath ground truth."""
    start = time.perf_counter()
    mp.mp.dps = 50

    sym = sp.Symbol(var_name, real=True)
    expr = sp.sympify(expr_str)
    f_float = sp.lambdify(sym, expr, modules=["math"])
    f_exact = sp.lambdify(sym, expr, modules=["mpmath"])

    # Probe grid spanning tiny, normal, and huge positive magnitudes
    grid = [
        1e-15, 1e-12, 1e-10, 1e-8, 1e-6, 1e-4, 1e-2,
        0.1, 0.5, 1.0, 2.0, 10.0,
        1e2, 1e4, 1e6, 1e8, 1e10, 1e12, 1e14,
    ]

    worst: NumericalSample | None = None
    tested = 0

    for xv in grid:
        try:
            v64 = float(f_float(xv))
            if not math.isfinite(v64):
                continue
            v_ex = f_exact(mp.mpf(repr(xv)))
            if isinstance(v_ex, mp.mpc) or not mp.isfinite(v_ex):
                continue
            tested += 1
            abs_ex = abs(v_ex)
            if abs_ex == 0:
                rel_err = abs(v64)
            else:
                rel_err = float(abs(mp.mpf(repr(v64)) - v_ex) / abs_ex)

            if rel_err <= 0.0:
                bits_lost = 0.0
            else:
                # IEEE-754 float64 machine epsilon ~ 2^-53; bits lost = max(0, 53 + log2(rel_err))
                bits_lost = max(0.0, min(53.0, 53.0 + math.log2(rel_err)))

            sample = NumericalSample(
                x_value=xv,
                float64_val=v64,
                exact_val=mp.nstr(v_ex, 16),
                relative_error=rel_err,
                bits_lost=round(bits_lost, 2),
            )
            if worst is None or sample.bits_lost > worst.bits_lost:
                worst = sample
        except Exception:
            continue

    max_bits = worst.bits_lost if worst else 0.0
    max_rel = worst.relative_error if worst else 0.0
    stable = max_bits < bits_lost_threshold
    suggestions = [] if stable else _suggest_herbie_rewrites(expr_str)

    return NumericalReport(
        expression=expr_str,
        variable=var_name,
        stable=stable,
        max_relative_error=max_rel,
        max_bits_lost=max_bits,
        worst_point=worst,
        rewrite_suggestions=suggestions,
        samples_tested=tested,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
