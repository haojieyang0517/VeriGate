"""#4 SymPy Symbolic Algebra & Singularity/Domain Checker (`vericheck sympy-check`).

Complements Z3 (which struggles with nonlinear transcendental/float algebra) by using SymPy to:
  1. Prove algebraic identities: simplify(lhs - rhs) == 0
  2. Analyze Python mathematical functions for poles (denominator == 0) and domain violations
     (negative arguments to sqrt / log).
"""

from __future__ import annotations

import ast
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class SymbolicFinding:
    lineno: int
    kind: str           # POLE_RISK / SQRT_DOMAIN / LOG_DOMAIN / IDENTITY_PROVEN / IDENTITY_REFUTED
    expression: str
    condition: str      # Symbolic condition or solution set
    detail: str


@dataclass
class SympyReport:
    target: str
    mode: str           # "identity" or "code_domain"
    passed: bool
    elapsed_seconds: float
    findings: list[SymbolicFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def check_identity(lhs_expr: str, rhs_expr: str) -> SympyReport:
    """Prove whether two symbolic algebraic expressions are identically equal."""
    import sympy as sp

    start = time.perf_counter()
    try:
        lhs = sp.sympify(lhs_expr)
        rhs = sp.sympify(rhs_expr)
        diff = sp.simplify(lhs - rhs)
        if diff == 0:
            return SympyReport(
                target=f"{lhs_expr} == {rhs_expr}",
                mode="identity",
                passed=True,
                elapsed_seconds=round(time.perf_counter() - start, 3),
                findings=[
                    SymbolicFinding(
                        lineno=0,
                        kind="IDENTITY_PROVEN",
                        expression=f"({lhs}) - ({rhs})",
                        condition="== 0",
                        detail="SymPy proved algebraic identity holds identically.",
                    )
                ],
            )
        # Try to find a concrete numerical counterexample
        syms = sorted(diff.free_symbols, key=lambda s: s.name)
        ce_text = ""
        for val in (0, 1, 2, -1, 3):
            subs = {s: val for s in syms}
            try:
                v = diff.subs(subs)
                if v != 0:
                    ce_text = f"Counterexample {subs} -> diff = {v}"
                    break
            except Exception:
                continue
        return SympyReport(
            target=f"{lhs_expr} == {rhs_expr}",
            mode="identity",
            passed=False,
            elapsed_seconds=round(time.perf_counter() - start, 3),
            findings=[
                SymbolicFinding(
                    lineno=0,
                    kind="IDENTITY_REFUTED",
                    expression=f"({lhs}) - ({rhs})",
                    condition=f"simplified diff = {diff}",
                    detail=ce_text or f"Expressions are not algebraically equal (diff = {diff}).",
                )
            ],
        )
    except Exception as exc:
        return SympyReport(
            target=f"{lhs_expr} == {rhs_expr}",
            mode="identity",
            passed=False,
            elapsed_seconds=round(time.perf_counter() - start, 3),
            findings=[
                SymbolicFinding(
                    lineno=0,
                    kind="PARSE_ERROR",
                    expression=f"{lhs_expr} == {rhs_expr}",
                    condition="",
                    detail=f"{type(exc).__name__}: {exc}",
                )
            ],
        )


def _ast_to_sympy(node: ast.AST, env: dict[str, Any]):
    """Convert a pure numeric/algebraic Python AST expression into a SymPy expression."""
    import sympy as sp

    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return sp.sympify(node.value)
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        return sp.Symbol(node.id, real=True)
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "math":
        if node.attr == "pi":
            return sp.pi
        if node.attr == "e":
            return sp.E
    if isinstance(node, ast.UnaryOp):
        operand = _ast_to_sympy(node.operand, env)
        if operand is None:
            return None
        if isinstance(node.op, ast.USub):
            return -operand
        if isinstance(node.op, ast.UAdd):
            return operand
    if isinstance(node, ast.BinOp):
        left = _ast_to_sympy(node.left, env)
        right = _ast_to_sympy(node.right, env)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            return left / right
        if isinstance(node.op, ast.Pow):
            return left ** right
    if isinstance(node, ast.Call):
        fn_name = None
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "math":
            fn_name = node.func.attr
        if fn_name and len(node.args) == 1:
            arg_expr = _ast_to_sympy(node.args[0], env)
            if arg_expr is None:
                return None
            mapping = {
                "abs": sp.Abs,
                "sqrt": sp.sqrt,
                "sin": sp.sin,
                "cos": sp.cos,
                "tan": sp.tan,
                "exp": sp.exp,
                "log": sp.log,
            }
            if fn_name in mapping:
                return mapping[fn_name](arg_expr)
    return None


def analyze_file_domains(
    file_path: str | Path,
    func_name: str | None = None,
) -> SympyReport:
    """Symbolically inspect a Python file/function for division poles and sqrt/log domain risks."""
    import sympy as sp

    start = time.perf_counter()
    path = Path(file_path)
    src = path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(src, filename=str(path))

    target_funcs: list[ast.FunctionDef] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            if func_name is None or node.name == func_name:
                target_funcs.append(node)

    findings: list[SymbolicFinding] = []

    for fn in target_funcs:
        # Lightweight forward symbolic environment for local assignments
        env: dict[str, Any] = {a.arg: sp.Symbol(a.arg, real=True) for a in fn.args.args}

        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                sym_val = _ast_to_sympy(stmt.value, env)
                if sym_val is not None:
                    env[stmt.targets[0].id] = sym_val

            for sub in ast.walk(stmt):
                # 1. Check Division / FloorDiv denominators for symbolic zeros (poles)
                if isinstance(sub, ast.BinOp) and isinstance(sub.op, (ast.Div, ast.FloorDiv)):
                    denom = _ast_to_sympy(sub.right, env)
                    if denom is not None and denom.free_symbols:
                        # Solve for single-variable poles cleanly
                        syms = sorted(denom.free_symbols, key=lambda s: s.name)
                        if len(syms) == 1:
                            try:
                                zeros = sp.solveset(sp.Eq(denom, 0), syms[0], domain=sp.S.Reals)
                                if zeros is not sp.EmptySet:
                                    findings.append(
                                        SymbolicFinding(
                                            lineno=getattr(sub, "lineno", fn.lineno),
                                            kind="POLE_RISK",
                                            expression=f"{fn.name}: denom = {ast.unparse(sub.right)}",
                                            condition=f"{syms[0]} in {zeros}",
                                            detail=f"Division denominator '{denom}' can be 0 when {syms[0]} in {zeros}",
                                        )
                                    )
                            except Exception:
                                pass
                        else:
                            findings.append(
                                SymbolicFinding(
                                    lineno=getattr(sub, "lineno", fn.lineno),
                                    kind="POLE_RISK",
                                    expression=f"{fn.name}: denom = {ast.unparse(sub.right)}",
                                    condition=f"{denom} == 0",
                                    detail=f"Multi-variable denominator '{denom}' has symbolic zero surface.",
                                )
                            )

                # 2. Check math.sqrt(expr) / math.log(expr) domain positivity
                if isinstance(sub, ast.Call) and len(sub.args) == 1:
                    cname = None
                    if isinstance(sub.func, ast.Attribute) and sub.func.attr in ("sqrt", "log"):
                        cname = sub.func.attr
                    elif isinstance(sub.func, ast.Name) and sub.func.id in ("sqrt", "log"):
                        cname = sub.func.id
                    if cname:
                        arg_sym = _ast_to_sympy(sub.args[0], env)
                        if arg_sym is not None and arg_sym.free_symbols:
                            # Skip trivially non-negative expressions like Abs(x), x**2 + 1
                            if arg_sym.is_nonnegative is True and cname == "sqrt":
                                continue
                            if arg_sym.is_positive is True and cname == "log":
                                continue
                            req_cond = f"{arg_sym} < 0" if cname == "sqrt" else f"{arg_sym} <= 0"
                            findings.append(
                                SymbolicFinding(
                                    lineno=getattr(sub, "lineno", fn.lineno),
                                    kind="SQRT_DOMAIN" if cname == "sqrt" else "LOG_DOMAIN",
                                    expression=f"{fn.name}: {ast.unparse(sub)}",
                                    condition=req_cond,
                                    detail=f"Domain error (ValueError) if {req_cond}.",
                                )
                            )

    return SympyReport(
        target=f"{path.name}" + (f"::{func_name}" if func_name else ""),
        mode="code_domain",
        passed=len(findings) == 0,
        elapsed_seconds=round(time.perf_counter() - start, 3),
        findings=findings,
    )
