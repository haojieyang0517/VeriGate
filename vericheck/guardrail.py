"""#1 AI Agent Runtime Z3 Formal Guardrail (`verigate.guardrail` / PreFlight style).

Uses Microsoft Z3 SMT solver to:
1. Audit declarative safety policies BEFORE deployment (detects contradictions & bypass loopholes).
2. Enforce millisecond-level mathematical guardrails on every AI Agent tool call at runtime.
3. Optionally emit tamper-evident HMAC-SHA256 decision receipts for every ALLOWED/BLOCKED action.
"""

from __future__ import annotations

import functools
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import z3

from .attestation import create_attestation


class PolicyViolationError(PermissionError):
    """Raised when an AI Agent action is blocked by a Z3 formal policy guardrail."""


@dataclass(frozen=True)
class PolicyRule:
    name: str
    expr: str           # Safe boolean expression over declared variables, e.g. "amount <= 10000 or second_confirm"
    description: str = ""
    tool: str | None = None  # If set, rule applies only when tool == this name


@dataclass
class PolicyAuditResult:
    consistent: bool
    safety_verified: bool
    loopholes: list[dict[str, Any]] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GuardDecision:
    tool: str
    allowed: bool
    verdict: str        # ALLOWED / BLOCKED
    violated_rules: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    receipt: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _eval_z3_expr(expr_str: str, env: dict[str, Any]) -> Any:
    """Safely evaluate a declarative constraint expression into a Z3 BoolRef."""
    # Translate Python boolean operators `and`/`or`/`not` cleanly via AST to Z3 And/Or/Not
    import ast

    tree = ast.parse(expr_str, mode="eval")

    def _conv(node: ast.AST) -> Any:
        if isinstance(node, ast.Expression):
            return _conv(node.body)
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            if node.id not in env:
                raise KeyError(f"Unknown policy variable '{node.id}'")
            return env[node.id]
        if isinstance(node, ast.BoolOp):
            vals = [_conv(v) for v in node.values]
            if isinstance(node.op, ast.And):
                return z3.And(*vals)
            if isinstance(node.op, ast.Or):
                return z3.Or(*vals)
        if isinstance(node, ast.UnaryOp):
            operand = _conv(node.operand)
            if isinstance(node.op, ast.Not):
                return z3.Not(operand)
            if isinstance(node.op, ast.USub):
                return -operand
        if isinstance(node, ast.BinOp):
            l, r = _conv(node.left), _conv(node.right)
            if isinstance(node.op, ast.Add):
                return l + r
            if isinstance(node.op, ast.Sub):
                return l - r
            if isinstance(node.op, ast.Mult):
                return l * r
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            l = _conv(node.left)
            r = _conv(node.comparators[0])
            op = node.ops[0]
            if isinstance(op, ast.Eq):
                return l == r
            if isinstance(op, ast.NotEq):
                return l != r
            if isinstance(op, ast.Lt):
                return l < r
            if isinstance(op, ast.LtE):
                return l <= r
            if isinstance(op, ast.Gt):
                return l > r
            if isinstance(op, ast.GtE):
                return l >= r
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fname = node.func.id
            args = [_conv(a) for a in node.args]
            if fname == "contains" and len(args) == 2:
                return z3.Contains(args[0], z3.StringVal(str(args[1])) if isinstance(args[1], str) else args[1])
            if fname == "implies" and len(args) == 2:
                return z3.Implies(args[0], args[1])
        raise ValueError(f"Unsupported policy expression syntax: {ast.unparse(node)}")

    return _conv(tree)


class FormalPolicyGuard:
    """Z3-backed formal policy engine for AI Agent tool-call verification & policy auditing."""

    def __init__(
        self,
        variables: dict[str, str],
        rules: list[PolicyRule] | None = None,
        safety_assertions: list[PolicyRule] | None = None,
        signing_key: str | None = None,
    ) -> None:
        # variables maps name -> "int" | "bool" | "str"
        self.variables = dict(variables)
        self.rules: list[PolicyRule] = list(rules or [])
        self.safety_assertions: list[PolicyRule] = list(safety_assertions or [])
        self.signing_key = signing_key

    def _make_z3_vars(self) -> dict[str, Any]:
        env: dict[str, Any] = {}
        for name, tp in self.variables.items():
            if tp == "int":
                env[name] = z3.Int(name)
            elif tp == "bool":
                env[name] = z3.Bool(name)
            elif tp == "str":
                env[name] = z3.String(name)
            else:
                raise ValueError(f"Unsupported policy variable type '{tp}' for '{name}'")
        return env

    @classmethod
    def from_json_file(cls, path: str | Path, signing_key: str | None = None) -> "FormalPolicyGuard":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        rules = [PolicyRule(**r) for r in data.get("rules", [])]
        assertions = [PolicyRule(**a) for a in data.get("safety_assertions", [])]
        return cls(
            variables=data.get("variables", {}),
            rules=rules,
            safety_assertions=assertions,
            signing_key=signing_key,
        )

    def audit_policy(self) -> PolicyAuditResult:
        """Audit the policy itself with Z3: check satisfiability and hunt for safety bypass loopholes."""
        start = time.perf_counter()
        env = self._make_z3_vars()

        # 1. Consistency check: global rules and every per-tool rule set must be satisfiable
        s_con = z3.Solver()
        for r in self.rules:
            if r.tool is None:
                s_con.add(_eval_z3_expr(r.expr, env))
        consistent = s_con.check() == z3.sat

        if consistent:
            tool_names = sorted({r.tool for r in self.rules if r.tool is not None})
            for tname in tool_names:
                s_tool = z3.Solver()
                for r in self.rules:
                    if r.tool is None or r.tool == tname:
                        s_tool.add(_eval_z3_expr(r.expr, env))
                if s_tool.check() != z3.sat:
                    consistent = False
                    break

        # 2. Loophole check: for each safety assertion A, can the policy allow NOT(A)?
        loopholes: list[dict[str, Any]] = []
        for assertion in self.safety_assertions:
            s = z3.Solver()
            for r in self.rules:
                if r.tool is None or r.tool == assertion.tool:
                    s.add(_eval_z3_expr(r.expr, env))
            s.add(z3.Not(_eval_z3_expr(assertion.expr, env)))
            if s.check() == z3.sat:
                model = s.model()
                cex = {str(d.name()): str(model[d]) for d in model.decls()}
                loopholes.append(
                    {
                        "assertion": assertion.name,
                        "expr": assertion.expr,
                        "description": assertion.description,
                        "bypass_counterexample": cex,
                    }
                )

        return PolicyAuditResult(
            consistent=consistent,
            safety_verified=consistent and len(loopholes) == 0,
            loopholes=loopholes,
            elapsed_seconds=round(time.perf_counter() - start, 4),
        )

    def check_action(
        self,
        tool: str,
        arguments: dict[str, Any],
        emit_receipt: bool = False,
    ) -> GuardDecision:
        """Millisecond Z3 decision for a concrete AI Agent tool call."""
        t0 = time.perf_counter()
        env = self._make_z3_vars()
        violated: list[str] = []

        for rule in self.rules:
            if rule.tool is not None and rule.tool != tool:
                continue
            s = z3.Solver()
            for name, tp in self.variables.items():
                if name in arguments:
                    val = arguments[name]
                    if tp == "int":
                        s.add(env[name] == int(val))
                    elif tp == "bool":
                        s.add(env[name] == bool(val))
                    elif tp == "str":
                        s.add(env[name] == z3.StringVal(str(val)))
            s.add(_eval_z3_expr(rule.expr, env))
            if s.check() != z3.sat:
                violated.append(f"{rule.name}: {rule.description or rule.expr}")

        allowed = len(violated) == 0
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        receipt = None
        if emit_receipt:
            receipt = create_attestation(
                subject_paths=[],
                predicate={
                    "kind": "agent_guardrail_decision",
                    "tool": tool,
                    "arguments": arguments,
                    "verdict": "ALLOWED" if allowed else "BLOCKED",
                    "violatedRules": violated,
                },
                signing_key=self.signing_key,
            )

        return GuardDecision(
            tool=tool,
            allowed=allowed,
            verdict="ALLOWED" if allowed else "BLOCKED",
            violated_rules=violated,
            elapsed_ms=elapsed_ms,
            receipt=receipt,
        )

    def protect(self, tool_name: str, emit_receipt: bool = False) -> Callable:
        """Decorator enforcing Z3 formal policy before executing any Python tool function."""

        def _decorator(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def _wrapped(*args: Any, **kwargs: Any) -> Any:
                import inspect

                bound = inspect.signature(fn).bind(*args, **kwargs)
                bound.apply_defaults()
                decision = self.check_action(tool_name, dict(bound.arguments), emit_receipt=emit_receipt)
                if not decision.allowed:
                    raise PolicyViolationError(
                        f"[VeriGate Guardrail BLOCKED] tool='{tool_name}' violated: {decision.violated_rules}"
                    )
                return fn(*args, **kwargs)

            return _wrapped

        return _decorator
