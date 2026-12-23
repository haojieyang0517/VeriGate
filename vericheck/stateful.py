"""#2 Stateful Model Checking (`vericheck stateful`).

Uses Hypothesis `RuleBasedStateMachine` to generate multi-step method-call sequences
on a Python class and verify class invariants at every transition—shrinking any
invariant violation down to the minimal reproducing call sequence.
"""

from __future__ import annotations

import importlib.util
import inspect
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, get_type_hints

from .equiv import _strategy_for_type


@dataclass
class StatefulReport:
    file_path: str
    class_name: str
    invariant_expr: str | None
    passed: bool
    methods_modeled: list[str] = field(default_factory=list)
    minimal_sequence: list[str] = field(default_factory=list)
    failure_detail: str = ""
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _type_obj_to_str(tp: Any) -> str:
    if tp is int:
        return "int"
    if tp is float:
        return "float"
    if tp is bool:
        return "bool"
    if tp is str:
        return "str"
    if tp is bytes:
        return "bytes"
    return getattr(tp, "__name__", str(tp))


def run_stateful_check(
    file_path: str | Path,
    class_name: str,
    invariant_expr: str | None = None,
    max_examples: int = 80,
    stateful_step_count: int = 15,
) -> StatefulReport:
    """Dynamically build a RuleBasedStateMachine for `class_name` and model-check it."""
    from hypothesis import HealthCheck, Verbosity, settings
    from hypothesis.stateful import RuleBasedStateMachine, invariant, rule, run_state_machine_as_test

    start = time.perf_counter()
    path = Path(file_path)
    mod_spec = importlib.util.spec_from_file_location("_vericheck_stateful_mod", str(path.resolve()))
    if mod_spec is None or mod_spec.loader is None:
        raise ImportError(f"Cannot load {path}")
    mod = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(mod)
    target_cls = getattr(mod, class_name)

    # Discover public methods to turn into state machine rules
    methods_info: list[tuple[str, dict[str, Any]]] = []
    for name, member in inspect.getmembers(target_cls, predicate=inspect.isfunction):
        if name.startswith("_"):
            continue
        sig = inspect.signature(member)
        try:
            hints = get_type_hints(member)
        except Exception:
            hints = {}
        arg_strats: dict[str, Any] = {}
        for pname, param in sig.parameters.items():
            if pname == "self":
                continue
            t_str = _type_obj_to_str(hints.get(pname, int))
            arg_strats[pname] = _strategy_for_type(t_str)
        methods_info.append((name, arg_strats))

    recorded_failure: list[tuple[list[str], str]] = []

    class DynamicStateMachine(RuleBasedStateMachine):
        def __init__(self) -> None:
            super().__init__()
            self.obj = target_cls()
            self.trace: list[str] = [f"obj = {class_name}()"]

    def _make_rule(m_name: str, m_strats: dict[str, Any]):
        def _step(self: DynamicStateMachine, **kwargs: Any) -> None:
            arg_str = ", ".join(f"{k}={v!r}" for k, v in kwargs.items())
            self.trace.append(f"obj.{m_name}({arg_str})")
            try:
                getattr(self.obj, m_name)(**kwargs)
            except ValueError:
                pass  # Explicit ValueError is valid domain rejection
            except Exception as exc:
                recorded_failure.clear()
                recorded_failure.append((list(self.trace), f"Unhandled {type(exc).__name__}: {exc}"))
                raise

        _step.__name__ = f"step_{m_name}"
        return rule(**m_strats)(_step)

    for m_name, m_strats in methods_info:
        setattr(DynamicStateMachine, f"step_{m_name}", _make_rule(m_name, m_strats))

    if invariant_expr:
        compiled = compile(invariant_expr, "<invariant>", "eval")

        @invariant()
        def _check_inv(self: DynamicStateMachine) -> None:
            ok = bool(eval(compiled, {"__builtins__": {"len": len, "abs": abs, "all": all, "any": any}}, {"self": self.obj}))
            if not ok:
                msg = f"Class invariant violated: `{invariant_expr}`"
                recorded_failure.clear()
                recorded_failure.append((list(self.trace), msg))
                raise AssertionError(msg)

        setattr(DynamicStateMachine, "check_class_invariant", _check_inv)

    cfg = settings(
        max_examples=max_examples,
        stateful_step_count=stateful_step_count,
        deadline=500,
        database=None,
        verbosity=Verbosity.quiet,
        suppress_health_check=list(HealthCheck),
    )

    try:
        run_state_machine_as_test(DynamicStateMachine, settings=cfg)
        return StatefulReport(
            file_path=str(path),
            class_name=class_name,
            invariant_expr=invariant_expr,
            passed=True,
            methods_modeled=[m for m, _ in methods_info],
            failure_detail=f"Class invariant held across {max_examples} multi-step state sequences.",
            elapsed_seconds=round(time.perf_counter() - start, 3),
        )
    except Exception as exc:
        seq, detail = recorded_failure[0] if recorded_failure else ([], str(exc))
        return StatefulReport(
            file_path=str(path),
            class_name=class_name,
            invariant_expr=invariant_expr,
            passed=False,
            methods_modeled=[m for m, _ in methods_info],
            minimal_sequence=seq,
            failure_detail=detail,
            elapsed_seconds=round(time.perf_counter() - start, 3),
        )
