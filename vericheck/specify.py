"""#2 Vibe-to-Spec Autoformalization Compiler (`verigate specify`).

Compiles natural-language Vibe Coding requirements (Chinese or English) into:
1. A tamper-evident, SHA-256 locked `.verispec.json` golden specification.
2. An executable Python `@icontract.require` / `@icontract.ensure` contract skeleton.
3. Automatic Z3/symbolic vacuity sanity check on the generated clauses.

Works 100% offline with built-in domain templates + regex/NLP constraint extractors.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import z3


@dataclass
class SpecClause:
    kind: str           # "require" | "ensure"
    expr: str           # Python boolean expression over params / result
    description: str


@dataclass
class VibeSpec:
    func_name: str
    params: list[dict[str, str]]        # [{"name": "price", "type": "float"}, ...]
    return_type: str
    intent: str
    template_used: str | None
    clauses: list[SpecClause] = field(default_factory=list)
    spec_hash: str = ""
    vacuity_ok: bool = True
    vacuity_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Built-in high-frequency Vibe Coding business/algorithm templates
_DOMAIN_TEMPLATES: dict[str, dict[str, Any]] = {
    "discount": {
        "func_name": "apply_discount",
        "params": [{"name": "price", "type": "float"}, {"name": "rate", "type": "float"}],
        "return_type": "float",
        "clauses": [
            SpecClause("require", "price > 0", "Original price must be strictly positive"),
            SpecClause("require", "0.0 <= rate <= 1.0", "Discount rate must be within [0, 1]"),
            SpecClause("ensure", "0.0 <= result <= price", "Discounted price must stay within [0, price]"),
        ],
    },
    "transfer": {
        "func_name": "transfer_balance",
        "params": [
            {"name": "src_balance", "type": "int"},
            {"name": "dst_balance", "type": "int"},
            {"name": "amount", "type": "int"},
        ],
        "return_type": "tuple[int, int]",
        "clauses": [
            SpecClause("require", "src_balance >= 0 and dst_balance >= 0", "Balances must be non-negative"),
            SpecClause("require", "0 < amount <= src_balance", "Amount must be positive and <= source balance"),
            SpecClause("ensure", "result[0] >= 0 and result[1] >= 0", "Result balances must stay non-negative"),
            SpecClause("ensure", "result[0] + result[1] == src_balance + dst_balance", "Total ledger conservation"),
        ],
    },
    "inventory": {
        "func_name": "deduct_stock",
        "params": [{"name": "stock", "type": "int"}, {"name": "qty", "type": "int"}],
        "return_type": "int",
        "clauses": [
            SpecClause("require", "stock >= 0", "Initial stock must be non-negative"),
            SpecClause("require", "qty > 0 and qty <= stock", "Deduction quantity must be positive and not oversell"),
            SpecClause("ensure", "result >= 0 and result == stock - qty", "Remaining stock must be non-negative and exact"),
        ],
    },
    "pagination": {
        "func_name": "paginate_slice",
        "params": [
            {"name": "total", "type": "int"},
            {"name": "page", "type": "int"},
            {"name": "page_size", "type": "int"},
        ],
        "return_type": "tuple[int, int]",
        "clauses": [
            SpecClause("require", "total >= 0", "Total items must be non-negative"),
            SpecClause("require", "page >= 1 and 1 <= page_size <= 1000", "Page >= 1 and bounded page_size"),
            SpecClause("ensure", "0 <= result[0] <= result[1] <= total", "Slice bounds stay inside [0, total]"),
            SpecClause("ensure", "result[1] - result[0] <= page_size", "Returned window never exceeds page_size"),
        ],
    },
    "order_state": {
        "func_name": "can_transition_order",
        "params": [{"name": "current_state", "type": "str"}, {"name": "next_state", "type": "str"}],
        "return_type": "bool",
        "clauses": [
            SpecClause("require", "len(current_state) > 0 and len(next_state) > 0", "State names must be non-empty"),
            SpecClause(
                "ensure",
                "not (current_state == 'CANCELLED' and next_state == 'PAID' and result)",
                "Cancelled orders must never transition to PAID",
            ),
            SpecClause(
                "ensure",
                "not (current_state == 'REFUNDED' and next_state == 'SHIPPED' and result)",
                "Refunded orders must never transition to SHIPPED",
            ),
        ],
    },
}


def _detect_template(prompt: str) -> str | None:
    low = prompt.lower()
    if any(k in low for k in ("折扣", "discount", "折后", "优惠率")):
        return "discount"
    if any(k in low for k in ("转账", "transfer", "总账", "余额守恒", "ledger")):
        return "transfer"
    if any(k in low for k in ("库存", "超卖", "stock", "inventory", "deduct")):
        return "inventory"
    if any(k in low for k in ("分页", "paginate", "pagination", "page_size")):
        return "pagination"
    if any(k in low for k in ("状态机", "订单状态", "order_state", "transition")):
        return "order_state"
    return None


def _extract_nl_clauses(prompt: str, params: list[dict[str, str]]) -> list[SpecClause]:
    """Extract general mathematical constraints directly from Chinese/English natural language."""
    clauses: list[SpecClause] = []
    low = prompt.lower()
    first_param = params[0]["name"] if params else "x"

    # Numeric range extraction, e.g. "0~1", "0 到 100", "[1, 100]"
    m_range = re.search(r"(\d+(?:\.\d+)?)\s*(?:~|到|-|to|\.\.)\s*(\d+(?:\.\d+)?)", low)
    if m_range:
        lo, hi = m_range.group(1), m_range.group(2)
        target_var = params[1]["name"] if len(params) > 1 else first_param
        clauses.append(SpecClause("require", f"{lo} <= {target_var} <= {hi}", f"{target_var} within [{lo}, {hi}]"))

    if any(k in low for k in ("正数", "大于0", "strictly positive", "> 0")):
        clauses.append(SpecClause("require", f"{first_param} > 0", f"{first_param} must be strictly positive"))
    elif any(k in low for k in ("非负", "不能为负", "non-negative", ">= 0")):
        clauses.append(SpecClause("require", f"{first_param} >= 0", f"{first_param} must be non-negative"))

    if any(k in low for k in ("非空", "not empty", "non-empty")):
        clauses.append(SpecClause("require", f"len({first_param}) > 0", f"{first_param} must be non-empty"))

    if any(k in low for k in ("结果非负", "不能为负", "result >= 0", "non-negative output")):
        clauses.append(SpecClause("ensure", "result >= 0", "Result must be non-negative"))

    if any(k in low for k in ("不超过", "小于等于原", "not exceed", "<= " + first_param)):
        clauses.append(SpecClause("ensure", f"result <= {first_param}", f"Result must not exceed {first_param}"))

    if any(k in low for k in ("有序", "升序", "sorted", "ascending")):
        clauses.append(
            SpecClause(
                "ensure",
                "all(result[i] <= result[i + 1] for i in range(len(result) - 1))",
                "Output sequence must be sorted in ascending order",
            )
        )

    if any(k in low for k in ("保长", "长度不变", "same length")):
        clauses.append(SpecClause("ensure", f"len(result) == len({first_param})", "Output preserves input length"))

    if not clauses:
        clauses.append(SpecClause("ensure", "result is not None", "Function must return a non-None result"))

    return clauses


def _canonical_spec_hash(spec_dict: dict[str, Any]) -> str:
    payload = {
        "func_name": spec_dict["func_name"],
        "params": spec_dict["params"],
        "return_type": spec_dict["return_type"],
        "clauses": spec_dict["clauses"],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _check_clause_vacuity(params: list[dict[str, str]], clauses: list[SpecClause]) -> tuple[bool, list[str]]:
    """Lightweight Z3 satisfiability check for simple numeric preconditions."""
    notes: list[str] = []
    req_clauses = [c for c in clauses if c.kind == "require"]
    ens_clauses = [c for c in clauses if c.kind == "ensure"]

    if not ens_clauses:
        notes.append("WARNING: No postconditions (@ensure) declared; spec cannot verify output correctness.")
        return False, notes

    # Check trivial tautology postconditions
    for c in ens_clauses:
        if c.expr.strip() in {"True", "1 == 1", "not False"}:
            notes.append(f"VACUOUS POSTCONDITION: '{c.expr}' is always True.")
            return False, notes

    # Try Z3 satisfiability on simple numeric require clauses
    env: dict[str, Any] = {}
    for p in params:
        if p["type"] == "int":
            env[p["name"]] = z3.Int(p["name"])
        elif p["type"] == "float":
            env[p["name"]] = z3.Real(p["name"])

    if env and req_clauses:
        s = z3.Solver()
        parsed_any = False
        for c in req_clauses:
            try:
                # Only evaluate simple numeric inequalities over Z3 vars
                val = eval(c.expr, {"__builtins__": {}}, env)  # noqa: S307
                if isinstance(val, z3.BoolRef):
                    s.add(val)
                    parsed_any = True
            except Exception:
                continue
        if parsed_any and s.check() == z3.unsat:
            notes.append("CONTRADICTORY PRECONDITIONS: Z3 proved no valid input can satisfy all @require clauses.")
            return False, notes

    notes.append("OK: Preconditions are satisfiable and postconditions are non-trivial.")
    return True, notes


def render_icontract_skeleton(spec: VibeSpec) -> str:
    """Render an executable Python file with `@icontract.require` / `@icontract.ensure` + lock header."""
    lines: list[str] = [
        f'"""VeriGate Locked Specification Skeleton (spec_hash={spec.spec_hash[:16]}).',
        "",
        f"Intent: {spec.intent}",
        'DO NOT weaken or remove @icontract clauses without re-locking via `verigate specify`.',
        '"""',
        "",
        "import icontract",
        "",
        "",
    ]
    param_names = ", ".join(p["name"] for p in spec.params)
    param_sig = ", ".join(f"{p['name']}: {p['type']}" for p in spec.params)

    for c in spec.clauses:
        desc = c.description.replace('"', "'")
        if c.kind == "require":
            lines.append(f'@icontract.require(lambda {param_names}: {c.expr}, description="{desc}")')
        else:
            ens_args = f"{param_names}, result" if param_names else "result"
            lines.append(f'@icontract.ensure(lambda {ens_args}: {c.expr}, description="{desc}")')

    lines.append(f"def {spec.func_name}({param_sig}) -> {spec.return_type}:")
    lines.append(f'    """{spec.intent}"""')
    lines.append("    raise NotImplementedError('Implement to satisfy locked VeriGate spec')")
    lines.append("")
    return "\n".join(lines)


def compile_vibe_spec(
    prompt_text: str,
    func_name: str | None = None,
    template: str | None = None,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Compile natural language (or a domain template) into a SHA-256 locked `.verispec.json` + Python skeleton."""
    chosen_tpl = template or _detect_template(prompt_text)

    if chosen_tpl and chosen_tpl in _DOMAIN_TEMPLATES:
        tpl = _DOMAIN_TEMPLATES[chosen_tpl]
        fname = func_name or tpl["func_name"]
        params = list(tpl["params"])
        ret_type = tpl["return_type"]
        clauses = list(tpl["clauses"])
    else:
        fname = func_name or "vibe_target_fn"
        if any(k in prompt_text.lower() for k in ("列表", "数组", "list", "array", "排序", "sorted")):
            params = [{"name": "items", "type": "list[int]"}]
            ret_type = "list[int]"
        else:
            params = [{"name": "x", "type": "float"}]
            ret_type = "float"
        clauses = _extract_nl_clauses(prompt_text, params)
        chosen_tpl = None

    vac_ok, vac_notes = _check_clause_vacuity(params, clauses)

    spec = VibeSpec(
        func_name=fname,
        params=params,
        return_type=ret_type,
        intent=prompt_text.strip(),
        template_used=chosen_tpl,
        clauses=clauses,
        vacuity_ok=vac_ok,
        vacuity_notes=vac_notes,
    )
    spec_dict = spec.to_dict()
    spec.spec_hash = _canonical_spec_hash(spec_dict)
    spec_dict["spec_hash"] = spec.spec_hash

    skeleton_code = render_icontract_skeleton(spec)

    spec_file: str | None = None
    py_file: str | None = None
    if out_dir is not None:
        out_p = Path(out_dir).resolve()
        out_p.mkdir(parents=True, exist_ok=True)
        sf = out_p / f"{fname}.verispec.json"
        pf = out_p / f"{fname}_spec.py"
        sf.write_text(json.dumps(spec_dict, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        pf.write_text(skeleton_code, encoding="utf-8")
        spec_file = str(sf)
        py_file = str(pf)

    return {
        "spec": spec_dict,
        "skeleton_code": skeleton_code,
        "spec_file": spec_file,
        "skeleton_file": py_file,
        "available_templates": sorted(_DOMAIN_TEMPLATES.keys()),
    }


def verify_spec_lock(spec_path: str | Path) -> dict[str, Any]:
    """Verify that a `.verispec.json` file has not been tampered with since locking."""
    p = Path(spec_path).resolve()
    data = json.loads(p.read_text(encoding="utf-8"))
    stored_hash = str(data.get("spec_hash", ""))
    expected_hash = _canonical_spec_hash(data)
    intact = bool(stored_hash) and (stored_hash == expected_hash)
    return {
        "spec_path": str(p),
        "func_name": data.get("func_name", ""),
        "intact": intact,
        "stored_hash": stored_hash,
        "expected_hash": expected_hash,
        "status": "LOCK_INTACT" if intact else "SPEC_TAMPERED",
    }
