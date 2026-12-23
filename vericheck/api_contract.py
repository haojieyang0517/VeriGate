"""#3 OpenAPI & FastAPI/Pydantic API Contract Breaking-Change Gate (`verigate api-contract`).

Compares two versions of an API contract—either OpenAPI 3.x JSON files OR
two Python FastAPI/Flask/Pydantic source files—to catch breaking changes before
Vibe-Coded backend edits crash downstream frontend/mobile clients:
1. ENDPOINT_REMOVED: Existing HTTP method + path deleted.
2. REQUIRED_PARAM_ADDED: New required query/path/body parameter introduced.
3. RESPONSE_FIELD_REMOVED: Existing response schema property removed.
4. FIELD_TYPE_CHANGED: Incompatible parameter or schema field type change.
"""

from __future__ import annotations

import ast
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .web_audit import _extract_route_info


@dataclass
class APIContractFinding:
    severity: str       # HIGH / MEDIUM / INFO
    kind: str           # ENDPOINT_REMOVED / REQUIRED_PARAM_ADDED / RESPONSE_FIELD_REMOVED / FIELD_TYPE_CHANGED
    location: str
    detail: str


@dataclass
class APIContractReport:
    old_target: str
    new_target: str
    mode: str           # "openapi_json" | "python_ast"
    passed: bool
    breaking_changes: int
    findings: list[APIContractFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compare_openapi_dicts(
    old_spec: dict[str, Any],
    new_spec: dict[str, Any],
    old_label: str = "old",
    new_label: str = "new",
) -> APIContractReport:
    """Detect breaking changes between two OpenAPI 3.x specification dicts."""
    start = time.perf_counter()
    findings: list[APIContractFinding] = []

    old_paths = old_spec.get("paths") or {}
    new_paths = new_spec.get("paths") or {}

    for path, old_ops in old_paths.items():
        if path not in new_paths:
            for method in old_ops:
                if method.lower() in {"get", "post", "put", "delete", "patch"}:
                    findings.append(
                        APIContractFinding(
                            severity="HIGH",
                            kind="ENDPOINT_REMOVED",
                            location=f"{method.upper()} {path}",
                            detail=f"Endpoint `{method.upper()} {path}` was removed.",
                        )
                    )
            continue

        new_ops = new_paths[path] or {}
        for method, old_op in old_ops.items():
            if method.lower() not in {"get", "post", "put", "delete", "patch"}:
                continue
            loc = f"{method.upper()} {path}"
            if method not in new_ops:
                findings.append(
                    APIContractFinding(
                        severity="HIGH",
                        kind="ENDPOINT_REMOVED",
                        location=loc,
                        detail=f"HTTP method `{method.upper()}` removed from `{path}`.",
                    )
                )
                continue

            new_op = new_ops[method] or {}

            # 1. Check parameters (newly added required params or type changes)
            old_params = {p.get("name"): p for p in (old_op.get("parameters") or []) if isinstance(p, dict)}
            new_params = {p.get("name"): p for p in (new_op.get("parameters") or []) if isinstance(p, dict)}

            for pname, np in new_params.items():
                if pname not in old_params and np.get("required"):
                    findings.append(
                        APIContractFinding(
                            severity="HIGH",
                            kind="REQUIRED_PARAM_ADDED",
                            location=f"{loc} param:{pname}",
                            detail=f"New required parameter `{pname}` breaks existing callers.",
                        )
                    )
                elif pname in old_params:
                    old_t = (old_params[pname].get("schema") or {}).get("type")
                    new_t = (np.get("schema") or {}).get("type")
                    if old_t and new_t and old_t != new_t:
                        findings.append(
                            APIContractFinding(
                                severity="HIGH",
                                kind="FIELD_TYPE_CHANGED",
                                location=f"{loc} param:{pname}",
                                detail=f"Parameter `{pname}` type changed: `{old_t}` -> `{new_t}`.",
                            )
                        )

            # 2. Check 200/201 JSON response fields
            for code in ("200", "201"):
                old_resp = ((old_op.get("responses") or {}).get(code) or {}).get("content") or {}
                new_resp = ((new_op.get("responses") or {}).get(code) or {}).get("content") or {}
                old_schema = (old_resp.get("application/json") or {}).get("schema") or {}
                new_schema = (new_resp.get("application/json") or {}).get("schema") or {}
                old_props = old_schema.get("properties") or {}
                new_props = new_schema.get("properties") or {}
                for field_name, fdef in old_props.items():
                    if field_name not in new_props:
                        findings.append(
                            APIContractFinding(
                                severity="HIGH",
                                kind="RESPONSE_FIELD_REMOVED",
                                location=f"{loc} response.{code}.{field_name}",
                                detail=f"Response field `{field_name}` was removed from HTTP {code} payload.",
                            )
                        )
                    else:
                        ot = fdef.get("type")
                        nt = (new_props[field_name] or {}).get("type")
                        if ot and nt and ot != nt:
                            findings.append(
                                APIContractFinding(
                                    severity="HIGH",
                                    kind="FIELD_TYPE_CHANGED",
                                    location=f"{loc} response.{code}.{field_name}",
                                    detail=f"Response field `{field_name}` type changed: `{ot}` -> `{nt}`.",
                                )
                            )

    # 3. Check components.schemas (shared DTO models)
    old_schemas = (old_spec.get("components") or {}).get("schemas") or {}
    new_schemas = (new_spec.get("components") or {}).get("schemas") or {}
    for sname, sdef in old_schemas.items():
        if sname not in new_schemas:
            continue
        old_props = sdef.get("properties") or {}
        new_props = (new_schemas[sname] or {}).get("properties") or {}
        old_req = set(sdef.get("required") or [])
        new_req = set((new_schemas[sname] or {}).get("required") or [])
        for r in sorted(new_req - old_req):
            findings.append(
                APIContractFinding(
                    severity="HIGH",
                    kind="REQUIRED_PARAM_ADDED",
                    location=f"schema:{sname}.{r}",
                    detail=f"Schema `{sname}` made `{r}` newly required.",
                )
            )
        for fname, fdef in old_props.items():
            if fname not in new_props:
                findings.append(
                    APIContractFinding(
                        severity="HIGH",
                        kind="RESPONSE_FIELD_REMOVED",
                        location=f"schema:{sname}.{fname}",
                        detail=f"Field `{fname}` removed from schema `{sname}`.",
                    )
                )
            else:
                ot = fdef.get("type")
                nt = (new_props[fname] or {}).get("type")
                if ot and nt and ot != nt:
                    findings.append(
                        APIContractFinding(
                            severity="HIGH",
                            kind="FIELD_TYPE_CHANGED",
                            location=f"schema:{sname}.{fname}",
                            detail=f"Field `{sname}.{fname}` type changed: `{ot}` -> `{nt}`.",
                        )
                    )

    breaking = sum(1 for f in findings if f.severity == "HIGH")
    return APIContractReport(
        old_target=old_label,
        new_target=new_label,
        mode="openapi_json",
        passed=breaking == 0,
        breaking_changes=breaking,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 4),
    )


def _extract_python_api_surface(source: str) -> dict[str, Any]:
    """Extract FastAPI/Flask endpoints + Pydantic BaseModel schemas directly from Python AST."""
    tree = ast.parse(source)
    endpoints: dict[str, dict[str, Any]] = {}
    models: dict[str, dict[str, tuple[str, bool]]] = {}  # model -> {field: (type_str, is_required)}

    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            bases = [ast.unparse(b) for b in node.bases]
            if any("BaseModel" in b or "Schema" in b for b in bases):
                fields: dict[str, tuple[str, bool]] = {}
                for stmt in node.body:
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                        t_str = ast.unparse(stmt.annotation)
                        is_req = stmt.value is None and "Optional" not in t_str and "| None" not in t_str
                        fields[stmt.target.id] = (t_str, is_req)
                models[node.name] = fields

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                info = _extract_route_info(dec)
                if info is not None:
                    route_path, methods = info
                    n_args = len(node.args.args)
                    n_defs = len(node.args.defaults)
                    req_cutoff = n_args - n_defs
                    params: dict[str, tuple[str, bool]] = {}
                    for idx, arg in enumerate(node.args.args):
                        if arg.arg in {"self", "cls", "request", "response"}:
                            continue
                        t_str = ast.unparse(arg.annotation) if arg.annotation else "Any"
                        is_req = idx < req_cutoff and "Optional" not in t_str and "| None" not in t_str
                        params[arg.arg] = (t_str, is_req)
                    for m in methods:
                        endpoints[f"{m.upper()} {route_path}"] = {"func": node.name, "params": params}
                    break

    return {"endpoints": endpoints, "models": models}


def compare_python_api_sources(
    old_source: str,
    new_source: str,
    old_label: str = "old.py",
    new_label: str = "new.py",
) -> APIContractReport:
    """Compare two FastAPI/Flask/Pydantic Python source strings for breaking API changes."""
    start = time.perf_counter()
    old_s = _extract_python_api_surface(old_source)
    new_s = _extract_python_api_surface(new_source)
    findings: list[APIContractFinding] = []

    for ep, old_ep in old_s["endpoints"].items():
        if ep not in new_s["endpoints"]:
            findings.append(
                APIContractFinding(
                    severity="HIGH",
                    kind="ENDPOINT_REMOVED",
                    location=ep,
                    detail=f"Endpoint `{ep}` (handler `{old_ep['func']}`) was removed.",
                )
            )
            continue
        new_ep = new_s["endpoints"][ep]
        old_p = old_ep["params"]
        new_p = new_ep["params"]
        for pname, (ntype, nreq) in new_p.items():
            if pname not in old_p and nreq:
                findings.append(
                    APIContractFinding(
                        severity="HIGH",
                        kind="REQUIRED_PARAM_ADDED",
                        location=f"{ep} param:{pname}",
                        detail=f"New required parameter `{pname}: {ntype}` added to `{ep}`.",
                    )
                )
            elif pname in old_p:
                otype, _ = old_p[pname]
                if otype != "Any" and ntype != "Any" and otype != ntype:
                    findings.append(
                        APIContractFinding(
                            severity="HIGH",
                            kind="FIELD_TYPE_CHANGED",
                            location=f"{ep} param:{pname}",
                            detail=f"Parameter `{pname}` type changed on `{ep}`: `{otype}` -> `{ntype}`.",
                        )
                    )

    for mname, old_fields in old_s["models"].items():
        if mname not in new_s["models"]:
            findings.append(
                APIContractFinding(
                    severity="HIGH",
                    kind="RESPONSE_FIELD_REMOVED",
                    location=f"model:{mname}",
                    detail=f"Pydantic schema `{mname}` was removed.",
                )
            )
            continue
        new_fields = new_s["models"][mname]
        for fname, (otype, _) in old_fields.items():
            if fname not in new_fields:
                findings.append(
                    APIContractFinding(
                        severity="HIGH",
                        kind="RESPONSE_FIELD_REMOVED",
                        location=f"model:{mname}.{fname}",
                        detail=f"Field `{fname}` removed from schema `{mname}`.",
                    )
                )
            else:
                ntype, _ = new_fields[fname]
                if otype != ntype:
                    findings.append(
                        APIContractFinding(
                            severity="HIGH",
                            kind="FIELD_TYPE_CHANGED",
                            location=f"model:{mname}.{fname}",
                            detail=f"Field `{mname}.{fname}` type changed: `{otype}` -> `{ntype}`.",
                        )
                    )
        for fname, (ntype, nreq) in new_fields.items():
            if fname not in old_fields and nreq:
                findings.append(
                    APIContractFinding(
                        severity="HIGH",
                        kind="REQUIRED_PARAM_ADDED",
                        location=f"model:{mname}.{fname}",
                        detail=f"New required field `{fname}: {ntype}` added to schema `{mname}`.",
                    )
                )

    breaking = sum(1 for f in findings if f.severity == "HIGH")
    return APIContractReport(
        old_target=old_label,
        new_target=new_label,
        mode="python_ast",
        passed=breaking == 0,
        breaking_changes=breaking,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 4),
    )


def compare_api_contracts(old_path: str | Path, new_path: str | Path) -> APIContractReport:
    """Compare either two OpenAPI JSON files or two Python FastAPI/Pydantic files."""
    p1 = Path(old_path).resolve()
    p2 = Path(new_path).resolve()
    if p1.suffix.lower() == ".py" and p2.suffix.lower() == ".py":
        return compare_python_api_sources(
            p1.read_text(encoding="utf-8", errors="replace"),
            p2.read_text(encoding="utf-8", errors="replace"),
            old_label=str(p1),
            new_label=str(p2),
        )
    return compare_openapi_dicts(
        json.loads(p1.read_text(encoding="utf-8")),
        json.loads(p2.read_text(encoding="utf-8")),
        old_label=str(p1),
        new_label=str(p2),
    )
