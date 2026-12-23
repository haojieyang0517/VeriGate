"""#4 Web/SaaS Business & Security Invariant Audit (`verigate web-audit`).

Strictly read-only AST auditor targeting the #1 production failure modes of
Vibe-Coded Python web backends (FastAPI / Flask / Django / Starlette):
1. UNAUTHENTICATED_WRITE_ENDPOINT: POST/PUT/DELETE/PATCH routes lacking auth guards.
2. POTENTIAL_IDOR: Path-param object lookups/mutations (`{order_id}`, `<int:id>`)
   that never scope queries by `current_user` / `user_id` / `owner_id` / `tenant_id`.
3. OPEN_CORS_WILDCARD: `allow_origins=['*']` combined with `allow_credentials=True`.
4. DEBUG_MODE_ENABLED: `debug=True` left enabled in web app bootstrap.
5. UNCHECKED_NEGATIVE_AMOUNT: Write endpoints handling `amount`/`price`/`qty`/`balance`
   without any positive/non-negative guard.
"""

from __future__ import annotations

import ast
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .scanner import _iter_python_files

WRITE_HTTP_METHODS = {"post", "put", "delete", "patch"}
AUTH_MARKERS = (
    "login_required",
    "jwt_required",
    "auth_required",
    "permission_required",
    "requires_auth",
    "require_role",
    "admin_required",
    "get_current_user",
    "current_user",
    "verify_token",
    "oauth2",
    "httpbearer",
    "api_key",
    "check_auth",
)
OWNER_SCOPE_MARKERS = (
    "current_user",
    "user_id",
    "owner_id",
    "tenant_id",
    "org_id",
    "account_id",
    "request.user",
    "g.user",
)
MONEY_PARAM_NAMES = {"amount", "price", "qty", "quantity", "balance", "stock", "refund", "fee", "total"}
PUBLIC_PATH_HINTS = ("/login", "/signin", "/register", "/signup", "/health", "/ping", "/webhook", "/token")


@dataclass
class WebAuditFinding:
    severity: str       # HIGH / MEDIUM / LOW
    kind: str
    file: str
    line: int
    endpoint: str
    detail: str


@dataclass
class WebAuditReport:
    target_path: str
    files_scanned: int
    endpoints_inspected: int
    passed: bool
    findings: list[WebAuditFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_route_info(decorator: ast.AST) -> tuple[str, set[str]] | None:
    """Detect FastAPI/Flask/Blueprint route decorators and return (route_path, http_methods)."""
    if not isinstance(decorator, ast.Call):
        return None
    func = decorator.func
    if not isinstance(func, ast.Attribute):
        return None

    attr = func.attr.lower()
    route_path = ""
    if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str):
        route_path = decorator.args[0].value

    if attr in {"get", "post", "put", "delete", "patch"}:
        return route_path, {attr}

    if attr == "route":
        methods: set[str] = {"get"}
        for kw in decorator.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                methods = {
                    elt.value.lower()
                    for elt in kw.value.elts
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                }
        return route_path, methods

    return None


def _has_auth_guard(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        if any(m in ast.unparse(dec).lower() for m in AUTH_MARKERS):
            return True
    for arg in node.args.args:
        if any(m in arg.arg.lower() for m in AUTH_MARKERS):
            return True
        if arg.annotation and any(m in ast.unparse(arg.annotation).lower() for m in AUTH_MARKERS):
            return True
    for default in node.args.defaults:
        if any(m in ast.unparse(default).lower() for m in AUTH_MARKERS):
            return True
    return False


def _has_non_negative_check(node: ast.AST, var_names: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Compare):
            txt = ast.unparse(sub)
            if any(v in txt for v in var_names) and any(op in txt for op in (">", "<", ">=", "<=")):
                return True
    return False


def scan_web_invariants(target_path: str | Path) -> WebAuditReport:
    """Strictly read-only scan for Vibe-Coded web/API security & business invariant flaws."""
    start = time.perf_counter()
    target = Path(target_path).resolve()
    py_files = [target] if target.is_file() else _iter_python_files(target)

    findings: list[WebAuditFinding] = []
    endpoints = 0

    for fp in py_files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src)
        except Exception:
            continue

        rel = str(fp)

        # Global config checks: CORS wildcard + credentials, debug=True
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                call_name = ast.unparse(node.func)
                if "add_middleware" in call_name or "CORS" in call_name:
                    kw_map = {kw.arg: ast.unparse(kw.value) for kw in node.keywords if kw.arg}
                    origins = kw_map.get("allow_origins", "") or kw_map.get("origins", "")
                    creds = kw_map.get("allow_credentials", "") or kw_map.get("supports_credentials", "")
                    if "*" in origins and "True" in creds:
                        findings.append(
                            WebAuditFinding(
                                severity="HIGH",
                                kind="OPEN_CORS_WILDCARD",
                                file=rel,
                                line=node.lineno,
                                endpoint="<middleware>",
                                detail="Wildcard CORS (`*`) combined with `allow_credentials=True` exposes authenticated APIs.",
                            )
                        )
                for kw in node.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        if any(k in call_name.lower() for k in ("run", "flask", "fastapi", "uvicorn", "starlette")):
                            findings.append(
                                WebAuditFinding(
                                    severity="MEDIUM",
                                    kind="DEBUG_MODE_ENABLED",
                                    file=rel,
                                    line=node.lineno,
                                    endpoint=call_name,
                                    detail="Web server launched with `debug=True` (exposes interactive debugger/stack traces).",
                                )
                            )

        # Route endpoint checks
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            route_info: tuple[str, set[str]] | None = None
            for dec in node.decorator_list:
                info = _extract_route_info(dec)
                if info is not None:
                    route_info = info
                    break
            if route_info is None:
                continue

            endpoints += 1
            route_path, methods = route_info
            is_write = bool(methods & WRITE_HTTP_METHODS)
            is_public = any(h in route_path.lower() for h in PUBLIC_PATH_HINTS)
            has_auth = _has_auth_guard(node)
            body_text = ast.unparse(node).lower()

            # 1. Unauthenticated write endpoint
            if is_write and not is_public and not has_auth:
                findings.append(
                    WebAuditFinding(
                        severity="HIGH",
                        kind="UNAUTHENTICATED_WRITE_ENDPOINT",
                        file=rel,
                        line=node.lineno,
                        endpoint=f"{','.join(sorted(m.upper() for m in methods))} {route_path or node.name}",
                        detail=(
                            f"Write endpoint `{node.name}` has no recognizable auth decorator or "
                            "Depends(current_user) guard."
                        ),
                    )
                )

            # 2. Potential IDOR on parameterized object endpoints
            path_ids = re.findall(r"\{([^}]*id[^}]*)\}|<(?:int:)?([^>]*id[^>]*)>", route_path, re.IGNORECASE)
            has_id_param = bool(path_ids) or any(a.arg.lower().endswith("_id") or a.arg.lower() == "id" for a in node.args.args)
            if has_id_param and not is_public:
                has_owner_scope = any(m in body_text for m in OWNER_SCOPE_MARKERS)
                if not has_owner_scope:
                    findings.append(
                        WebAuditFinding(
                            severity="HIGH",
                            kind="POTENTIAL_IDOR",
                            file=rel,
                            line=node.lineno,
                            endpoint=f"{','.join(sorted(m.upper() for m in methods))} {route_path or node.name}",
                            detail=(
                                f"Endpoint `{node.name}` accesses object by ID without referencing "
                                "current_user/owner_id/tenant_id (potential IDOR horizontal privilege escalation)."
                            ),
                        )
                    )

            # 3. Unchecked negative amount/price/qty in write endpoints
            if is_write:
                arg_names = {a.arg.lower() for a in node.args.args}
                money_args = arg_names & MONEY_PARAM_NAMES
                if money_args and not _has_non_negative_check(node, money_args):
                    findings.append(
                        WebAuditFinding(
                            severity="MEDIUM",
                            kind="UNCHECKED_NEGATIVE_AMOUNT",
                            file=rel,
                            line=node.lineno,
                            endpoint=f"{','.join(sorted(m.upper() for m in methods))} {route_path or node.name}",
                            detail=(
                                f"Write endpoint `{node.name}` accepts financial/inventory parameter(s) "
                                f"{sorted(money_args)} without visible non-negative/bound checks."
                            ),
                        )
                    )

    high_count = sum(1 for f in findings if f.severity == "HIGH")
    return WebAuditReport(
        target_path=str(target),
        files_scanned=len(py_files),
        endpoints_inspected=endpoints,
        passed=high_count == 0,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
