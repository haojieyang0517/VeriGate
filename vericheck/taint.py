"""#4 Lightweight Read-Only AST Taint Analysis (`vericheck taint`, inspired by Meta Pysa).

Traces untrusted data flow from Sources (external params, request/input/argv/environ)
through local variable assignments & string formatting to dangerous Sinks
(eval/exec/os.system/subprocess/open/SQL execute/pickle.loads), while respecting common sanitizers.
"""

from __future__ import annotations

import ast
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .scanner import _iter_python_files

TAINTED_PARAM_HINTS = {
    "filename", "filepath", "path", "file", "cmd", "command", "query", "sql",
    "url", "uri", "req", "request", "payload", "raw", "raw_text", "user_input",
    "data", "body", "params", "args", "name", "sn", "mac", "expr",
}

SANITIZER_CALLS = {
    "basename", "quote", "escape", "int", "float", "bool", "fullmatch",
    "secure_filename", "abspath", "realpath",
}

DANGEROUS_SINKS: dict[str, tuple[str, str]] = {
    "eval": ("HIGH", "Code Injection via eval()"),
    "exec": ("HIGH", "Code Injection via exec()"),
    "system": ("HIGH", "OS Command Injection via os.system()"),
    "popen": ("HIGH", "OS Command Injection via popen()"),
    "run": ("MEDIUM", "Subprocess execution with tainted argument"),
    "Popen": ("MEDIUM", "Subprocess Popen with tainted argument"),
    "call": ("MEDIUM", "Subprocess call with tainted argument"),
    "check_output": ("MEDIUM", "Subprocess check_output with tainted argument"),
    "execute": ("HIGH", "Potential SQL Injection via dynamic query in execute()"),
    "open": ("MEDIUM", "Potential Path Traversal via tainted path in open()"),
    "loads": ("MEDIUM", "Potential Unsafe Deserialization via loads()"),
}


@dataclass
class TaintFinding:
    file_path: str
    lineno: int
    function_name: str
    severity: str       # HIGH / MEDIUM
    sink: str
    source_chain: str   # e.g. "param:filename -> full_path -> open()"
    reason: str


@dataclass
class TaintReport:
    target_path: str
    files_scanned: int
    functions_scanned: int
    findings: list[TaintFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _expr_taint_sources(node: ast.AST, tainted: dict[str, str]) -> list[str]:
    """Return taint origins referenced inside `node`, unless wrapped in a known sanitizer."""
    if isinstance(node, ast.Call):
        cname = None
        if isinstance(node.func, ast.Name):
            cname = node.func.id
        elif isinstance(node.func, ast.Attribute):
            cname = node.func.attr
        if cname in SANITIZER_CALLS:
            return []
        if cname == "input":
            return ["call:input()"]
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id in ("request", "req") and node.func.attr in ("get", "json", "text", "read"):
                return [f"request.{node.func.attr}()"]

    hits: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            hits.append(tainted[sub.id])
        elif isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
            if sub.value.id in ("request", "req") and sub.attr in ("args", "form", "json", "query", "rel_url", "match_info", "headers"):
                hits.append(f"{sub.value.id}.{sub.attr}")
            elif sub.value.id == "sys" and sub.attr == "argv":
                hits.append("sys.argv")
            elif sub.value.id == "os" and sub.attr == "environ":
                hits.append("os.environ")
    return sorted(set(hits))


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    """SQL execute() is risky when query is built with f-string, %, or + concatenation."""
    return isinstance(node, (ast.JoinedStr, ast.BinOp)) or (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
    )


def _analyze_func_taint(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    rel_path: str,
) -> list[TaintFinding]:
    tainted: dict[str, str] = {}
    for arg in fn.args.args:
        if arg.arg == "self":
            continue
        low = arg.arg.lower()
        if low in TAINTED_PARAM_HINTS or any(h in low for h in ("path", "file", "cmd", "sql", "query", "req", "url")):
            tainted[arg.arg] = f"param:{arg.arg}"

    findings: list[TaintFinding] = []
    seen: set[tuple[int, str]] = set()

    for stmt in ast.walk(fn):
        # Propagate taint through assignments
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            var_name = stmt.targets[0].id
            srcs = _expr_taint_sources(stmt.value, tainted)
            if srcs:
                tainted[var_name] = f"{srcs[0]} -> {var_name}"
            elif var_name in tainted:
                del tainted[var_name]  # Sanitized / overwritten with clean value

        # Check calls against dangerous sinks
        if isinstance(stmt, ast.Call):
            sink_name: str | None = None
            is_pickle_or_yaml = False
            is_subprocess = False
            if isinstance(stmt.func, ast.Name) and stmt.func.id in DANGEROUS_SINKS:
                sink_name = stmt.func.id
            elif isinstance(stmt.func, ast.Attribute) and stmt.func.attr in DANGEROUS_SINKS:
                sink_name = stmt.func.attr
                if isinstance(stmt.func.value, ast.Name):
                    if stmt.func.value.id in ("pickle", "yaml"):
                        is_pickle_or_yaml = True
                    elif stmt.func.value.id == "subprocess":
                        is_subprocess = True

            if not sink_name or not stmt.args:
                continue
            if sink_name == "loads" and not is_pickle_or_yaml:
                continue  # Ignore safe json.loads
            if sink_name in ("run", "Popen", "call", "check_output") and not is_subprocess:
                continue

            arg0 = stmt.args[0]
            srcs = _expr_taint_sources(arg0, tainted)
            if not srcs:
                continue

            # For execute(), only flag dynamic SQL concatenation/formatting (not parameterized queries)
            if sink_name == "execute" and not _is_dynamic_sql_arg(arg0):
                continue

            sev, reason = DANGEROUS_SINKS[sink_name]
            # Upgrade subprocess severity if shell=True
            if is_subprocess and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in stmt.keywords
            ):
                sev = "HIGH"
                reason = "OS Command Injection via subprocess(..., shell=True)"

            lineno = getattr(stmt, "lineno", fn.lineno)
            key = (lineno, sink_name)
            if key in seen:
                continue
            seen.add(key)

            findings.append(
                TaintFinding(
                    file_path=rel_path,
                    lineno=lineno,
                    function_name=fn.name,
                    severity=sev,
                    sink=f"{sink_name}()",
                    source_chain=f"{srcs[0]} -> {sink_name}()",
                    reason=reason,
                )
            )

    return findings


def scan_taint(target_path: str | Path) -> TaintReport:
    """Strictly read-only AST taint analysis over a Python file or project directory."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    files = _iter_python_files(root)
    findings: list[TaintFinding] = []
    func_count = 0

    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=str(fp))
        except Exception:
            continue
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_count += 1
                findings.extend(_analyze_func_taint(node, rel))

    return TaintReport(
        target_path=str(root),
        files_scanned=len(files),
        functions_scanned=func_count,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
