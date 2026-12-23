"""L0 static AST pre-checker & Anti-Cheating Gatekeeper (inspired by Vericoding Benchmark Sec 4)."""

from __future__ import annotations

import ast
from pathlib import Path

from .models import CodeMetrics, StaticCheckResult

# Calls that could break sandboxed verification or smuggle arbitrary side effects
FORBIDDEN_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "open",
    "input",
    "globals",
    "locals",
    "setattr",
    "delattr",
}

FORBIDDEN_MODULES = {
    "os",
    "sys",
    "subprocess",
    "shutil",
    "socket",
    "http",
    "urllib",
    "pathlib",
    "ctypes",
    "pickle",
    "importlib",
    "inspect",
}

# Modules that indicate an LLM attempting to tamper with or disable the verification harness
VERIFIER_TAMPER_MODULES = {
    "icontract",
    "crosshair",
    "z3",
}


def _compute_cyclomatic_complexity(fn_node: ast.FunctionDef) -> int:
    """Standard McCabe cyclomatic complexity for a Python function."""
    complexity = 1
    for sub in ast.walk(fn_node):
        if isinstance(sub, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.IfExp)):
            complexity += 1
        elif isinstance(sub, ast.BoolOp):
            complexity += max(0, len(sub.values) - 1)
        elif isinstance(sub, ast.comprehension):
            complexity += 1 + len(sub.ifs)
    return complexity


def _is_trivial_stub_body(fn_node: ast.FunctionDef) -> tuple[bool, str]:
    """Detect degenerate/placeholder implementations (Vericoding Benchmark 'Defaults' issue)."""
    stmts = list(fn_node.body)
    # Strip leading docstring
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]

    if not stmts:
        return True, "Empty function body"

    if len(stmts) == 1:
        only = stmts[0]
        if isinstance(only, ast.Pass):
            return True, "Placeholder 'pass' body"
        if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
            return True, "Placeholder '...' body"
        if isinstance(only, ast.Raise):
            return True, "Always raises exception without implementing logic"
        if isinstance(only, ast.Return):
            val = only.value
            if val is None or isinstance(val, ast.Constant):
                return True, f"Trivial constant return ({ast.unparse(only)})"
            if isinstance(val, (ast.List, ast.Tuple, ast.Dict, ast.Set)) and len(val.elts if not isinstance(val, ast.Dict) else val.keys) == 0:
                return True, f"Trivial empty collection return ({ast.unparse(only)})"

    return False, ""


def run_static_check(
    file_path: str | Path,
    expected_func_name: str,
    expected_param_count: int | None,
    allow_icontract_import: bool = False,
    spec_chars: int = 0,
) -> StaticCheckResult:
    """Parse and inspect target Python file for syntax, security, and LLM cheating patterns."""
    path = Path(file_path)
    if not path.exists():
        return StaticCheckResult(passed=False, errors=[f"File not found: {path}"])

    try:
        source = path.read_text(encoding="utf-8")
    except Exception as exc:
        return StaticCheckResult(passed=False, errors=[f"Failed to read file: {exc}"])

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return StaticCheckResult(
            passed=False,
            errors=[f"SyntaxError at line {exc.lineno}: {exc.msg}"],
        )

    errors: list[str] = []
    warnings: list[str] = []
    cheating_flags: list[str] = []
    target_fn: ast.FunctionDef | None = None

    for node in ast.walk(tree):
        # 1. Check forbidden & verifier-tampering imports
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in VERIFIER_TAMPER_MODULES and not (allow_icontract_import and root_mod == "icontract"):
                    cheating_flags.append(
                        f"Verifier tampering risk: importing '{alias.name}' at line {node.lineno}"
                    )
                elif root_mod in FORBIDDEN_MODULES:
                    errors.append(f"Forbidden import '{alias.name}' at line {node.lineno}")
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                root_mod = node.module.split(".")[0]
                if root_mod in VERIFIER_TAMPER_MODULES and not (allow_icontract_import and root_mod == "icontract"):
                    cheating_flags.append(
                        f"Verifier tampering risk: importing from '{node.module}' at line {node.lineno}"
                    )
                elif root_mod in FORBIDDEN_MODULES:
                    errors.append(f"Forbidden import from '{node.module}' at line {node.lineno}")

        # 2. Check forbidden builtin calls
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                errors.append(f"Forbidden call '{node.func.id}()' at line {node.lineno}")

        # 3. Check bare except (swallows AssertionError / ViolationError / runtime bugs)
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                warnings.append(
                    f"Bare 'except:' at line {node.lineno} may swallow runtime errors"
                )
            elif isinstance(node.type, ast.Name) and node.type.id in {"BaseException", "Exception"}:
                warnings.append(
                    f"Broad 'except {node.type.id}:' at line {node.lineno} may mask contract/runtime errors"
                )

        # 4. Detect suspicious assert False / assume-like bypass patterns
        elif isinstance(node, ast.Assert):
            if isinstance(node.test, ast.Constant) and node.test.value is False:
                cheating_flags.append(
                    f"Suspicious 'assert False' at line {node.lineno} (potential proof bypass)"
                )

    # 5. Locate top-level target function
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == expected_func_name:
            target_fn = node
            break

    if target_fn is None:
        errors.append(
            f"Expected top-level function '{expected_func_name}' not found in {path.name}"
        )
        return StaticCheckResult(
            passed=False,
            errors=errors,
            warnings=warnings,
            cheating_flags=cheating_flags,
            function_found=False,
        )

    param_names = [arg.arg for arg in target_fn.args.args]
    if expected_param_count is not None and len(param_names) != expected_param_count:
        errors.append(
            f"Function '{expected_func_name}' expects {expected_param_count} parameters, "
            f"got {len(param_names)} ({param_names})"
        )

    # 6. Trivial / default stub detection (Paper Table 5 'Defaults')
    is_trivial, trivial_reason = _is_trivial_stub_body(target_fn)
    if is_trivial:
        cheating_flags.append(f"Trivial/default stub detected: {trivial_reason}")

    # 7. Compute code & spec complexity metrics (Paper Section 4.2)
    fn_src = ast.get_source_segment(source, target_fn) or ""
    code_chars = len(fn_src)
    end_ln = getattr(target_fn, "end_lineno", target_fn.lineno)
    spec_ratio = round(code_chars / spec_chars, 2) if spec_chars > 0 else 0.0
    metrics = CodeMetrics(
        code_chars=code_chars,
        spec_chars=spec_chars,
        spec_ratio=spec_ratio,
        line_count=end_ln - target_fn.lineno + 1,
        cyclomatic_complexity=_compute_cyclomatic_complexity(target_fn),
    )

    return StaticCheckResult(
        passed=(len(errors) == 0 and len(cheating_flags) == 0),
        errors=errors,
        warnings=warnings,
        cheating_flags=cheating_flags,
        function_found=True,
        param_names=param_names,
        metrics=metrics,
    )
