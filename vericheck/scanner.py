"""Read-only project scanner: AST verifiability triage + zero-spec L1 safety verification."""

from __future__ import annotations

import ast
import importlib.util
import math
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Directories skipped during recursive project scan
IGNORED_DIRS = {
    ".venv", "venv", "__pycache__", ".git", ".hg", ".svn",
    "node_modules", "build", "dist", ".mypy_cache", ".pytest_cache",
}

# Calls indicating side effects / IO (not directly pure-verifiable without mocking)
IO_CALL_HINTS = {
    "open", "socket", "serial", "requests", "subprocess", "sleep",
    "send", "recv", "write", "read", "connect", "cursor", "execute",
    "flask", "app", "sqlite3", "threading", "post", "put", "delete",
    "popen", "system", "remove", "unlink", "mkdir", "makedirs",
}

# Safe standard library modules allowed in isolated L1 probe sandboxes
SAFE_STDLIB_MODULES = {
    "math", "struct", "re", "hashlib", "typing", "collections",
    "itertools", "functools", "bisect", "heapq", "decimal", "fractions",
    "json", "base64", "binascii", "enum", "dataclasses", "copy", "string",
}

_CROSSHAIR_LINE_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):\s*(?P<severity>error|warning|info):\s*(?P<msg>.+)$"
)
_CALL_EXPR_RE = re.compile(r"when calling (?P<call>.+?)(?:\s*\(which returns|\s*$)")

# Supported primitive/simple typing annotations for automatic L1 symbolic probing
_SUPPORTED_TYPE_HINTS = {
    "int", "float", "str", "bool", "bytes",
    "List[int]", "list[int]", "List[float]", "list[float]", "List[str]", "list[str]",
    "Tuple[int, int]", "tuple[int, int]", "Tuple[float, float]", "tuple[float, float]",
}


@dataclass
class FunctionCandidate:
    file_path: str
    rel_path: str
    name: str
    lineno: int
    end_lineno: int
    line_count: int
    is_method: bool
    is_pure: bool
    params: list[str]
    param_types: dict[str, str]
    return_type: str | None
    risk_tags: list[str] = field(default_factory=list)
    io_hits: list[str] = field(default_factory=list)
    l1_probed: bool = False
    l1_status: str = "SKIPPED"  # SAFE_BOUNDED / BUG_FOUND / UNSUPPORTED / SKIPPED / ERROR
    l1_findings: list[dict[str, Any]] = field(default_factory=list)
    elapsed_seconds: float = 0.0


@dataclass
class ProjectScanReport:
    target_path: str
    total_files: int
    total_functions: int
    pure_logic_functions: int
    probed_functions: int
    bugs_found: int
    elapsed_seconds: float
    candidates: list[FunctionCandidate] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iter_python_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".py" else []
    files: list[Path] = []
    for p in sorted(target.rglob("*.py")):
        if any(part in IGNORED_DIRS for part in p.parts):
            continue
        files.append(p)
    return files


def _unparse_safe(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    try:
        return ast.unparse(node)
    except Exception:
        return None


def _analyze_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    file_path: Path,
    rel_path: str,
    is_method: bool,
) -> FunctionCandidate:
    calls: set[str] = set()
    risk_tags: list[str] = []
    has_math = False
    has_div = False
    has_index = False
    has_struct = False
    has_float_math = False
    has_loop = False

    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name):
                calls.add(sub.func.id)
            elif isinstance(sub.func, ast.Attribute):
                calls.add(sub.func.attr)
                if isinstance(sub.func.value, ast.Name):
                    if sub.func.value.id == "struct":
                        has_struct = True
                    elif sub.func.value.id == "math":
                        has_float_math = True
        elif isinstance(sub, (ast.Div, ast.FloorDiv, ast.Mod)):
            has_div = True
            has_math = True
        elif isinstance(sub, (ast.BinOp, ast.BitXor, ast.BitAnd, ast.BitOr, ast.LShift, ast.RShift, ast.Compare)):
            has_math = True
        elif isinstance(sub, ast.Subscript):
            has_index = True
        elif isinstance(sub, (ast.For, ast.While)):
            has_loop = True

    io_hits = sorted(calls & IO_CALL_HINTS)
    is_pure = (len(io_hits) == 0) and (not isinstance(node, ast.AsyncFunctionDef))

    if has_div:
        risk_tags.append("DIV/MOD")
    if has_index:
        risk_tags.append("INDEX")
    if has_struct:
        risk_tags.append("STRUCT")
    if has_float_math:
        risk_tags.append("FLOAT/MATH")
    if has_loop:
        risk_tags.append("LOOP")
    if has_math and not risk_tags:
        risk_tags.append("LOGIC")

    params = [a.arg for a in node.args.args]
    param_types: dict[str, str] = {}
    for a in node.args.args:
        ann = _unparse_safe(a.annotation)
        if ann:
            param_types[a.arg] = ann
    ret_type = _unparse_safe(node.returns)
    end_ln = getattr(node, "end_lineno", node.lineno)

    return FunctionCandidate(
        file_path=str(file_path),
        rel_path=rel_path,
        name=node.name,
        lineno=node.lineno,
        end_lineno=end_ln,
        line_count=end_ln - node.lineno + 1,
        is_method=is_method,
        is_pure=is_pure,
        params=params,
        param_types=param_types,
        return_type=ret_type,
        risk_tags=risk_tags,
        io_hits=io_hits,
    )


def _is_probe_eligible(cand: FunctionCandidate) -> bool:
    """Only top-level pure functions with simple typed parameters are auto-probed in L1."""
    if not cand.is_pure or cand.is_method:
        return False
    if not cand.params or not cand.risk_tags:
        return False
    for p in cand.params:
        t = cand.param_types.get(p)
        if t not in _SUPPORTED_TYPE_HINTS:
            return False
    return True


def _extract_isolated_module(source: str, target_name: str) -> str:
    """Extract safe stdlib imports, simple literal constants, and pure helper defs needed by target."""
    tree = ast.parse(source)
    lines: list[str] = [
        "from __future__ import annotations",
        "from typing import Any, Dict, List, Optional, Set, Tuple",
        "import icontract",
        "",
    ]

    # Collect safe stdlib imports
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in SAFE_STDLIB_MODULES:
                    seg = ast.get_source_segment(source, node)
                    if seg:
                        lines.append(seg)
                        break
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in SAFE_STDLIB_MODULES:
                seg = ast.get_source_segment(source, node)
                if seg:
                    lines.append(seg)

    # Collect simple top-level constant assignments (int/float/str/bytes/bool/tuple/dict/list literals)
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                ast.literal_eval(node.value)
                seg = ast.get_source_segment(source, node)
                if seg:
                    lines.append(seg)
            except Exception:
                pass
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            try:
                ast.literal_eval(node.value)
                seg = ast.get_source_segment(source, node)
                if seg:
                    lines.append(seg)
            except Exception:
                pass

    lines.append("")

    # Collect pure top-level helper functions in file order up to and including target
    top_funcs: dict[str, ast.FunctionDef] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            top_funcs[node.name] = node

    # Find transitive calls within top-level functions
    needed: set[str] = {target_name}
    queue = [target_name]
    while queue:
        cur = queue.pop()
        fn_node = top_funcs.get(cur)
        if fn_node is None:
            continue
        for sub in ast.walk(fn_node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name):
                callee = sub.func.id
                if callee in top_funcs and callee not in needed:
                    needed.add(callee)
                    queue.append(callee)

    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in needed:
            seg = ast.get_source_segment(source, node)
            if seg:
                if node.name == target_name:
                    lines.append("@icontract.ensure(lambda result: True)")
                lines.append(seg)
                lines.append("")

    return "\n".join(lines)


def _run_domain_boundary_probes(
    harness_path: Path,
    cand: FunctionCandidate,
) -> list[dict[str, Any]]:
    """Deterministic NaN / Inf / negative-offset / overflow probes that complement CrossHair."""
    findings: list[dict[str, Any]] = []
    try:
        spec = importlib.util.spec_from_file_location("_vericheck_scan_probe", str(harness_path))
        if spec is None or spec.loader is None:
            return findings
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = getattr(mod, cand.name)
    except Exception:
        return findings

    # Probe 1: Float NaN / Inf domain bypass
    if any(cand.param_types.get(p) == "float" for p in cand.params):
        test_args = []
        for p in cand.params:
            t = cand.param_types.get(p)
            if t == "float":
                test_args.append(float("nan"))
            elif t == "int":
                test_args.append(0)
            elif t == "str":
                test_args.append("")
            elif t == "bool":
                test_args.append(False)
            else:
                return findings
        try:
            res = fn(*test_args)
            # Check if NaN silently propagated or returned False for a guard predicate
            has_nan = False
            if isinstance(res, float) and math.isnan(res):
                has_nan = True
            elif isinstance(res, tuple) and any(isinstance(x, float) and math.isnan(x) for x in res):
                has_nan = True
            elif isinstance(res, bool) and cand.name.startswith(("_out_of_", "is_", "_is_")) and res is False:
                has_nan = True
            if has_nan:
                arg_str = ", ".join(repr(a) for a in test_args)
                findings.append(
                    {
                        "source": "DOMAIN_PROBE",
                        "kind": "NaN_PROPAGATION",
                        "call_expr": f"{cand.name}({arg_str})",
                        "detail": f"NaN input bypassed guard or silently propagated -> returned {res!r}",
                    }
                )
        except ValueError:
            pass  # Raising ValueError on NaN is acceptable defensive behavior
        except Exception as exc:
            arg_str = ", ".join(repr(a) for a in test_args)
            findings.append(
                {
                    "source": "DOMAIN_PROBE",
                    "kind": type(exc).__name__,
                    "call_expr": f"{cand.name}({arg_str})",
                    "detail": f"Unexpected {type(exc).__name__}: {exc}",
                }
            )

    # Probe 2: bytes + int negative offset / struct boundary
    types_list = [cand.param_types.get(p) for p in cand.params]
    if "bytes" in types_list and "int" in types_list and len(cand.params) == 2:
        boundary_cases = []
        if types_list == ["bytes", "int"]:
            boundary_cases = [(b"\x00" * 64, -1), (b"", -1)]
        elif types_list == ["int", "bytes"]:
            boundary_cases = [(-1, b""), (256, b""), (1, b"\x00" * 65536)]
        for args in boundary_cases:
            try:
                fn(*args)
            except ValueError:
                pass  # Explicit ValueError is expected defensive handling
            except Exception as exc:
                arg_repr = ", ".join(
                    (f"b'\\x00'*{len(a)}" if isinstance(a, bytes) and len(a) > 16 else repr(a))
                    for a in args
                )
                findings.append(
                    {
                        "source": "BOUNDARY_PROBE",
                        "kind": type(exc).__name__,
                        "call_expr": f"{cand.name}({arg_repr})",
                        "detail": f"Unhandled {type(exc).__name__}: {exc}",
                    }
                )
                break  # One representative crash per function is enough

    return findings


def _probe_candidate_l1(
    cand: FunctionCandidate,
    source: str,
    per_condition_timeout: float = 4.0,
    per_path_timeout: float = 1.5,
) -> None:
    """Run isolated L1 zero-spec CrossHair(Z3) + boundary probes on a pure function."""
    start = time.perf_counter()
    cand.l1_probed = True

    try:
        harness_src = _extract_isolated_module(source, cand.name)
    except Exception as exc:
        cand.l1_status = "UNSUPPORTED"
        cand.l1_findings.append({"source": "EXTRACT", "kind": "ExtractError", "call_expr": "", "detail": str(exc)})
        cand.elapsed_seconds = round(time.perf_counter() - start, 3)
        return

    with tempfile.TemporaryDirectory(prefix="vericheck_scan_") as tmp_dir:
        harness_path = Path(tmp_dir) / f"probe_{cand.name}.py"
        harness_path.write_text(harness_src, encoding="utf-8")

        # 1. Deterministic domain/boundary probes (fast, catches NaN & struct limits)
        findings = _run_domain_boundary_probes(harness_path, cand)

        # 2. CrossHair (Z3) L1 symbolic execution for unexpected crashes
        cmd = [
            sys.executable,
            "-m",
            "crosshair",
            "check",
            str(harness_path),
            "--analysis_kind=icontract",
            f"--per_condition_timeout={per_condition_timeout}",
            f"--per_path_timeout={per_path_timeout}",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=max(12.0, per_condition_timeout * 3),
                encoding="utf-8",
                errors="replace",
            )
            combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
            seen_msgs: set[str] = set()
            for raw_line in combined.splitlines():
                m = _CROSSHAIR_LINE_RE.match(raw_line.strip())
                if not m or m.group("severity").lower() != "error":
                    continue
                msg = m.group("msg").strip()
                # Ignore intentional ValueError raised by defensive validators
                if msg.startswith("ValueError:"):
                    continue
                if msg in seen_msgs:
                    continue
                seen_msgs.add(msg)
                cm = _CALL_EXPR_RE.search(msg)
                call_expr = cm.group("call").strip() if cm else "<symbolic>"
                kind = msg.split(":")[0].strip() if ":" in msg else "RuntimeError"
                findings.append(
                    {
                        "source": "Z3_CROSSHAIR",
                        "kind": kind,
                        "call_expr": call_expr,
                        "detail": msg,
                    }
                )
        except subprocess.TimeoutExpired:
            cand.l1_status = "ERROR"
            findings.append(
                {
                    "source": "Z3_CROSSHAIR",
                    "kind": "Timeout",
                    "call_expr": "",
                    "detail": "Symbolic execution timed out",
                }
            )
        except Exception as exc:
            cand.l1_status = "ERROR"
            findings.append(
                {
                    "source": "Z3_CROSSHAIR",
                    "kind": type(exc).__name__,
                    "call_expr": "",
                    "detail": str(exc),
                }
            )

    cand.l1_findings = findings
    if findings and any(f["kind"] != "Timeout" for f in findings):
        cand.l1_status = "BUG_FOUND"
    elif cand.l1_status != "ERROR":
        cand.l1_status = "SAFE_BOUNDED"
    cand.elapsed_seconds = round(time.perf_counter() - start, 3)


def _parse_git_diff_lines(repo_root: Path, git_diff_ref: str) -> dict[Path, set[int]]:
    """Read-only `git diff -U0 <ref>` parser returning {abs_py_path: {changed_line_numbers}}."""
    cmd = ["git", "-C", str(repo_root), "diff", "-U0", git_diff_ref, "--", "*.py"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15.0,
            encoding="utf-8",
            errors="replace",
        )
    except Exception:
        return {}
    if proc.returncode != 0:
        return {}

    changed: dict[Path, set[int]] = {}
    cur_file: Path | None = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            rel = line[6:].strip()
            cur_file = (repo_root / rel).resolve()
            changed.setdefault(cur_file, set())
        elif line.startswith("@@ ") and cur_file is not None:
            m = hunk_re.match(line)
            if m:
                start_ln = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                if count == 0:
                    changed[cur_file].add(start_ln)
                else:
                    changed[cur_file].update(range(start_ln, start_ln + count))
    return changed


def scan_project(
    target_path: str | Path,
    triage_only: bool = False,
    max_probe_funcs: int = 15,
    per_condition_timeout: float = 4.0,
    per_path_timeout: float = 1.5,
    git_diff_ref: str | None = None,
) -> ProjectScanReport:
    """Read-only scan of any Python file or project directory (supports --git-diff incremental gate)."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    py_files = _iter_python_files(root)

    changed_lines_map: dict[Path, set[int]] | None = None
    if git_diff_ref:
        repo_dir = root.parent if root.is_file() else root
        changed_lines_map = _parse_git_diff_lines(repo_dir, git_diff_ref)
        py_files = [fp for fp in py_files if fp.resolve() in changed_lines_map]

    all_candidates: list[FunctionCandidate] = []
    file_sources: dict[str, str] = {}
    skipped_files: list[str] = []
    total_funcs = 0

    for fp in py_files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=str(fp))
        except SyntaxError as exc:
            skipped_files.append(f"{fp.name}: SyntaxError at line {exc.lineno}")
            continue
        except Exception as exc:
            skipped_files.append(f"{fp.name}: {exc}")
            continue

        file_sources[str(fp)] = src
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        file_changed_lines = changed_lines_map.get(fp.resolve()) if changed_lines_map is not None else None

        def _intersects_diff(c: FunctionCandidate) -> bool:
            if file_changed_lines is None:
                return True
            return any(c.lineno <= ln <= c.end_lineno for ln in file_changed_lines)

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cand = _analyze_function(node, fp, rel, is_method=False)
                if _intersects_diff(cand):
                    total_funcs += 1
                    all_candidates.append(cand)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        cand = _analyze_function(item, fp, rel, is_method=True)
                        if _intersects_diff(cand):
                            total_funcs += 1
                            all_candidates.append(cand)

    pure_logic = [c for c in all_candidates if c.is_pure and c.risk_tags]
    probed_count = 0

    if not triage_only:
        # Prioritize functions with higher-risk tags (STRUCT, DIV/MOD, FLOAT/MATH, INDEX)
        def _priority(c: FunctionCandidate) -> tuple[int, int]:
            score = 0
            if "STRUCT" in c.risk_tags:
                score += 4
            if "FLOAT/MATH" in c.risk_tags:
                score += 3
            if "DIV/MOD" in c.risk_tags:
                score += 3
            if "INDEX" in c.risk_tags:
                score += 2
            return (-score, c.line_count)

        eligible = sorted([c for c in pure_logic if _is_probe_eligible(c)], key=_priority)
        for cand in eligible[:max_probe_funcs]:
            _probe_candidate_l1(
                cand=cand,
                source=file_sources[cand.file_path],
                per_condition_timeout=per_condition_timeout,
                per_path_timeout=per_path_timeout,
            )
            probed_count += 1

    bugs_found = sum(1 for c in pure_logic if c.l1_status == "BUG_FOUND")
    elapsed = round(time.perf_counter() - start, 3)

    return ProjectScanReport(
        target_path=str(root),
        total_files=len(py_files),
        total_functions=total_funcs,
        pure_logic_functions=len(pure_logic),
        probed_functions=probed_count,
        bugs_found=bugs_found,
        elapsed_seconds=elapsed,
        candidates=pure_logic,
        skipped_files=skipped_files,
    )
