"""#3 ReDoS Catastrophic Backtracking & Empirical Big-O Complexity Checker (`vericheck complexity`).

1. Static ReDoS Scanner: parses regex literals in Python files via `re._parser` (sre_parse)
   to detect nested quantifiers / overlapping repeated alternations (exponential backtracking).
2. Empirical Big-O Estimator: measures execution latency across scaling input sizes
   (n = 32, 64, 128, 256, 512) to detect unexpected O(n^2) / O(2^n) complexity regressions.
"""

from __future__ import annotations

import ast
import random
import re
import statistics
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .equiv import _extract_param_types, _load_func
from .scanner import _iter_python_files

try:
    import re._parser as sre_parse  # Python 3.11+
except ImportError:
    import sre_parse  # type: ignore

_RE_FUNCS = {"compile", "match", "search", "fullmatch", "findall", "finditer", "sub", "subn", "split"}


@dataclass
class RedosFinding:
    file_path: str
    lineno: int
    pattern: str
    severity: str       # HIGH / MEDIUM
    reason: str


@dataclass
class RedosReport:
    target_path: str
    files_scanned: int
    regexes_checked: int
    findings: list[RedosFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BigOReport:
    file_path: str
    function_name: str
    estimated_order: str          # O(1) / O(log n) / O(n) / O(n log n) / O(n^2) / O(n^3+ or 2^n)
    avg_doubling_ratio: float     # Median T(2n) / T(n)
    timings_ms: dict[int, float] = field(default_factory=dict)
    passed_gate: bool = True
    max_allowed_order: str | None = None
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _has_nested_quantifier(parsed: Any, inside_repeat: bool = False) -> tuple[bool, str]:
    """Walk sre_parse AST to detect nested unbounded quantifiers or ambiguous repeated branches."""
    MAXREPEAT = getattr(sre_parse, "MAXREPEAT", 2**32 - 1)
    for op, av in parsed:
        op_name = str(op)
        if "REPEAT" in op_name:
            min_r, max_r, sub = av
            is_unbounded = (max_r == MAXREPEAT) or (max_r > 10)
            if inside_repeat and is_unbounded:
                return True, "Nested unbounded quantifier (classic exponential ReDoS pattern)"
            hit, reason = _has_nested_quantifier(sub, inside_repeat=inside_repeat or is_unbounded)
            if hit:
                return True, reason
        elif "SUBPATTERN" in op_name:
            sub = av[-1]
            hit, reason = _has_nested_quantifier(sub, inside_repeat=inside_repeat)
            if hit:
                return True, reason
        elif "BRANCH" in op_name:
            _, branches = av
            if inside_repeat and len(branches) >= 2:
                # Check if multiple branches inside an unbounded repeat can match overlapping prefixes
                if any(len(b) > 0 for b in branches):
                    # Heuristic: check if two branches share identical first token
                    first_tokens = [str(b[0]) for b in branches if len(b) > 0]
                    if len(first_tokens) != len(set(first_tokens)):
                        return True, "Overlapping alternation inside repeated group (ReDoS backtracking risk)"
            for br in branches:
                hit, reason = _has_nested_quantifier(br, inside_repeat=inside_repeat)
                if hit:
                    return True, reason
    return False, ""


def scan_redos(target_path: str | Path) -> RedosReport:
    """Strictly read-only ReDoS scan over a Python file or project directory."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    files = _iter_python_files(root)
    findings: list[RedosFinding] = []
    regex_count = 0

    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=str(fp))
        except Exception:
            continue

        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in _RE_FUNCS and node.args:
                    first_arg = node.args[0]
                    if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                        pat = first_arg.value
                        regex_count += 1
                        try:
                            parsed = sre_parse.parse(pat)
                            bad, reason = _has_nested_quantifier(parsed)
                            if bad:
                                findings.append(
                                    RedosFinding(
                                        file_path=rel,
                                        lineno=getattr(node, "lineno", 0),
                                        pattern=pat,
                                        severity="HIGH",
                                        reason=reason,
                                    )
                                )
                        except re.error:
                            pass

    return RedosReport(
        target_path=str(root),
        files_scanned=len(files),
        regexes_checked=regex_count,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )


_ORDER_RANK = {
    "O(1)": 0,
    "O(log n)": 1,
    "O(n)": 2,
    "O(n log n)": 3,
    "O(n^2)": 4,
    "O(n^3+ or 2^n)": 5,
}


def measure_big_o(
    file_path: str | Path,
    func_name: str,
    max_allowed_order: str | None = None,
) -> BigOReport:
    """Empirically estimate time complexity order by doubling input sizes."""
    start = time.perf_counter()
    path = Path(file_path)
    param_types = _extract_param_types(path, func_name)
    fn = _load_func(path, func_name, "_vericheck_bigo")

    sizes = [32, 64, 128, 256, 512]
    rng = random.Random(42)
    timings_ms: dict[int, float] = {}

    for n in sizes:
        args: list[Any] = []
        for _, t in param_types:
            ts = t.replace(" ", "")
            if ts in ("List[int]", "list[int]"):
                # Reverse-sorted triggers worst-case for quadratic sorts & linear scans
                arr = [rng.randint(-1000, 1000) for _ in range(n)]
                if "search" in func_name:
                    arr.sort()
                else:
                    arr.sort(reverse=True)
                args.append(arr)
            elif ts in ("List[Tuple[int,int]]", "list[tuple[int,int]]"):
                ivs = [(i * 2, i * 2 + 3) for i in range(n)]
                rng.shuffle(ivs)
                args.append(ivs)
            elif ts == "int":
                args.append(n if len(param_types) == 1 else -999999)
            elif ts == "str":
                args.append("a" * n)
            else:
                args.append(n)

        samples: list[float] = []
        repeats = 9 if n <= 128 else 5
        for _ in range(repeats):
            t0 = time.perf_counter()
            fn(*args)
            samples.append((time.perf_counter() - t0) * 1000.0)
        timings_ms[n] = round(statistics.median(samples), 4)

    ratios: list[float] = []
    for i in range(1, len(sizes)):
        prev_t = timings_ms[sizes[i - 1]]
        cur_t = timings_ms[sizes[i]]
        if prev_t > 0.002:
            ratios.append(cur_t / prev_t)

    avg_ratio = round(statistics.median(ratios), 2) if ratios else 1.0
    if avg_ratio < 1.35:
        order = "O(1)" if timings_ms[512] < 0.05 else "O(log n)"
    elif avg_ratio < 2.25:
        order = "O(n)"
    elif avg_ratio < 3.1:
        order = "O(n log n)"
    elif avg_ratio < 5.8:
        order = "O(n^2)"
    else:
        order = "O(n^3+ or 2^n)"

    passed = True
    if max_allowed_order and max_allowed_order in _ORDER_RANK:
        passed = _ORDER_RANK[order] <= _ORDER_RANK[max_allowed_order]

    return BigOReport(
        file_path=str(path),
        function_name=func_name,
        estimated_order=order,
        avg_doubling_ratio=avg_ratio,
        timings_ms=timings_ms,
        passed_gate=passed,
        max_allowed_order=max_allowed_order,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
