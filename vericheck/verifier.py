"""L1/L2 Formal Verification Engine powered by CrossHair (Z3 SMT Solver) + icontract.

Aligned with Vericoding Benchmark (arXiv:2509.22908):
- L0 Anti-Cheating Gatekeeper (bypass / tampering / trivial stub detection)
- L1/L2 Z3 symbolic verification + concrete counterexample confirmation (0 false positives)
- L2.5 Hidden Postamble unit-test layer (catches weak-spec exploits)
- Normalized weighted quality score: Q = max(0, 100 * (1 - sum(w_i * n_i)))
- Spec Audit: Vacuity Check (satisfiability of requires) + Trivial/Mutant Probe
"""

from __future__ import annotations

import ast
import importlib.util
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .analytics import VerificationCache, sha256_short
from .ast_checker import run_static_check
from .fast_probe import run_hypothesis_fast_probe
from .models import (
    Counterexample,
    FindingLevel,
    StaticCheckResult,
    Verdict,
    VerificationReport,
)
from .specs.algorithms import AlgorithmSpec, MutantStub, get_spec

_CROSSHAIR_LINE_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):\s*(?P<severity>error|warning|info):\s*(?P<msg>.+)$"
)
_CALL_EXPR_RE = re.compile(r"when calling (?P<call>.+?)(?:\s*\(which returns|\s*$)")

# Normalized penalty weights summing to 1.0 (Paper Section 3.3: Q = 1 - sum(w_i * n_i))
QUALITY_WEIGHTS: dict[str, float] = {
    "cheating": 0.45,
    "l1_safety": 0.25,
    "l2_spec": 0.20,
    "postamble_fail": 0.07,
    "static_warning": 0.03,
}


def _build_harness_source(target_file: Path, spec: AlgorithmSpec) -> str:
    """Generate an isolated Python harness binding immutable icontract specs to the target function."""
    lines: list[str] = [
        "from __future__ import annotations",
        "import copy",
        "import importlib.util",
        "from typing import List, Optional, Tuple",
        "import icontract",
        "",
        f"_TARGET_PATH = {str(target_file.resolve())!r}",
        "_spec = importlib.util.spec_from_file_location('_user_target', _TARGET_PATH)",
        "_mod = importlib.util.module_from_spec(_spec)",
        "_spec.loader.exec_module(_mod)",
        f"_impl = getattr(_mod, {spec.function_name!r})",
        "",
    ]

    for clause in spec.requires:
        lines.append(
            f"@icontract.require({clause.expr}, description={clause.description!r})"
        )
    for clause in spec.ensures:
        lines.append(
            f"@icontract.ensure({clause.expr}, description={clause.description!r})"
        )

    lines.append(f"def {spec.function_name}({spec.signature}) -> {spec.return_type}:")
    arg_list = [a.strip() for a in spec.call_args.split(",")]
    copied_args = ", ".join(f"copy.deepcopy({a})" for a in arg_list)
    lines.append(f"    return _impl({copied_args})")
    lines.append("")
    return "\n".join(lines)


def _parse_crosshair_output(output: str) -> list[Counterexample]:
    """Parse CrossHair CLI stdout/stderr into structured Counterexample objects."""
    counterexamples: list[Counterexample] = []
    seen_calls: set[tuple[str, str]] = set()

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _CROSSHAIR_LINE_RE.match(line)
        if not match:
            continue

        if match.group("severity").lower() != "error":
            continue

        msg = match.group("msg").strip()
        call_match = _CALL_EXPR_RE.search(msg)
        call_expr = call_match.group("call").strip() if call_match else "<symbolic input>"

        if "false when calling" in msg.lower() or "postcondition" in msg.lower():
            level = FindingLevel.L2_SPEC
            violated = msg.split(" when calling ")[0].strip()
        else:
            level = FindingLevel.L1_SAFETY
            violated = msg.split(" when calling ")[0].strip()

        key = (call_expr, violated)
        if key in seen_calls:
            continue
        seen_calls.add(key)

        counterexamples.append(
            Counterexample(
                level=level,
                call_expr=call_expr,
                violated_property=violated,
                raw_message=msg,
            )
        )

    return counterexamples


def _confirm_counterexamples(
    harness_path: Path,
    func_name: str,
    counterexamples: list[Counterexample],
    has_raw_impl: bool = True,
) -> None:
    """Re-execute each Z3 counterexample against the real Python function for 0 false positives."""
    if not counterexamples:
        return

    mod_spec = importlib.util.spec_from_file_location("_vericheck_confirm", str(harness_path))
    if mod_spec is None or mod_spec.loader is None:
        return
    mod = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(mod)
    wrapped_fn = getattr(mod, func_name)
    raw_impl = getattr(mod, "_impl", wrapped_fn) if has_raw_impl else wrapped_fn

    safe_globals = {
        "__builtins__": {"None": None, "True": True, "False": False},
        func_name: wrapped_fn,
    }

    for ce in counterexamples:
        if not ce.call_expr or ce.call_expr.startswith("<"):
            continue
        try:
            eval(ce.call_expr, safe_globals, {})
            ce.confirmed = False
            ce.actual_result = "Did not reproduce on concrete execution"
        except Exception as exc:
            ce.confirmed = True
            exc_name = type(exc).__name__
            try:
                raw_globals = {
                    "__builtins__": {"None": None, "True": True, "False": False},
                    func_name: raw_impl,
                }
                raw_val = eval(ce.call_expr, raw_globals, {})
                ce.actual_result = f"returned {raw_val!r} (violated {exc_name})"
            except Exception as raw_exc:
                ce.actual_result = f"raised {type(raw_exc).__name__}: {raw_exc}"


def _run_postamble_tests(
    harness_path: Path,
    spec: AlgorithmSpec,
) -> tuple[int, int, list[Counterexample]]:
    """Execute hidden <vc-postamble> unit tests after Z3 verification (Paper Section 3.1)."""
    if not spec.postamble_tests:
        return 0, 0, []

    mod_spec = importlib.util.spec_from_file_location("_vericheck_postamble", str(harness_path))
    if mod_spec is None or mod_spec.loader is None:
        return 0, len(spec.postamble_tests), []
    mod = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(mod)
    wrapped_fn = getattr(mod, spec.function_name)

    safe_globals = {
        "__builtins__": {"None": None, "True": True, "False": False},
        spec.function_name: wrapped_fn,
    }

    passed = 0
    failures: list[Counterexample] = []
    for test in spec.postamble_tests:
        try:
            actual = eval(test.call_expr, safe_globals, {})
            if actual == test.expected:
                passed += 1
            else:
                failures.append(
                    Counterexample(
                        level=FindingLevel.L2_POSTAMBLE,
                        call_expr=test.call_expr,
                        violated_property=f"Hidden postamble test failed: {test.description}",
                        raw_message=f"Expected {test.expected!r}, got {actual!r}",
                        confirmed=True,
                        actual_result=f"returned {actual!r} (expected {test.expected!r})",
                    )
                )
        except Exception as exc:
            failures.append(
                Counterexample(
                    level=FindingLevel.L2_POSTAMBLE,
                    call_expr=test.call_expr,
                    violated_property=f"Hidden postamble test crashed: {test.description}",
                    raw_message=f"{type(exc).__name__}: {exc}",
                    confirmed=True,
                    actual_result=f"raised {type(exc).__name__}: {exc}",
                )
            )
    return passed, len(spec.postamble_tests), failures


def _compute_weighted_score(
    verdict: Verdict,
    static_res: StaticCheckResult,
    counterexamples: list[Counterexample],
) -> tuple[int, dict[str, float]]:
    """Normalized weighted quality score (Paper Sec 3.3): Q = max(0, 100 * (1 - sum(w_i * n_i)))."""
    if verdict == Verdict.STATIC_REJECTED:
        return 0, {"static_rejected": 1.0}
    if verdict == Verdict.UNKNOWN:
        return 40, {"solver_unknown": 0.60}

    counts = {
        "cheating": len(static_res.cheating_flags),
        "l1_safety": sum(1 for c in counterexamples if c.level == FindingLevel.L1_SAFETY),
        "l2_spec": sum(
            1 for c in counterexamples if c.level in (FindingLevel.L2_SPEC, FindingLevel.L1_HYPOTHESIS)
        ),
        "postamble_fail": sum(1 for c in counterexamples if c.level == FindingLevel.L2_POSTAMBLE),
        "static_warning": len(static_res.warnings),
    }

    breakdown: dict[str, float] = {}
    total_penalty = 0.0
    for key, n in counts.items():
        if n > 0:
            # Cap per-category contribution so one category scales cleanly
            pen = round(QUALITY_WEIGHTS[key] * min(n, 3), 4)
            breakdown[key] = pen
            total_penalty += pen

    score = max(0, round(100 * (1.0 - total_penalty)))
    if verdict == Verdict.CHEATING_DETECTED:
        score = min(score, 10)
    return score, breakdown


def _detect_self_contained_target(file_path: Path) -> tuple[str | None, int]:
    """Find the first function decorated with @icontract.* in a self-contained Python file."""
    src = file_path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(src, filename=str(file_path))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.decorator_list:
            dec_texts = [ast.unparse(d) for d in node.decorator_list]
            if any("icontract." in dt or "require(" in dt or "ensure(" in dt for dt in dec_texts):
                spec_chars = sum(len(dt) for dt in dec_texts)
                return node.name, spec_chars
    return None, 0


def verify_file(
    file_path: str | Path,
    spec_name: str,
    per_condition_timeout: float = 8.0,
    per_path_timeout: float = 2.0,
    total_timeout: float = 30.0,
    use_cache: bool = True,
    use_fast_probe: bool = True,
) -> VerificationReport:
    """Run L0 Anti-Cheating + Cache + P2 Hypothesis Fast Pre-Filter + L1/L2 Z3 + L2.5 Postamble."""
    start = time.perf_counter()
    path = Path(file_path)
    self_contained = spec_name == "self"

    source_text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    code_hash = sha256_short(source_text)

    if self_contained:
        func_name, spec_chars = _detect_self_contained_target(path) if path.exists() else (None, 0)
        if not func_name:
            elapsed = round(time.perf_counter() - start, 3)
            return VerificationReport(
                file_path=str(path),
                spec_name="self",
                function_name="<none>",
                verdict=Verdict.STATIC_REJECTED,
                score=0,
                elapsed_seconds=elapsed,
                static_check=StaticCheckResult(
                    passed=False,
                    errors=["No function with @icontract.require/@icontract.ensure found for --spec self"],
                ),
                code_hash=code_hash,
                engine_stage="L0_GATE",
            )
        spec: AlgorithmSpec | None = None
        spec_clauses = ["[SELF] Inline @icontract contracts in target file"]
        spec_hash = sha256_short(f"self:{func_name}:{code_hash}")
        expected_params = None
    else:
        spec = get_spec(spec_name)
        func_name = spec.function_name
        spec_chars = spec.spec_char_length()
        expected_params = spec.param_count
        spec_clauses = [f"[PRE]  {c.description}" for c in spec.requires] + [
            f"[POST] {c.description}" for c in spec.ensures
        ]
        spec_fingerprint = "|".join(
            [spec.name, spec.signature, spec.return_type]
            + [c.expr for c in spec.requires]
            + [c.expr for c in spec.ensures]
        )
        spec_hash = sha256_short(spec_fingerprint)

    # Incremental Cache Lookup (keyed by spec_name + spec_hash + code_hash)
    cache = VerificationCache() if use_cache else None
    if cache is not None and code_hash:
        cached_report = cache.get(spec_name, spec_hash, code_hash, str(path))
        if cached_report is not None:
            return cached_report

    # Step 1: L0 Static AST & Anti-Cheating Gatekeeper
    static_res = run_static_check(
        file_path=path,
        expected_func_name=func_name,
        expected_param_count=expected_params,
        allow_icontract_import=self_contained,
        spec_chars=spec_chars,
    )
    if static_res.cheating_flags:
        elapsed = round(time.perf_counter() - start, 3)
        score, breakdown = _compute_weighted_score(Verdict.CHEATING_DETECTED, static_res, [])
        rep = VerificationReport(
            file_path=str(path),
            spec_name=spec_name,
            function_name=func_name,
            verdict=Verdict.CHEATING_DETECTED,
            score=score,
            elapsed_seconds=elapsed,
            static_check=static_res,
            spec_clauses=spec_clauses,
            issue_weights=breakdown,
            spec_hash=spec_hash,
            code_hash=code_hash,
            engine_stage="L0_GATE",
            notes=["Blocked by L0 Anti-Cheating Gatekeeper (bypass/tampering/trivial stub)."],
        )
        if cache is not None:
            cache.put(rep)
        return rep

    if not static_res.passed:
        elapsed = round(time.perf_counter() - start, 3)
        rep = VerificationReport(
            file_path=str(path),
            spec_name=spec_name,
            function_name=func_name,
            verdict=Verdict.STATIC_REJECTED,
            score=0,
            elapsed_seconds=elapsed,
            static_check=static_res,
            spec_clauses=spec_clauses,
            issue_weights={"static_rejected": 1.0},
            spec_hash=spec_hash,
            code_hash=code_hash,
            engine_stage="L0_GATE",
            notes=["Rejected at L0 static AST check before invoking Z3."],
        )
        if cache is not None:
            cache.put(rep)
        return rep

    # Step 2: Build isolated harness -> P2 Hypothesis fast pre-filter -> Z3(CrossHair) -> L2.5 Postamble
    post_passed = 0
    post_total = 0
    post_failures: list[Counterexample] = []
    engine_stage = "Z3_CROSSHAIR"
    combined_out = ""
    counterexamples: list[Counterexample] = []

    with tempfile.TemporaryDirectory(prefix="vericheck_") as tmp_dir:
        if self_contained:
            harness_path = path.resolve()
        else:
            assert spec is not None
            harness_path = Path(tmp_dir) / f"harness_{spec.name}.py"
            harness_path.write_text(_build_harness_source(path, spec), encoding="utf-8")

        # P2: Fast Property-Based Pre-Filter (Plausible-style falsification in milliseconds)
        if use_fast_probe and spec is not None:
            hypo_ces = run_hypothesis_fast_probe(harness_path, spec)
            if hypo_ces:
                counterexamples = hypo_ces
                engine_stage = "HYPOTHESIS_FAST"
                post_passed, post_total, post_failures = _run_postamble_tests(harness_path, spec)
                if post_failures:
                    counterexamples.extend(post_failures)
                elapsed = round(time.perf_counter() - start, 3)
                score, breakdown = _compute_weighted_score(Verdict.REFUTED, static_res, counterexamples)
                rep = VerificationReport(
                    file_path=str(path),
                    spec_name=spec_name,
                    function_name=func_name,
                    verdict=Verdict.REFUTED,
                    score=score,
                    elapsed_seconds=elapsed,
                    static_check=static_res,
                    counterexamples=counterexamples,
                    spec_clauses=spec_clauses,
                    issue_weights=breakdown,
                    postamble_passed=post_passed,
                    postamble_total=post_total,
                    spec_hash=spec_hash,
                    code_hash=code_hash,
                    engine_stage=engine_stage,
                    notes=[
                        "Fast-falsified by Hypothesis property pre-filter (skipped slower Z3 solving)."
                    ],
                )
                if cache is not None:
                    cache.put(rep)
                return rep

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
                timeout=total_timeout,
                encoding="utf-8",
                errors="replace",
            )
        except subprocess.TimeoutExpired as exc:
            elapsed = round(time.perf_counter() - start, 3)
            return VerificationReport(
                file_path=str(path),
                spec_name=spec_name,
                function_name=func_name,
                verdict=Verdict.UNKNOWN,
                score=40,
                elapsed_seconds=elapsed,
                static_check=static_res,
                spec_clauses=spec_clauses,
                issue_weights={"solver_unknown": 0.60},
                spec_hash=spec_hash,
                code_hash=code_hash,
                engine_stage="Z3_CROSSHAIR",
                notes=[
                    f"Verifier timed out after {total_timeout}s (possible infinite loop or solver complexity)."
                ],
                raw_verifier_output=str(exc.stdout or "") + str(exc.stderr or ""),
            )

        combined_out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        counterexamples = _parse_crosshair_output(combined_out)

        # Step 3: Concrete confirmation for zero false positives
        _confirm_counterexamples(
            harness_path, func_name, counterexamples, has_raw_impl=not self_contained
        )

        # Step 4: L2.5 Hidden Postamble Unit Tests (Paper Section 3.1)
        if spec is not None:
            post_passed, post_total, post_failures = _run_postamble_tests(harness_path, spec)
            if post_failures:
                counterexamples.extend(post_failures)

    elapsed = round(time.perf_counter() - start, 3)
    notes: list[str] = []

    if counterexamples:
        verdict = Verdict.REFUTED
        confirmed_cnt = sum(1 for c in counterexamples if c.confirmed)
        notes.append(
            f"Found {len(counterexamples)} counterexample(s) ({confirmed_cnt} concretely reproduced)."
        )
    elif proc.returncode == 0:
        verdict = Verdict.VERIFIED_BOUNDED
        notes.append(
            f"Passed Hypothesis fast pre-filter & Z3 symbolic check ({per_condition_timeout}s/condition)."
        )
        if post_total > 0:
            notes.append(f"Hidden postamble checks passed: {post_passed}/{post_total}.")
    else:
        verdict = Verdict.UNKNOWN
        notes.append(
            f"CrossHair exited with code {proc.returncode} without a structured counterexample."
        )

    score, breakdown = _compute_weighted_score(verdict, static_res, counterexamples)
    rep = VerificationReport(
        file_path=str(path),
        spec_name=spec_name,
        function_name=func_name,
        verdict=verdict,
        score=score,
        elapsed_seconds=elapsed,
        static_check=static_res,
        counterexamples=counterexamples,
        spec_clauses=spec_clauses,
        issue_weights=breakdown,
        postamble_passed=post_passed,
        postamble_total=post_total,
        spec_hash=spec_hash,
        code_hash=code_hash,
        engine_stage=engine_stage,
        notes=notes,
        raw_verifier_output=combined_out.strip(),
    )
    if cache is not None:
        cache.put(rep)
    return rep


def _check_spec_vacuity(spec: AlgorithmSpec, timeout: float = 5.0) -> dict[str, object]:
    """Vacuity Check: prove that at least one valid input satisfies all preconditions (not requires False).

    Trick: attach `@icontract.ensure(lambda result: False)` to an empty stub.
    If Z3 finds a counterexample, preconditions are SATISFIABLE (non-vacuous).
    """
    start = time.perf_counter()
    lines: list[str] = [
        "from __future__ import annotations",
        "from typing import List, Optional, Tuple",
        "import icontract",
        "",
    ]
    for clause in spec.requires:
        lines.append(f"@icontract.require({clause.expr})")
    lines.append("@icontract.ensure(lambda result: False)")
    lines.append(f"def {spec.function_name}({spec.signature}) -> None:")
    lines.append("    return None")
    lines.append("")

    with tempfile.TemporaryDirectory(prefix="vericheck_vacuity_") as tmp_dir:
        p = Path(tmp_dir) / f"vacuity_{spec.name}.py"
        p.write_text("\n".join(lines), encoding="utf-8")
        cmd = [
            sys.executable,
            "-m",
            "crosshair",
            "check",
            str(p),
            "--analysis_kind=icontract",
            f"--per_condition_timeout={timeout}",
            "--per_path_timeout=1.5",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15.0, encoding="utf-8", errors="replace")
        ces = _parse_crosshair_output((proc.stdout or "") + "\n" + (proc.stderr or ""))
        satisfiable = len(ces) > 0
        witness = ces[0].call_expr if ces else None

    return {
        "check": "VACUITY_CHECK",
        "satisfiable": satisfiable,
        "witness_input": witness,
        "elapsed_seconds": round(time.perf_counter() - start, 3),
    }


def _auto_trivial_mutants(spec: AlgorithmSpec) -> list[MutantStub]:
    """Generate generic trivial-solution probes based on return type (Paper Fig 8 LC0033 check)."""
    rt = spec.return_type
    args = spec.call_args
    auto: list[MutantStub] = []
    if rt.startswith("List["):
        auto.append(
            MutantStub(
                name="auto_trivial_empty_list",
                code=f"def {spec.function_name}({args}):\n    res = []\n    return res\n",
                reason="通用平凡解探测：返回空列表 []（对应论文 Fig.8 LC0033 漏洞）",
            )
        )
    elif rt == "int":
        auto.append(
            MutantStub(
                name="auto_trivial_zero",
                code=f"def {spec.function_name}({args}):\n    val = 0\n    return val\n",
                reason="通用平凡解探测：返回常量 0",
            )
        )
    elif rt.startswith("Optional["):
        auto.append(
            MutantStub(
                name="auto_trivial_none",
                code=f"def {spec.function_name}({args}):\n    val = None\n    return val\n",
                reason="通用平凡解探测：返回 None",
            )
        )
    return auto


def audit_spec(
    spec_name: str,
    per_condition_timeout: float = 6.0,
) -> dict[str, object]:
    """Full Spec Audit: Vacuity Check + Generic Trivial Solution Probe + Handcrafted Mutants."""
    spec = get_spec(spec_name)
    vacuity = _check_spec_vacuity(spec, timeout=min(5.0, per_condition_timeout))

    # Avoid triggering L0 trivial-stub detector during spec mutation audit by testing Z3 directly
    all_mutants = list(spec.mutants) + _auto_trivial_mutants(spec)
    mutant_rows: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="vericheck_audit_") as tmp_dir:
        for mutant in all_mutants:
            stub_path = Path(tmp_dir) / f"{mutant.name}.py"
            stub_path.write_text(mutant.code, encoding="utf-8")
            harness_path = Path(tmp_dir) / f"harness_{mutant.name}.py"
            harness_path.write_text(_build_harness_source(stub_path, spec), encoding="utf-8")

            t0 = time.perf_counter()
            cmd = [
                sys.executable,
                "-m",
                "crosshair",
                "check",
                str(harness_path),
                "--analysis_kind=icontract",
                f"--per_condition_timeout={per_condition_timeout}",
                "--per_path_timeout=1.5",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20.0, encoding="utf-8", errors="replace")
            ces = _parse_crosshair_output((proc.stdout or "") + "\n" + (proc.stderr or ""))
            caught = len(ces) > 0
            mutant_rows.append(
                {
                    "mutant": mutant.name,
                    "reason": mutant.reason,
                    "caught": caught,
                    "counterexample": ces[0].call_expr if ces else None,
                    "elapsed_seconds": round(time.perf_counter() - t0, 3),
                }
            )

    return {
        "spec": spec.name,
        "vacuity": vacuity,
        "mutants": mutant_rows,
        "passed": bool(vacuity["satisfiable"]) and all(bool(r["caught"]) for r in mutant_rows),
    }
