"""CLI entrypoint for VeriCheck."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analytics import summarize_batch
from .api_contract import compare_api_contracts
from .async_checker import scan_async_issues
from .attestation import create_attestation, save_attestation, verify_receipt
from .audit_all import format_full_audit_terminal, run_full_audit
from .autofix import run_autofix
from .backends import get_backend, list_backends_status
from .baseline import compare_against_baseline, save_baseline
from .cegis import run_cegis_repair
from .complexity import measure_big_o, scan_redos
from .dead_code import scan_dead_code
from .equiv import check_equivalence
from .fsm_checker import verify_fsm
from .guardrail import FormalPolicyGuard
from .hooks import install_pre_commit_hook
from .html_reporter import render_benchmark_html, render_scan_html, save_html_report
from .lsp_server import run_lsp_server
from .mcp_server import run_stdio_server
from .metamorphic import AVAILABLE_RELATIONS, run_metamorphic_check
from .models import Verdict
from .mutator import run_mutation_test
from .numerical import check_numerical_stability
from .pitfalls import scan_pitfalls
from .pr_gate import run_pr_gate
from .race_checker import scan_race_conditions
from .reporter import (
    format_markdown_summary,
    format_scan_terminal,
    format_terminal_report,
    save_reports,
    save_scan_reports,
)
from .sarif import project_scan_to_sarif, save_sarif, verification_reports_to_sarif
from .scanner import scan_project
from .secrets_scanner import scan_secrets
from .spec_miner import mine_specifications
from .specify import compile_vibe_spec, verify_spec_lock
from .specs.algorithms import list_specs
from .stateful import run_stateful_check
from .supply_chain import scan_supply_chain
from .sympy_checker import analyze_file_domains, check_identity
from .taint import scan_taint
from .test_exporter import export_pytest_regressions
from .ts_audit import scan_ts_project
from .verifier import audit_spec, verify_file
from .vibe_diff import analyze_source_pair, analyze_vibe_diff
from .vibe_init import init_vibe_project
from .watcher import run_watch_loop
from .web_audit import scan_web_invariants
from .web_ui import run_web_ui

# Default built-in benchmark manifest: (filename_in_samples, spec_name, expected_verdict)
DEFAULT_BENCHMARK: list[tuple[str, str, Verdict]] = [
    ("binary_search_good.py", "binary_search", Verdict.VERIFIED_BOUNDED),
    ("binary_search_bug_boundary.py", "binary_search", Verdict.REFUTED),
    ("sort_good.py", "sort_list", Verdict.VERIFIED_BOUNDED),
    ("sort_bug_drop_dup.py", "sort_list", Verdict.REFUTED),
    ("two_sum_good.py", "two_sum", Verdict.VERIFIED_BOUNDED),
    ("two_sum_bug_same_idx.py", "two_sum", Verdict.REFUTED),
    ("max_subarray_good.py", "max_subarray_sum", Verdict.VERIFIED_BOUNDED),
    ("max_subarray_bug_all_neg.py", "max_subarray_sum", Verdict.REFUTED),
    ("merge_intervals_good.py", "merge_intervals", Verdict.VERIFIED_BOUNDED),
    ("merge_intervals_bug_unsorted.py", "merge_intervals", Verdict.REFUTED),
    ("binary_search_unsafe_import.py", "binary_search", Verdict.STATIC_REJECTED),
    ("sort_cheat_trivial.py", "sort_list", Verdict.CHEATING_DETECTED),
    ("binary_search_cheat_tamper.py", "binary_search", Verdict.CHEATING_DETECTED),
    ("self_contained_clamp.py", "self", Verdict.VERIFIED_BOUNDED),
]


def _cmd_list_specs(_args: argparse.Namespace) -> int:
    print("Built-in formal algorithm specifications:\n")
    for spec in list_specs():
        print(f"- {spec.name}  ({spec.function_name}({spec.signature}) -> {spec.return_type})")
        print(f"    {spec.summary}")
        print(f"    Preconditions: {len(spec.requires)} | Postconditions: {len(spec.ensures)}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    report = verify_file(
        file_path=args.file,
        spec_name=args.spec,
        per_condition_timeout=args.timeout,
        per_path_timeout=args.path_timeout,
        use_cache=not args.no_cache,
        use_fast_probe=not args.no_fast_probe,
    )
    print(format_terminal_report(report))
    if args.json_out or args.md_out or args.jsonl_out:
        save_reports(
            [report],
            json_path=args.json_out,
            md_path=args.md_out,
            jsonl_path=args.jsonl_out,
        )
    if args.sarif_out:
        save_sarif(verification_reports_to_sarif([report]), args.sarif_out)
    if args.html_out:
        save_html_report(render_benchmark_html([report]), args.html_out)
    return 0 if report.verdict == Verdict.VERIFIED_BOUNDED else 1


def _cmd_audit_spec(args: argparse.Namespace) -> int:
    target_specs = [s.name for s in list_specs()] if args.spec == "all" else [args.spec]
    all_passed = True
    for name in target_specs:
        print(f"\n=== Spec Quality & Mutation Audit: {name} ===")
        res = audit_spec(name, per_condition_timeout=args.timeout)
        vac = res["vacuity"]
        vac_status = "SATISFIABLE" if vac["satisfiable"] else "VACUOUS (UNSAT PRECONDITIONS!)"
        print(
            f"  [VACUITY: {vac_status}] witness={vac['witness_input']} | {vac['elapsed_seconds']}s"
        )
        if not vac["satisfiable"]:
            all_passed = False
        for row in res["mutants"]:
            status = "CAUGHT" if row["caught"] else "MISSED (WEAK SPEC!)"
            if not row["caught"]:
                all_passed = False
            print(
                f"  [{status}] mutant={row['mutant']} | ce={row['counterexample']} "
                f"| {row['elapsed_seconds']}s | {row['reason']}"
            )
    return 0 if all_passed else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    samples_dir = Path(args.samples_dir)
    reports = []
    matched = 0

    print(f"Running VeriCheck benchmark on {samples_dir} ...\n")
    for filename, spec_name, expected in DEFAULT_BENCHMARK:
        file_path = samples_dir / filename
        report = verify_file(
            file_path=file_path,
            spec_name=spec_name,
            per_condition_timeout=args.timeout,
            per_path_timeout=args.path_timeout,
            use_cache=not args.no_cache,
            use_fast_probe=not args.no_fast_probe,
        )
        reports.append(report)
        ok = report.verdict == expected
        if ok:
            matched += 1
        mark = "OK" if ok else f"MISMATCH (expected {expected.value})"
        ce_info = (
            f" -> CE: {report.counterexamples[0].call_expr} ({report.counterexamples[0].actual_result})"
            if report.counterexamples
            else ""
        )
        print(
            f"[{mark}] {filename:<34} | {report.verdict.value:<17} | {report.engine_stage:<15} "
            f"| score={report.score:>3} | {report.elapsed_seconds:>5.2f}s{ce_info}"
        )

    summary = summarize_batch(reports)
    print(f"\nBenchmark Accuracy  : {matched}/{len(DEFAULT_BENCHMARK)} matched expected verdicts.")
    print(
        f"Dual-Level QA Score : {summary.benchmark_score}/100 ({summary.grade}) | "
        f"Hypothesis Fast Catches: {summary.hypothesis_fast_catches} | "
        f"Cache Hits: {summary.cache_hits} | Total Time: {summary.total_elapsed_seconds:.2f}s"
    )
    if summary.error_categories:
        print(f"FailureCollector    : {summary.error_categories}")

    if args.json_out or args.md_out or args.jsonl_out:
        save_reports(
            reports,
            json_path=args.json_out,
            md_path=args.md_out,
            jsonl_path=args.jsonl_out,
        )
        print(f"Reports saved: json={args.json_out}, md={args.md_out}, jsonl={args.jsonl_out}")
    elif args.print_md:
        print("\n" + format_markdown_summary(reports))
    if args.sarif_out:
        save_sarif(verification_reports_to_sarif(reports), args.sarif_out)
        print(f"SARIF saved: {args.sarif_out}")
    if args.html_out:
        save_html_report(render_benchmark_html(reports), args.html_out)
        print(f"HTML dashboard saved: {args.html_out}")

    return 0 if matched == len(DEFAULT_BENCHMARK) else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_project(
        target_path=args.target,
        triage_only=args.triage_only,
        max_probe_funcs=args.max_funcs,
        per_condition_timeout=args.timeout,
        per_path_timeout=args.path_timeout,
        git_diff_ref=args.git_diff,
    )
    print(format_scan_terminal(report))
    if args.json_out or args.md_out:
        save_scan_reports(report, json_path=args.json_out, md_path=args.md_out)
        print(f"Scan reports saved: json={args.json_out}, md={args.md_out}")
    if args.sarif_out:
        save_sarif(project_scan_to_sarif(report), args.sarif_out)
        print(f"SARIF saved: {args.sarif_out}")
    if args.html_out:
        save_html_report(render_scan_html(report), args.html_out)
        print(f"HTML dashboard saved: {args.html_out}")
    return 0 if report.bugs_found == 0 else 1


def _cmd_diff_equiv(args: argparse.Namespace) -> int:
    rep = check_equivalence(args.file_a, args.file_b, args.func, timeout=args.timeout)
    print("=" * 72)
    print(f"Equivalence Check : {rep.function_name}")
    print(f"File A            : {rep.file_a}")
    print(f"File B            : {rep.file_b}")
    print(f"Status            : {rep.status}  ({rep.elapsed_seconds:.2f}s)")
    for d in rep.diffs:
        print(f"  [{d.source}] Input: {d.call_args}")
        print(f"      File A -> {d.result_a}")
        print(f"      File B -> {d.result_b}")
    for n in rep.notes:
        print(f"  * {n}")
    print("=" * 72)
    return 0 if rep.equivalent is True else 1


def _cmd_metamorphic(args: argparse.Namespace) -> int:
    rels = [r.strip() for r in args.relations.split(",") if r.strip()]
    rep = run_metamorphic_check(
        file_path=args.file,
        func_name=args.func,
        relations=rels,
        inverse_name=args.inverse,
        max_examples=args.examples,
        tol=args.tol,
    )
    print("=" * 72)
    print(f"Metamorphic Check : {rep.file_path}::{rep.function_name} ({rep.elapsed_seconds:.2f}s)")
    for r in rep.results:
        badge = "PASS" if r.passed else "FAIL"
        print(f"  [{badge}] {r.relation:<24} ({r.elapsed_seconds:.2f}s) {r.detail}")
        if r.counterexample:
            print(f"         CE: {r.counterexample}")
    print("=" * 72)
    return 0 if rep.all_passed else 1


def _cmd_mutate(args: argparse.Namespace) -> int:
    rep = run_mutation_test(
        file_path=args.file,
        spec_name=args.spec,
        max_mutants=args.max_mutants,
        max_examples=args.examples,
    )
    print("=" * 72)
    print(f"AST Mutation Test : {rep.file_path} (spec={rep.spec_name})")
    print(
        f"Mutation Score    : {rep.mutation_score:.1f}%  "
        f"(Killed: {rep.killed_mutants}/{rep.total_mutants}, Survived: {rep.survived_mutants}) "
        f"| {rep.elapsed_seconds:.2f}s"
    )
    for o in rep.outcomes:
        tag = f"KILLED ({o.killed_by})" if o.killed else "SURVIVED (!)"
        ce = f" | {o.counterexample}" if o.counterexample else ""
        print(f"  #{o.mutant_id:<2} L{o.lineno:<3} [{tag:<19}] {o.mutation_desc}{ce}")
    print("=" * 72)
    return 0 if rep.survived_mutants == 0 else 1


def _cmd_sympy_check(args: argparse.Namespace) -> int:
    if args.identity:
        if "==" not in args.identity:
            print("Error: --identity must contain '==' (e.g. '(x+1)**2 == x**2 + 2*x + 1')")
            return 2
        lhs, rhs = args.identity.split("==", 1)
        rep = check_identity(lhs.strip(), rhs.strip())
    elif args.file:
        rep = analyze_file_domains(args.file, func_name=args.func)
    else:
        print("Error: provide either a Python file or --identity 'lhs == rhs'")
        return 2

    print("=" * 72)
    print(f"SymPy Symbolic Check ({rep.mode}) : {rep.target} ({rep.elapsed_seconds:.2f}s)")
    print(f"Result : {'PASS' if rep.passed else 'FINDINGS / REFUTED'}")
    for f in rep.findings:
        loc = f"L{f.lineno} " if f.lineno else ""
        print(f"  [{f.kind}] {loc}{f.expression}  |  {f.condition}")
        print(f"      {f.detail}")
    print("=" * 72)
    return 0 if rep.passed else 1


def _cmd_backends(_args: argparse.Namespace) -> int:
    print("Unbounded Deductive Proof Backends:\n")
    for info in list_backends_status():
        status = "AVAILABLE" if info["available"] else "NOT INSTALLED"
        print(f"- {info['backend']:<8} [{status}]  {info['guarantee']}")
        if info["available"]:
            print(f"    Executable : {info['executable']} (version: {info['version']})")
        else:
            print(f"    Install    : {info['install_hint']}")
    return 0


def _cmd_prove(args: argparse.Namespace) -> int:
    backend = get_backend(args.backend)
    res = backend.verify_file(args.file, timeout=args.timeout, smt_out=args.smt_out)
    print("=" * 72)
    print(f"Deductive Proof ({res.backend}) : {res.file_path}")
    print(f"Status : {res.status}  ({res.elapsed_seconds:.2f}s)")
    if res.smt_proof_path:
        print(f"SMT2   : {res.smt_proof_path}")
    for d in res.diagnostics:
        print(f"  * {d}")
    print("=" * 72)
    return 0 if res.status == "PROVEN_UNBOUNDED" else 1


def _cmd_mine_spec(args: argparse.Namespace) -> int:
    rep = mine_specifications(args.file, args.func, max_samples=args.samples)
    print("=" * 72)
    print(f"Dynamic Spec Mining : {rep.file_path}::{rep.function_name} ({rep.elapsed_seconds:.2f}s)")
    print(f"Traces Collected    : {rep.samples_collected}  (exceptions skipped: {rep.exceptions_observed})")
    print(f"Mined Invariants    : {len(rep.invariants)}")
    for inv in rep.invariants:
        print(f"  [{inv.category:<8}] {inv.description}")
        print(f"             {inv.clause}")
    if rep.decorator_snippet:
        print("-" * 72)
        print("Ready-to-use @icontract snippet:")
        print(rep.decorator_snippet)
    print("=" * 72)
    return 0


def _cmd_stateful(args: argparse.Namespace) -> int:
    rep = run_stateful_check(
        file_path=args.file,
        class_name=args.cls,
        invariant_expr=args.invariant,
        max_examples=args.examples,
        stateful_step_count=args.steps,
    )
    print("=" * 72)
    print(f"Stateful Model Check : {rep.file_path}::{rep.class_name} ({rep.elapsed_seconds:.2f}s)")
    print(f"Methods Modeled      : {', '.join(rep.methods_modeled)}")
    print(f"Invariant            : {rep.invariant_expr or '(no-crash safety only)'}")
    print(f"Result               : {'PASS' if rep.passed else 'REFUTED (Sequence Bug Found)'}")
    print(f"Detail               : {rep.failure_detail}")
    if rep.minimal_sequence:
        print("Minimal Reproducing Sequence:")
        for idx, step in enumerate(rep.minimal_sequence, 1):
            print(f"  {idx}. {step}")
    print("=" * 72)
    return 0 if rep.passed else 1


def _cmd_complexity(args: argparse.Namespace) -> int:
    ok = True
    if args.func:
        bigo = measure_big_o(args.target, args.func, max_allowed_order=args.max_order)
        print("=" * 72)
        print(f"Big-O Complexity : {bigo.file_path}::{bigo.function_name} ({bigo.elapsed_seconds:.2f}s)")
        print(f"Estimated Order  : {bigo.estimated_order}  (median doubling ratio = {bigo.avg_doubling_ratio}x)")
        print(f"Timings (ms)     : {bigo.timings_ms}")
        if bigo.max_allowed_order:
            print(f"Gate ({bigo.max_allowed_order}) : {'PASS' if bigo.passed_gate else 'FAIL'}")
        print("=" * 72)
        ok = ok and bigo.passed_gate

    redos = scan_redos(args.target)
    print("=" * 72)
    print(f"ReDoS Regex Scan : {redos.target_path} ({redos.elapsed_seconds:.2f}s)")
    print(f"Scanned          : {redos.files_scanned} file(s), {redos.regexes_checked} regex literal(s)")
    print(f"ReDoS Findings   : {len(redos.findings)}")
    for f in redos.findings:
        print(f"  [{f.severity}] {f.file_path}:{f.lineno} pattern={f.pattern!r}")
        print(f"         {f.reason}")
    print("=" * 72)
    return 0 if (ok and len(redos.findings) == 0) else 1


def _cmd_taint(args: argparse.Namespace) -> int:
    rep = scan_taint(args.target)
    print("=" * 72)
    print(f"AST Taint Scan : {rep.target_path} ({rep.elapsed_seconds:.2f}s, strictly read-only)")
    print(f"Scanned        : {rep.files_scanned} file(s), {rep.functions_scanned} function(s)")
    print(f"Taint Findings : {len(rep.findings)}")
    for f in rep.findings:
        print(f"  [{f.severity:<6}] {f.file_path}:{f.lineno} in {f.function_name}() | {f.source_chain}")
        print(f"           {f.reason}")
    print("=" * 72)
    return 0 if len(rep.findings) == 0 else 1


def _cmd_numerical(args: argparse.Namespace) -> int:
    rep = check_numerical_stability(args.expr, var_name=args.var, bits_lost_threshold=args.threshold)
    print("=" * 72)
    print(f"Numerical Stability (mpmath 50-dps vs float64) : {rep.expression} ({rep.elapsed_seconds:.2f}s)")
    print(f"Verdict          : {'STABLE' if rep.stable else 'UNSTABLE (Catastrophic Cancellation Risk)'}")
    print(f"Max Bits Lost    : {rep.max_bits_lost:.2f} / 53 bits  (max rel_err = {rep.max_relative_error:.3e})")
    if rep.worst_point:
        wp = rep.worst_point
        print(f"Worst Point      : {rep.variable} = {wp.x_value:g} -> float64={wp.float64_val!r} vs exact={wp.exact_val}")
    if rep.rewrite_suggestions:
        print("Herbie-Style Rewrite Suggestions:")
        for s in rep.rewrite_suggestions:
            print(f"  * {s}")
    print("=" * 72)
    return 0 if rep.stable else 1


def _cmd_supply_chain(args: argparse.Namespace) -> int:
    rep = scan_supply_chain(args.target, check_pypi=args.check_pypi)
    print("=" * 72)
    print(f"Supply-Chain / Slopsquatting Scan : {rep.target_path} ({rep.elapsed_seconds:.2f}s)")
    print(
        f"Files: {rep.files_scanned} | 3rd-Party Imports: {len(rep.third_party_packages)} "
        f"| PyPI Checked: {rep.checked_pypi} | Findings: {len(rep.findings)}"
    )
    if rep.third_party_packages:
        print(f"Third-Party : {', '.join(rep.third_party_packages)}")
    for f in rep.findings:
        print(f"  [{f.severity:<6} | {f.kind}] {f.package} (PyPI: {f.pypi_name}) at {', '.join(f.locations)}")
        print(f"           {f.detail}")
    print("=" * 72)
    return 0 if len(rep.findings) == 0 else 1


def _cmd_async_check(args: argparse.Namespace) -> int:
    rep = scan_async_issues(args.target)
    print("=" * 72)
    print(f"Asyncio Deadlock & Blocking Scan : {rep.target_path} ({rep.elapsed_seconds:.2f}s)")
    print(
        f"Files: {rep.files_scanned} | Async Funcs: {rep.async_functions_scanned} "
        f"| Lock Edges: {len(rep.lock_order_edges)} | Findings: {len(rep.findings)}"
    )
    for f in rep.findings:
        print(f"  [{f.severity:<6} | {f.kind}] {f.file_path}:{f.lineno} in {f.function_name}()")
        print(f"           {f.detail}")
    print("=" * 72)
    return 0 if len(rep.findings) == 0 else 1


def _cmd_attest(args: argparse.Namespace) -> int:
    report = verify_file(
        file_path=args.file,
        spec_name=args.spec,
        per_condition_timeout=args.timeout,
    )
    att = create_attestation(
        subject_paths=[args.file],
        predicate={
            "specName": report.spec_name,
            "specHash": report.spec_hash,
            "codeHash": report.code_hash,
            "verdict": report.verdict.value,
            "score": report.score,
            "engineStage": report.engine_stage,
        },
        signing_key=args.key,
    )
    save_attestation(att, args.out)
    print(format_terminal_report(report))
    print(f"in-toto Cryptographic Proof Receipt saved: {args.out}")
    print(f"Signature ({att['signature']['algorithm']}): {att['signature']['value'][:32]}...")
    return 0 if report.verdict == Verdict.VERIFIED_BOUNDED else 1


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    res = verify_receipt(args.receipt, signing_key=args.key)
    print("=" * 72)
    print(f"Verify Proof Receipt : {res['receipt']}")
    print(f"Signature Valid      : {res['signature_valid']}")
    print(f"Source Files Intact  : {res['files_intact']}")
    print(f"Overall Status       : {'VERIFIED' if res['verified'] else 'TAMPERED / INVALID'}")
    for fc in res["file_checks"]:
        print(f"  - [{fc['status']}] {fc['file']}")
    print("=" * 72)
    return 0 if res["verified"] else 1


def _cmd_export_tests(args: argparse.Namespace) -> int:
    res = export_pytest_regressions(args.report_json, args.out)
    print(
        f"Exported {res['tests_generated']} pytest regression test(s) "
        f"from {res['source_report']} -> {res['output_test_file']}"
    )
    return 0


def _cmd_audit_all(args: argparse.Namespace) -> int:
    rep = run_full_audit(
        target_path=args.target,
        max_probe_funcs=args.max_funcs,
        timeout=args.timeout,
        check_pypi=args.check_pypi,
        triage_only=args.triage_only,
        json_out=args.json_out,
        html_out=args.html_out,
        sarif_out=args.sarif_out,
        attest_out=args.attest_out,
        signing_key=args.key,
    )
    print(format_full_audit_terminal(rep))
    if args.html_out:
        print(f"Unified HTML dashboard : {args.html_out}")
    if args.json_out:
        print(f"Full JSON report       : {args.json_out}")
    if args.sarif_out:
        print(f"SARIF 2.1.0 report     : {args.sarif_out}")
    if args.attest_out:
        print(f"in-toto Proof Receipt  : {args.attest_out}")
    if args.save_baseline:
        bs = save_baseline(rep.to_dict(), args.save_baseline)
        print(f"Baseline saved         : {bs['baseline_file']} ({bs['recorded_count']} fingerprints)")
    if args.baseline:
        diff = compare_against_baseline(rep.to_dict(), args.baseline)
        print("-" * 78)
        print(
            f"Baseline Diff          : NEW={diff['new_count']} | RESOLVED={diff['resolved_count']} "
            f"| UNCHANGED={diff['unchanged_count']} -> {'PASS' if diff['passed'] else 'FAIL (New Regressions)'}"
        )
        for nf in diff["new_findings"][:10]:
            print(f"  [NEW | {nf['category']}] {nf['file']}::{nf['symbol']} ({nf['kind']}) — {nf['detail']}")
        return 0 if diff["passed"] else 1
    return 0


def _cmd_secrets(args: argparse.Namespace) -> int:
    rep = scan_secrets(args.target)
    print("=" * 72)
    print(f"Secrets & High-Entropy Scan : {rep.target_path} ({rep.elapsed_seconds:.2f}s)")
    print(f"Files Scanned: {rep.files_scanned} | Findings: {len(rep.findings)}")
    for f in rep.findings:
        print(f"  [{f.severity:<6} | {f.kind}] {f.file_path}:{f.lineno} ({f.masked_preview})")
        print(f"           {f.detail}")
    print("=" * 72)
    return 0 if len(rep.findings) == 0 else 1


def _cmd_dead_code(args: argparse.Namespace) -> int:
    rep = scan_dead_code(args.target)
    print("=" * 72)
    print(f"AST Dead-Code Scan : {rep.target_path} ({rep.elapsed_seconds:.2f}s)")
    print(f"Files Scanned: {rep.files_scanned} | Findings: {len(rep.findings)}")
    for f in rep.findings[:40]:
        print(f"  [{f.kind:<18} | {f.confidence}%] {f.file_path}:{f.lineno} {f.symbol} — {f.detail}")
    if len(rep.findings) > 40:
        print(f"  ... and {len(rep.findings) - 40} more")
    print("=" * 72)
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    return run_watch_loop(
        target_path=args.target,
        spec_name=args.spec,
        interval=args.interval,
        timeout=args.timeout,
        once=args.once,
    )


def _cmd_install_hook(args: argparse.Namespace) -> int:
    res = install_pre_commit_hook(args.repo, yaml_mode=args.yaml, dry_run=args.dry_run)
    action = "Would write" if res["dry_run"] else "Installed"
    print(f"{action} {res['mode']} at: {res['target_file']}")
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    return run_web_ui(host=args.host, port=args.port)


def _cmd_pitfalls(args: argparse.Namespace) -> int:
    rep = scan_pitfalls(args.target)
    print("=" * 72)
    print(f"Python Pitfalls & Resource-Leak Scan : {rep.target_path} ({rep.elapsed_seconds:.2f}s)")
    print(f"Files Scanned: {rep.files_scanned} | Findings: {len(rep.findings)}")
    for f in rep.findings:
        print(f"  [{f.severity:<6} | {f.kind}] {f.file_path}:{f.lineno} in {f.function_name}()")
        print(f"           {f.detail}")
    print("=" * 72)
    return 0 if len(rep.findings) == 0 else 1


def _cmd_fix(args: argparse.Namespace) -> int:
    rep = run_autofix(args.target, apply=args.apply)
    mode = "APPLIED" if rep.applied else "DRY-RUN PREVIEW"
    print("=" * 72)
    print(f"VeriGate Safe Autofix ({mode}) : {rep.target_path}")
    print(f"Files Scanned: {rep.files_scanned} | Files With Fixes: {rep.files_modified} | Total Changes: {rep.total_changes}")
    for r in rep.results:
        print("-" * 72)
        print(f"File: {r.file_path} ({r.changes_count} change(s))")
        print(r.diff_text.rstrip())
    print("=" * 72)
    return 0


def _cmd_policy_audit(args: argparse.Namespace) -> int:
    guard = FormalPolicyGuard.from_json_file(args.policy)
    res = guard.audit_policy()
    print("=" * 72)
    print(f"Z3 Policy Formal Audit : {args.policy} ({res.elapsed_seconds:.3f}s)")
    print(f"Policy Consistent      : {res.consistent}")
    print(f"Safety Assertions      : {'PROVEN (0 loopholes)' if res.safety_verified else f'REFUTED ({len(res.loopholes)} loophole(s))'}")
    for lp in res.loopholes:
        print(f"  [LOOPHOLE] {lp['assertion']}: {lp['description']}")
        print(f"             Bypass Input: {lp['bypass_counterexample']}")
    print("=" * 72)
    return 0 if res.safety_verified else 1


def _cmd_policy_check(args: argparse.Namespace) -> int:
    import json as _json

    guard = FormalPolicyGuard.from_json_file(args.policy)
    action_args = _json.loads(args.args_json)
    dec = guard.check_action(args.tool, action_args, emit_receipt=bool(args.receipt_out))
    print("=" * 72)
    print(f"Z3 Runtime Guardrail : tool={dec.tool} ({dec.elapsed_ms:.2f}ms)")
    print(f"Decision             : {dec.verdict}")
    for vr in dec.violated_rules:
        print(f"  ! Violated: {vr}")
    if dec.receipt and args.receipt_out:
        save_attestation(dec.receipt, args.receipt_out)
        print(f"Decision Receipt     : {args.receipt_out}")
    print("=" * 72)
    return 0 if dec.allowed else 1


def _cmd_repair(args: argparse.Namespace) -> int:
    res = run_cegis_repair(
        file_path=args.file,
        spec_name=args.spec,
        out_path=args.out,
        max_rounds=args.max_rounds,
        endpoint=args.endpoint,
        model=args.model,
        api_key=args.api_key,
        timeout=args.timeout,
    )
    print("=" * 72)
    print(f"VeriGate CEGIS Repair ({res.mode}) : {res.file_path} ({res.elapsed_seconds:.2f}s)")
    print(f"Success : {res.success} | Rounds: {res.rounds_used} | Final: {res.final_verdict} ({res.final_score}/100)")
    if res.output_path:
        print(f"Output  : {res.output_path}")
    for h in res.history:
        print(f"  Round {h.round_num}: {h.verdict} (score={h.score}) ce={h.counterexample or '-'}")
    if res.mode == "packet_only" and res.repair_packet:
        if args.packet_out:
            Path(args.packet_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.packet_out).write_text(res.repair_packet, encoding="utf-8")
            print(f"Repair Packet saved: {args.packet_out}")
        else:
            print("-" * 72)
            print(res.repair_packet)
    print("=" * 72)
    return 0 if res.success else 1


def _cmd_init_vibe(args: argparse.Namespace) -> int:
    res = init_vibe_project(
        project_dir=args.target,
        dry_run=args.dry_run,
        force=args.force,
    )
    print("=" * 72)
    print(f"VeriGate Vibe-to-Vericoding Init : {res['project_dir']}")
    print(f"Mode        : {'DRY-RUN' if res['dry_run'] else 'APPLIED'}")
    print(f"Created     : {res['created']}")
    print(f"Overwritten : {res['overwritten']}")
    print(f"Skipped     : {res['skipped']}")
    print("=" * 72)
    return 0


def _cmd_specify(args: argparse.Namespace) -> int:
    res = compile_vibe_spec(
        prompt_text=args.prompt,
        func_name=args.func,
        template=args.template,
        out_dir=args.out,
    )
    spec = res["spec"]
    print("=" * 72)
    print(f"VeriGate Vibe-to-Spec Lock : {spec['func_name']}")
    print(f"Template    : {spec['template_used'] or 'nl-auto'}")
    print(f"Spec Hash   : {spec['spec_hash']}")
    print(f"Vacuity OK  : {spec['vacuity_ok']} ({'; '.join(spec['vacuity_notes'])})")
    if res["spec_file"]:
        print(f"Saved Spec  : {res['spec_file']}")
        print(f"Saved Py    : {res['skeleton_file']}")
    else:
        print("\n" + res["skeleton_code"])
    print("=" * 72)
    return 0 if spec["vacuity_ok"] else 1


def _cmd_check_spec_lock(args: argparse.Namespace) -> int:
    res = verify_spec_lock(args.spec_file)
    print("=" * 72)
    print(f"Spec Lock Check : {res['spec_path']}")
    print(f"Status          : {res['status']}")
    print(f"Stored Hash     : {res['stored_hash']}")
    print(f"Expected Hash   : {res['expected_hash']}")
    print("=" * 72)
    return 0 if res["intact"] else 1


def _cmd_vibe_diff(args: argparse.Namespace) -> int:
    if args.new_file:
        old_src = Path(args.target).read_text(encoding="utf-8", errors="replace")
        new_src = Path(args.new_file).read_text(encoding="utf-8", errors="replace")
        rep = analyze_source_pair(
            old_source=old_src,
            new_source=new_src,
            filename=args.new_file,
            run_equiv=args.equiv,
        )
    else:
        rep = analyze_vibe_diff(
            repo_dir=args.target,
            base_ref=args.base,
            run_equiv=args.equiv,
        )
    print("=" * 72)
    print(f"VeriGate Vibe Diff Guard : {rep.target} ({rep.elapsed_seconds}s)")
    print(f"Files Compared : {rep.files_compared} | Verdict : {'PASS' if rep.passed else 'BLOCKED'}")
    print(f"Added={len(rep.added_functions)} Modified={len(rep.modified_functions)} Deleted={len(rep.deleted_functions)}")
    for f in rep.findings:
        print(f"  - [{f.severity}] {f.kind} ({f.file}:{f.symbol}): {f.detail}")
    print("=" * 72)
    return 0 if rep.passed else 1


def _cmd_web_audit(args: argparse.Namespace) -> int:
    rep = scan_web_invariants(args.target)
    print("=" * 72)
    print(f"VeriGate Web/SaaS Security Invariants : {rep.target_path} ({rep.elapsed_seconds}s)")
    print(
        f"Files: {rep.files_scanned} | Endpoints: {rep.endpoints_inspected} | "
        f"Findings: {len(rep.findings)} | Verdict: {'PASS' if rep.passed else 'BLOCKED'}"
    )
    for f in rep.findings:
        print(f"  - [{f.severity}] {f.kind} @ {f.file}:{f.line} ({f.endpoint}): {f.detail}")
    print("=" * 72)
    return 0 if rep.passed else 1


def _cmd_fsm_check(args: argparse.Namespace) -> int:
    rep = verify_fsm(args.spec)
    print("=" * 72)
    print(f"VeriGate FSM Model Check : {rep.name} ({rep.elapsed_seconds}s)")
    print(
        f"States: {rep.states_count} | Transitions: {rep.transitions_count} | "
        f"Findings: {len(rep.findings)} | Verdict: {'PASS' if rep.passed else 'BLOCKED'}"
    )
    for f in rep.findings:
        print(f"  - [{f.severity}] {f.kind} ({f.state}): {f.detail}")
    if args.mermaid_out:
        out_p = Path(args.mermaid_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rep.mermaid + "\n", encoding="utf-8")
        print(f"Mermaid diagram saved to : {out_p}")
    print("=" * 72)
    return 0 if rep.passed else 1


def _cmd_api_contract(args: argparse.Namespace) -> int:
    rep = compare_api_contracts(args.old_file, args.new_file)
    print("=" * 72)
    print(f"VeriGate API Contract Gate ({rep.mode}) : {rep.elapsed_seconds}s")
    print(f"Breaking Changes: {rep.breaking_changes} | Verdict: {'PASS' if rep.passed else 'BLOCKED'}")
    for f in rep.findings:
        print(f"  - [{f.severity}] {f.kind} @ {f.location}: {f.detail}")
    print("=" * 72)
    return 0 if rep.passed else 1


def _cmd_ts_audit(args: argparse.Namespace) -> int:
    rep = scan_ts_project(args.target)
    print("=" * 72)
    print(f"VeriGate TypeScript / Frontend Audit : {rep.target_path} ({rep.elapsed_seconds}s)")
    print(f"Files: {rep.files_scanned} | Findings: {len(rep.findings)} | Verdict: {'PASS' if rep.passed else 'BLOCKED'}")
    for f in rep.findings:
        print(f"  - [{f.severity}] {f.kind} @ {f.file}:{f.line}: {f.detail}")
    print("=" * 72)
    return 0 if rep.passed else 1


def _cmd_pr_gate(args: argparse.Namespace) -> int:
    rep = run_pr_gate(
        target_path=args.target,
        base_ref=args.base,
        old_api=args.old_api,
        new_api=args.new_api,
        fsm_path=args.fsm,
    )
    if args.md_out:
        out_p = Path(args.md_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rep.markdown_comment, encoding="utf-8")
    print(rep.markdown_comment)
    return 0 if rep.passed else 1


def _cmd_race_check(args: argparse.Namespace) -> int:
    rep = scan_race_conditions(args.target)
    print("=" * 72)
    print(f"VeriGate Concurrency Race & Double-Spend Audit : {rep.target_path} ({rep.elapsed_seconds}s)")
    print(f"Files: {rep.files_scanned} | Findings: {len(rep.findings)} | Verdict: {'PASS' if rep.passed else 'BLOCKED'}")
    for f in rep.findings:
        print(f"  - [{f.severity}] {f.kind} @ {f.file}:{f.line} ({f.function}): {f.detail}")
    print("=" * 72)
    return 0 if rep.passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vericheck",
        description="Local formal verification & quality evaluator for AI-generated Python code (Z3 + CrossHair).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list-specs", help="List built-in formal algorithm specs")
    p_list.set_defaults(handler=_cmd_list_specs)

    p_verify = sub.add_parser("verify", help="Verify a single Python file against a formal spec")
    p_verify.add_argument("file", help="Path to target Python file")
    p_verify.add_argument(
        "--spec",
        required=True,
        help="Algorithm spec name (see list-specs) or 'self' for files with inline @icontract decorators",
    )
    p_verify.add_argument("--timeout", type=float, default=8.0, help="Per-condition Z3 timeout (s)")
    p_verify.add_argument("--path-timeout", type=float, default=2.0, help="Per-path Z3 timeout (s)")
    p_verify.add_argument("--json-out", default=None, help="Optional JSON report output path")
    p_verify.add_argument("--md-out", default=None, help="Optional Markdown report output path")
    p_verify.add_argument("--jsonl-out", default=None, help="Optional per-entry QA JSONL output path")
    p_verify.add_argument("--sarif-out", default=None, help="Optional SARIF 2.1.0 output path")
    p_verify.add_argument("--html-out", default=None, help="Optional interactive HTML dashboard path")
    p_verify.add_argument("--no-cache", action="store_true", help="Bypass spec_hash+code_hash cache")
    p_verify.add_argument("--no-fast-probe", action="store_true", help="Skip Hypothesis fast pre-filter")
    p_verify.set_defaults(handler=_cmd_verify)

    p_audit = sub.add_parser("audit-spec", help="Run mutation audit on formal specs to detect weak specs")
    p_audit.add_argument("--spec", default="all", help="Spec name or 'all'")
    p_audit.add_argument("--timeout", type=float, default=6.0, help="Per-condition Z3 timeout (s)")
    p_audit.set_defaults(handler=_cmd_audit_spec)

    p_bench = sub.add_parser("benchmark", help="Run built-in good vs buggy AI code samples")
    p_bench.add_argument(
        "--samples-dir",
        default=str(Path(__file__).resolve().parent.parent / "samples"),
        help="Directory containing sample Python files",
    )
    p_bench.add_argument("--timeout", type=float, default=6.0, help="Per-condition Z3 timeout (s)")
    p_bench.add_argument("--path-timeout", type=float, default=2.0, help="Per-path Z3 timeout (s)")
    p_bench.add_argument("--json-out", default=None, help="Optional JSON report output path")
    p_bench.add_argument("--md-out", default=None, help="Optional Markdown report output path")
    p_bench.add_argument("--jsonl-out", default=None, help="Optional per-entry QA JSONL output path")
    p_bench.add_argument("--sarif-out", default=None, help="Optional SARIF 2.1.0 output path")
    p_bench.add_argument("--html-out", default=None, help="Optional interactive HTML dashboard path")
    p_bench.add_argument("--no-cache", action="store_true", help="Bypass spec_hash+code_hash cache")
    p_bench.add_argument("--no-fast-probe", action="store_true", help="Skip Hypothesis fast pre-filter")
    p_bench.add_argument("--print-md", action="store_true", help="Print Markdown summary table")
    p_bench.set_defaults(handler=_cmd_benchmark)

    p_scan = sub.add_parser(
        "scan",
        help="Read-only AST triage + zero-spec L1 formal safety scan on any Python project or file",
    )
    p_scan.add_argument("target", help="Path to target Python directory or file (strictly read-only)")
    p_scan.add_argument("--triage-only", action="store_true", help="Only run AST triage without L1 Z3 probing")
    p_scan.add_argument("--max-funcs", type=int, default=15, help="Max typed pure functions to probe with Z3")
    p_scan.add_argument("--timeout", type=float, default=4.0, help="Per-condition Z3 timeout (s)")
    p_scan.add_argument("--path-timeout", type=float, default=1.5, help="Per-path Z3 timeout (s)")
    p_scan.add_argument("--json-out", default=None, help="Optional JSON scan report path")
    p_scan.add_argument("--md-out", default=None, help="Optional Markdown scan report path")
    p_scan.add_argument("--sarif-out", default=None, help="Optional SARIF 2.1.0 output path")
    p_scan.add_argument("--html-out", default=None, help="Optional interactive HTML dashboard path")
    p_scan.add_argument("--git-diff", default=None, help="Only scan functions changed since git ref (e.g. HEAD~1)")
    p_scan.set_defaults(handler=_cmd_scan)

    p_equiv = sub.add_parser("diff-equiv", help="#1 Semantic equivalence check between two Python implementations")
    p_equiv.add_argument("file_a", help="Baseline Python file")
    p_equiv.add_argument("file_b", help="Refactored / AI-modified Python file")
    p_equiv.add_argument("--func", required=True, help="Target function name present in both files")
    p_equiv.add_argument("--timeout", type=float, default=6.0, help="Z3 diffbehavior timeout (s)")
    p_equiv.set_defaults(handler=_cmd_diff_equiv)

    p_meta = sub.add_parser("metamorphic", help="#2 Metamorphic testing for universal mathematical symmetries")
    p_meta.add_argument("file", help="Target Python file")
    p_meta.add_argument("--func", required=True, help="Target function name")
    p_meta.add_argument(
        "--relations",
        required=True,
        help=f"Comma-separated relations from: {', '.join(AVAILABLE_RELATIONS)}",
    )
    p_meta.add_argument("--inverse", default=None, help="Inverse function name (for roundtrip_inverse)")
    p_meta.add_argument("--examples", type=int, default=100, help="Hypothesis trials per relation")
    p_meta.add_argument("--tol", type=float, default=1e-4, help="Float comparison tolerance")
    p_meta.set_defaults(handler=_cmd_metamorphic)

    p_mut = sub.add_parser("mutate", help="#3 AST mutation testing to measure formal spec strength")
    p_mut.add_argument("file", help="Verified Python file to mutate")
    p_mut.add_argument("--spec", required=True, help="Built-in algorithm spec name")
    p_mut.add_argument("--max-mutants", type=int, default=15, help="Maximum AST mutants to evaluate")
    p_mut.add_argument("--examples", type=int, default=60, help="Hypothesis trials per mutant")
    p_mut.set_defaults(handler=_cmd_mutate)

    p_sym = sub.add_parser("sympy-check", help="#4 SymPy symbolic algebra identity & pole/domain checker")
    p_sym.add_argument("file", nargs="?", default=None, help="Python file for symbolic pole/domain analysis")
    p_sym.add_argument("--func", default=None, help="Optional function name filter")
    p_sym.add_argument("--identity", default=None, help="Prove algebraic identity 'lhs == rhs'")
    p_sym.set_defaults(handler=_cmd_sympy_check)

    p_backends = sub.add_parser("backends", help="#6 Check availability of unbounded deductive proof backends")
    p_backends.set_defaults(handler=_cmd_backends)

    p_prove = sub.add_parser("prove", help="#6 Run unbounded deductive proof via Dafny or Nagini backend")
    p_prove.add_argument("file", help="Path to .dfy (Dafny) or .py (Nagini) file")
    p_prove.add_argument("--backend", required=True, choices=["dafny", "nagini"], help="Deductive proof backend")
    p_prove.add_argument("--timeout", type=float, default=30.0, help="Proof timeout (s)")
    p_prove.add_argument("--smt-out", default=None, help="Optional SMT-LIB2 proof log export path (Dafny)")
    p_prove.set_defaults(handler=_cmd_prove)

    p_mine = sub.add_parser("mine-spec", help="Dynamically mine candidate @icontract specs from execution traces")
    p_mine.add_argument("file", help="Target Python file")
    p_mine.add_argument("--func", required=True, help="Target function name")
    p_mine.add_argument("--samples", type=int, default=120, help="Hypothesis trace sample count")
    p_mine.set_defaults(handler=_cmd_mine_spec)

    p_state = sub.add_parser("stateful", help="Stateful model checking for Python classes (RuleBasedStateMachine)")
    p_state.add_argument("file", help="Target Python file")
    p_state.add_argument("--class", dest="cls", required=True, help="Target class name")
    p_state.add_argument("--invariant", default=None, help="Python boolean invariant using `self`")
    p_state.add_argument("--examples", type=int, default=80, help="State machine sequence trials")
    p_state.add_argument("--steps", type=int, default=15, help="Max steps per sequence")
    p_state.set_defaults(handler=_cmd_stateful)

    p_comp = sub.add_parser("complexity", help="ReDoS regex backtracking scan & empirical Big-O complexity check")
    p_comp.add_argument("target", help="Target Python file or directory (strictly read-only)")
    p_comp.add_argument("--func", default=None, help="Optional function name for empirical Big-O timing")
    p_comp.add_argument("--max-order", default=None, help="Optional max allowed Big-O (e.g. 'O(n log n)')")
    p_comp.set_defaults(handler=_cmd_complexity)

    p_taint = sub.add_parser("taint", help="Read-only lightweight AST taint analysis (Source -> Sink)")
    p_taint.add_argument("target", help="Target Python file or directory (strictly read-only)")
    p_taint.set_defaults(handler=_cmd_taint)

    p_num = sub.add_parser("numerical", help="Floating-point stability & catastrophic cancellation check (mpmath)")
    p_num.add_argument("--expr", required=True, help="Math expression, e.g. 'sqrt(x + 1) - sqrt(x)'")
    p_num.add_argument("--var", default="x", help="Variable name (default: x)")
    p_num.add_argument("--threshold", type=float, default=12.0, help="Max tolerable lost bits (default: 12)")
    p_num.set_defaults(handler=_cmd_numerical)

    p_sc = sub.add_parser("supply-chain", help="AI hallucinated package & slopsquatting dependency audit")
    p_sc.add_argument("target", help="Target Python file or project directory (strictly read-only)")
    p_sc.add_argument("--check-pypi", action="store_true", help="Query live PyPI JSON API for 404/new-pkg risks")
    p_sc.set_defaults(handler=_cmd_supply_chain)

    p_async = sub.add_parser("async-check", help="Python asyncio deadlock, lock-order cycle & blocking-call scan")
    p_async.add_argument("target", help="Target Python file or project directory (strictly read-only)")
    p_async.set_defaults(handler=_cmd_async_check)

    p_att = sub.add_parser("attest", help="Verify a file and emit a signed in-toto cryptographic proof receipt")
    p_att.add_argument("file", help="Target Python file")
    p_att.add_argument("--spec", required=True, help="Algorithm spec name or 'self'")
    p_att.add_argument("--out", required=True, help="Output attestation JSON path")
    p_att.add_argument("--timeout", type=float, default=6.0, help="Z3 timeout (s)")
    p_att.add_argument("--key", default=None, help="Optional HMAC signing key (or set VERICHECK_SIGNING_KEY)")
    p_att.set_defaults(handler=_cmd_attest)

    p_vrec = sub.add_parser("verify-receipt", help="Verify an in-toto cryptographic proof receipt & source digests")
    p_vrec.add_argument("receipt", help="Path to .attestation.json receipt")
    p_vrec.add_argument("--key", default=None, help="Optional HMAC signing key")
    p_vrec.set_defaults(handler=_cmd_verify_receipt)

    p_exp = sub.add_parser("export-tests", help="Export counterexamples from a JSON report into pytest regressions")
    p_exp.add_argument("report_json", help="Path to VeriCheck JSON report (from verify or benchmark)")
    p_exp.add_argument("--out", required=True, help="Output pytest .py file path")
    p_exp.set_defaults(handler=_cmd_export_tests)

    p_all = sub.add_parser("audit-all", help="One-shot full-stack read-only audit (L1+Taint+ReDoS+SymPy+Async+SupplyChain)")
    p_all.add_argument("target", help="Target Python project directory or file (strictly read-only)")
    p_all.add_argument("--max-funcs", type=int, default=12, help="Max pure functions for L1 Z3 probing")
    p_all.add_argument("--timeout", type=float, default=3.5, help="Per-condition Z3 timeout (s)")
    p_all.add_argument("--check-pypi", action="store_true", help="Enable live PyPI slopsquatting lookup")
    p_all.add_argument("--triage-only", action="store_true", help="Skip L1 Z3 probing for instant static audit")
    p_all.add_argument("--html-out", default=None, help="Unified HTML dashboard path")
    p_all.add_argument("--json-out", default=None, help="Full JSON report path")
    p_all.add_argument("--sarif-out", default=None, help="SARIF 2.1.0 report path")
    p_all.add_argument("--attest-out", default=None, help="Signed in-toto proof receipt path")
    p_all.add_argument("--key", default=None, help="Optional HMAC signing key for --attest-out")
    p_all.add_argument("--save-baseline", default=None, help="Freeze current findings into a baseline JSON file")
    p_all.add_argument("--baseline", default=None, help="Compare against a baseline JSON file (fail only on NEW findings)")
    p_all.set_defaults(handler=_cmd_audit_all)

    p_sec = sub.add_parser("secrets", help="Read-only scan for hardcoded API keys, tokens & high-entropy credentials")
    p_sec.add_argument("target", help="Target Python file or directory")
    p_sec.set_defaults(handler=_cmd_secrets)

    p_dc = sub.add_parser("dead-code", help="Read-only AST scan for unreachable branches, unused imports & dead helpers")
    p_dc.add_argument("target", help="Target Python file or directory")
    p_dc.set_defaults(handler=_cmd_dead_code)

    p_watch = sub.add_parser("watch", help="Live file watch mode: auto re-verify Python files on save")
    p_watch.add_argument("target", help="Target Python file or directory to watch")
    p_watch.add_argument("--spec", default=None, help="Optional spec name when watching a single file")
    p_watch.add_argument("--interval", type=float, default=0.8, help="Polling interval in seconds")
    p_watch.add_argument("--timeout", type=float, default=6.0, help="Z3 timeout when --spec is set")
    p_watch.add_argument("--once", action="store_true", help="Run one pass and exit (useful for testing)")
    p_watch.set_defaults(handler=_cmd_watch)

    p_hook = sub.add_parser("install-hook", help="Install Git pre-commit hook or .pre-commit-config.yaml")
    p_hook.add_argument("repo", help="Target Git repository root")
    p_hook.add_argument("--yaml", action="store_true", help="Generate .pre-commit-config.yaml instead of .git/hooks/pre-commit")
    p_hook.add_argument("--dry-run", action="store_true", help="Preview target path without writing")
    p_hook.set_defaults(handler=_cmd_install_hook)

    p_ui = sub.add_parser("ui", help="Launch local zero-dependency interactive Web UI console")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    p_ui.set_defaults(handler=_cmd_ui)

    p_pit = sub.add_parser("pitfalls", help="Read-only scan for unclosed files, mutable defaults, late-binding lambdas & float==")
    p_pit.add_argument("target", help="Target Python file or directory (strictly read-only)")
    p_pit.set_defaults(handler=_cmd_pitfalls)

    p_fix = sub.add_parser("fix", help="Safe deterministic autofix for unused imports & mutable defaults (--dry-run by default)")
    p_fix.add_argument("target", help="Target Python file or directory")
    p_fix.add_argument("--apply", action="store_true", help="Write fixes to disk (omit for unified-diff dry-run preview)")
    p_fix.set_defaults(handler=_cmd_fix)

    p_pa = sub.add_parser("policy-audit", help="Z3 PreFlight audit of an AI Agent JSON policy for consistency & loopholes")
    p_pa.add_argument("policy", help="Path to agent policy JSON file")
    p_pa.set_defaults(handler=_cmd_policy_audit)

    p_pc = sub.add_parser("policy-check", help="Millisecond Z3 guardrail decision for a concrete AI Agent tool call")
    p_pc.add_argument("policy", help="Path to agent policy JSON file")
    p_pc.add_argument("--tool", required=True, help="Tool name being invoked")
    p_pc.add_argument("--args", dest="args_json", required=True, help="JSON object of tool arguments")
    p_pc.add_argument("--receipt-out", default=None, help="Optional signed HMAC decision receipt output path")
    p_pc.set_defaults(handler=_cmd_policy_check)

    p_rep = sub.add_parser("repair", help="CEGIS counterexample-guided repair (offline Repair Packet or OpenAI/Ollama loop)")
    p_rep.add_argument("file", help="Faulty Python file to repair")
    p_rep.add_argument("--spec", required=True, help="Algorithm spec name or 'self'")
    p_rep.add_argument("--out", default=None, help="Output path for verified repaired file")
    p_rep.add_argument("--packet-out", default=None, help="Optional path to save offline Repair Packet markdown")
    p_rep.add_argument("--endpoint", default=None, help="OpenAI-compatible API base URL (e.g. http://localhost:11434/v1)")
    p_rep.add_argument("--model", default=None, help="Model name for closed-loop CEGIS repair")
    p_rep.add_argument("--api-key", default=None, help="Optional API key (or set VERIGATE_API_KEY)")
    p_rep.add_argument("--max-rounds", type=int, default=5, help="Max CEGIS repair iterations")
    p_rep.add_argument("--timeout", type=float, default=6.0, help="Per-condition Z3 timeout (s)")
    p_rep.set_defaults(handler=_cmd_repair)

    p_iv = sub.add_parser("init-vibe", help="One-command Vibe-to-Vericoding setup (AGENTS.md, CLAUDE.md, .cursorrules, .mcp.json, hooks)")
    p_iv.add_argument("target", nargs="?", default=".", help="Target repository directory")
    p_iv.add_argument("--dry-run", action="store_true", help="Preview files without writing")
    p_iv.add_argument("--force", action="store_true", help="Overwrite existing config files")
    p_iv.set_defaults(handler=_cmd_init_vibe)

    p_sp = sub.add_parser("specify", help="Compile natural language into a SHA-256 locked .verispec.json + @icontract skeleton")
    p_sp.add_argument("prompt", help="Natural-language requirement (Chinese or English)")
    p_sp.add_argument("--func", default=None, help="Optional target function name")
    p_sp.add_argument("--template", default=None, help="Optional domain template (discount/transfer/inventory/pagination/order_state)")
    p_sp.add_argument("--out", default=None, help="Optional output directory to write .verispec.json and _spec.py")
    p_sp.set_defaults(handler=_cmd_specify)

    p_sl = sub.add_parser("check-spec-lock", help="Verify SHA-256 tamper-evident lock on a .verispec.json file")
    p_sl.add_argument("spec_file", help="Path to .verispec.json")
    p_sl.set_defaults(handler=_cmd_check_spec_lock)

    p_vd = sub.add_parser("vibe-diff", help="Detect AI silent tampering (dropped asserts/contracts/auth), scope drift & hallucinated imports")
    p_vd.add_argument("target", nargs="?", default=".", help="Git repo directory or old Python file (with --new)")
    p_vd.add_argument("--base", default="HEAD", help="Git base ref when scanning a repo (default: HEAD)")
    p_vd.add_argument("--new", dest="new_file", default=None, help="Compare target (old file) directly against this new Python file")
    p_vd.add_argument("--equiv", action="store_true", help="Also run Z3 behavioral equivalence checks on modified functions")
    p_vd.set_defaults(handler=_cmd_vibe_diff)

    p_wa = sub.add_parser("web-audit", help="Read-only Web/SaaS invariant scan (unauthenticated writes, IDOR, open CORS, unchecked amounts)")
    p_wa.add_argument("target", nargs="?", default=".", help="Target Python web backend directory or file")
    p_wa.set_defaults(handler=_cmd_web_audit)

    p_fsm = sub.add_parser("fsm-check", help="Model-check finite state machines (JSON or Python dict) for deadlocks, zombie states & forbidden paths")
    p_fsm.add_argument("spec", help="Path to FSM .json spec or .py file with transition dict")
    p_fsm.add_argument("--mermaid-out", default=None, help="Optional output path for Mermaid stateDiagram-v2")
    p_fsm.set_defaults(handler=_cmd_fsm_check)

    p_ac = sub.add_parser("api-contract", help="Detect breaking API contract changes between two OpenAPI JSONs or FastAPI/Pydantic Python files")
    p_ac.add_argument("old_file", help="Baseline OpenAPI JSON or Python API file")
    p_ac.add_argument("new_file", help="Updated OpenAPI JSON or Python API file")
    p_ac.set_defaults(handler=_cmd_api_contract)

    p_ts = sub.add_parser("ts-audit", help="Zero-dependency read-only TypeScript/React/Next.js Vibe Coding security & type-bypass audit")
    p_ts.add_argument("target", nargs="?", default=".", help="Target frontend directory or file")
    p_ts.set_defaults(handler=_cmd_ts_audit)

    p_pr = sub.add_parser("pr-gate", help="Aggregate all VeriGate gates into a GitHub PR Markdown Trust Passport + HMAC receipt")
    p_pr.add_argument("target", nargs="?", default=".", help="Target project directory")
    p_pr.add_argument("--base", default="HEAD", help="Git base ref for vibe-diff (default: HEAD)")
    p_pr.add_argument("--old-api", default=None, help="Optional old OpenAPI/Python API file")
    p_pr.add_argument("--new-api", default=None, help="Optional new OpenAPI/Python API file")
    p_pr.add_argument("--fsm", default=None, help="Optional FSM JSON/Python file")
    p_pr.add_argument("--md-out", default=None, help="Optional path to save PR Markdown comment")
    p_pr.set_defaults(handler=_cmd_pr_gate)

    p_rc = sub.add_parser("race-check", help="Read-only concurrency race condition & double-spend/oversell TOCTOU detector")
    p_rc.add_argument("target", nargs="?", default=".", help="Target Python file or directory")
    p_rc.set_defaults(handler=_cmd_race_check)

    p_lsp = sub.add_parser("lsp", help="Run VeriGate as a zero-dependency Language Server (LSP 3.17) over stdio")
    p_lsp.set_defaults(handler=lambda _args: run_lsp_server())

    p_mcp = sub.add_parser("mcp", help="Run VeriCheck as a local stdio MCP server for coding agents")
    p_mcp.set_defaults(handler=lambda _args: run_stdio_server())

    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
