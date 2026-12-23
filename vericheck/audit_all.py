"""#5 Unified Full-Stack Read-Only Project Audit Orchestrator (`vericheck audit-all`).

Runs all 6 read-only engines in one shot without modifying any file in the target project:
  1. L1 Symbolic Safety Scan (Z3/CrossHair + NaN/Boundary probes)
  2. AST Taint Analysis (Source -> Sink)
  3. ReDoS Regex Backtracking Scan
  4. SymPy Symbolic Pole / Domain Scan
  5. Asyncio Deadlock / Lock-Order Cycle / Event-Loop Blocking Scan
  6. Supply-Chain & AI Hallucinated Package (Slopsquatting) Scan
"""

from __future__ import annotations

import html
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .analytics import quality_grade, summarize_project_scan
from .async_checker import scan_async_issues
from .attestation import create_attestation, save_attestation
from .complexity import scan_redos
from .dead_code import scan_dead_code
from .html_reporter import _BASE_CSS, save_html_report
from .pitfalls import scan_pitfalls
from .sarif import project_scan_to_sarif, save_sarif
from .scanner import _iter_python_files, scan_project
from .secrets_scanner import scan_secrets
from .supply_chain import scan_supply_chain
from .sympy_checker import analyze_file_domains
from .taint import scan_taint


@dataclass
class FullAuditReport:
    target_path: str
    overall_score: float
    grade: str
    elapsed_seconds: float
    l1_summary: dict[str, Any] = field(default_factory=dict)
    taint_findings: int = 0
    redos_findings: int = 0
    sympy_findings: int = 0
    async_findings: int = 0
    supply_chain_findings: int = 0
    secrets_findings: int = 0
    dead_code_findings: int = 0
    pitfalls_findings: int = 0
    sections: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_full_audit(
    target_path: str | Path,
    max_probe_funcs: int = 12,
    timeout: float = 3.5,
    check_pypi: bool = False,
    triage_only: bool = False,
    json_out: str | Path | None = None,
    html_out: str | Path | None = None,
    sarif_out: str | Path | None = None,
    attest_out: str | Path | None = None,
    signing_key: str | None = None,
) -> FullAuditReport:
    """Orchestrate all 6 read-only verification engines on a Python project or file."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    py_files = _iter_python_files(root)

    # 1. L1 Symbolic Scan
    scan_rep = scan_project(
        target_path=root,
        triage_only=triage_only,
        max_probe_funcs=max_probe_funcs,
        per_condition_timeout=timeout,
    )
    l1_q = summarize_project_scan(scan_rep)

    # 2. AST Taint
    taint_rep = scan_taint(root)

    # 3. ReDoS
    redos_rep = scan_redos(root)

    # 4. SymPy Symbolic Domains across all files
    sympy_all: list[dict[str, Any]] = []
    for fp in py_files:
        try:
            sr = analyze_file_domains(fp)
            for f in sr.findings:
                d = asdict(f)
                d["file"] = fp.name
                sympy_all.append(d)
        except Exception:
            continue

    # 5. Asyncio Concurrency & Deadlock
    async_rep = scan_async_issues(root)

    # 6. Supply Chain / Slopsquatting
    sc_rep = scan_supply_chain(root, check_pypi=check_pypi)

    # 7. Hardcoded Secrets
    sec_rep = scan_secrets(root)

    # 8. Dead Code / Unreachable Branches
    dc_rep = scan_dead_code(root)

    # 9. Python Pitfalls & Resource Leaks
    pit_rep = scan_pitfalls(root)

    # Composite normalized 0-100 score across all 9 dimensions
    l1_score = float(l1_q["project_score"])
    penalties = (
        min(25.0, len(taint_rep.findings) * 8.0)
        + min(15.0, len(redos_rep.findings) * 7.5)
        + min(20.0, len(async_rep.findings) * 5.0)
        + min(25.0, sum(10.0 if f.severity == "HIGH" else 3.0 for f in sc_rep.findings))
        + min(30.0, len(sec_rep.findings) * 15.0)
        + min(10.0, len(dc_rep.findings) * 1.0)
        + min(15.0, len(pit_rep.findings) * 3.0)
    )
    overall = round(max(0.0, min(100.0, 0.55 * l1_score + 0.45 * max(0.0, 100.0 - penalties))), 1)
    grade = quality_grade(overall)
    elapsed = round(time.perf_counter() - start, 3)

    report = FullAuditReport(
        target_path=str(root),
        overall_score=overall,
        grade=grade,
        elapsed_seconds=elapsed,
        l1_summary=l1_q,
        taint_findings=len(taint_rep.findings),
        redos_findings=len(redos_rep.findings),
        sympy_findings=len(sympy_all),
        async_findings=len(async_rep.findings),
        supply_chain_findings=len(sc_rep.findings),
        secrets_findings=len(sec_rep.findings),
        dead_code_findings=len(dc_rep.findings),
        pitfalls_findings=len(pit_rep.findings),
        sections={
            "l1_scan": scan_rep.to_dict(),
            "taint": taint_rep.to_dict(),
            "redos": redos_rep.to_dict(),
            "sympy": sympy_all,
            "async": async_rep.to_dict(),
            "supply_chain": sc_rep.to_dict(),
            "secrets": sec_rep.to_dict(),
            "dead_code": dc_rep.to_dict(),
            "pitfalls": pit_rep.to_dict(),
        },
    )

    if json_out:
        p = Path(json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")

    if sarif_out:
        save_sarif(project_scan_to_sarif(scan_rep), sarif_out)

    if html_out:
        save_html_report(render_full_audit_html(report), html_out)

    if attest_out:
        att = create_attestation(
            subject_paths=py_files,
            predicate={
                "auditMode": "audit-all",
                "target": str(root),
                "overallScore": overall,
                "grade": grade,
                "counts": {
                    "l1_bugs": scan_rep.bugs_found,
                    "taint": len(taint_rep.findings),
                    "redos": len(redos_rep.findings),
                    "sympy": len(sympy_all),
                    "async": len(async_rep.findings),
                    "supply_chain": len(sc_rep.findings),
                },
            },
            signing_key=signing_key,
        )
        save_attestation(att, attest_out)

    return report


def format_full_audit_terminal(rep: FullAuditReport) -> str:
    lines: list[str] = [
        "=" * 78,
        f"VeriGate Full-Stack Read-Only Audit : {rep.target_path}",
        f"Overall Score : {rep.overall_score}/100 ({rep.grade})   |   Elapsed: {rep.elapsed_seconds:.2f}s",
        "-" * 78,
        f"  [1] L1 Symbolic Safety   : score={rep.l1_summary.get('project_score')}/100 "
        f"(probed={rep.l1_summary.get('probed_total')}, bugs={rep.sections['l1_scan']['bugs_found']})",
        f"  [2] AST Taint Analysis   : {rep.taint_findings} finding(s)",
        f"  [3] ReDoS Backtracking   : {rep.redos_findings} finding(s) "
        f"({rep.sections['redos']['regexes_checked']} regexes)",
        f"  [4] SymPy Domain/Poles   : {rep.sympy_findings} symbolic note(s)",
        f"  [5] Asyncio Concurrency  : {rep.async_findings} finding(s) "
        f"({rep.sections['async']['async_functions_scanned']} async funcs)",
        f"  [6] Supply-Chain / PyPI  : {rep.supply_chain_findings} finding(s) "
        f"({len(rep.sections['supply_chain']['third_party_packages'])} 3rd-party pkgs)",
        f"  [7] Hardcoded Secrets    : {rep.secrets_findings} finding(s)",
        f"  [8] Dead Code / Unused   : {rep.dead_code_findings} finding(s)",
        f"  [9] Python Pitfalls      : {rep.pitfalls_findings} finding(s)",
        "=" * 78,
    ]
    return "\n".join(lines)


def render_full_audit_html(rep: FullAuditReport) -> str:
    async_rows = "".join(
        f"<tr><td><code>{html.escape(f['file_path'])}:{f['lineno']}</code></td>"
        f"<td><code>{html.escape(f['function_name'])}</code></td>"
        f"<td><span class='badge b-fail'>{html.escape(f['kind'])}</span></td>"
        f"<td>{html.escape(f['detail'])}</td></tr>"
        for f in rep.sections["async"]["findings"]
    ) or "<tr><td colspan='4' style='color:var(--muted)'>No asyncio deadlock or blocking issues found.</td></tr>"

    sc_rows = "".join(
        f"<tr><td><code>{html.escape(f['package'])}</code></td>"
        f"<td><code>{html.escape(f['pypi_name'])}</code></td>"
        f"<td><span class='badge b-warn'>{html.escape(f['kind'])}</span></td>"
        f"<td>{html.escape(f['detail'])}</td></tr>"
        for f in rep.sections["supply_chain"]["findings"]
    ) or "<tr><td colspan='4' style='color:var(--muted)'>No supply-chain / slopsquatting findings.</td></tr>"

    l1_rows = "".join(
        f"<tr><td><code>{html.escape(c['rel_path'])}:{c['lineno']}</code></td>"
        f"<td><code>{html.escape(c['name'])}</code></td>"
        f"<td><span class='badge {'b-fail' if c['l1_status']=='BUG_FOUND' else 'b-pass'}'>{c['l1_status']}</span></td>"
        f"<td>{html.escape(c['l1_findings'][0]['detail']) if c['l1_findings'] else 'Passed'}</td></tr>"
        for c in rep.sections["l1_scan"]["candidates"]
        if c["l1_probed"]
    ) or "<tr><td colspan='4' style='color:var(--muted)'>No L1 functions probed.</td></tr>"

    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>VeriGate 全栈只读体检总览</title>
<style>{_BASE_CSS}</style></head><body><div class="wrap">
<h1>VeriGate 全栈只读形式化体检报告</h1>
<div class="sub">Target: <code>{html.escape(rep.target_path)}</code> | Zero target files modified | Elapsed: {rep.elapsed_seconds:.2f}s</div>
<div class="grid">
  <div class="card"><div class="lbl">Overall Score</div><div class="val">{rep.overall_score}/100</div><div class="sub">{rep.grade}</div></div>
  <div class="card"><div class="lbl">L1 Symbolic Score</div><div class="val" style="color:var(--accent)">{rep.l1_summary.get('project_score')}/100</div></div>
  <div class="card"><div class="lbl">Taint / ReDoS</div><div class="val">{rep.taint_findings} / {rep.redos_findings}</div></div>
  <div class="card"><div class="lbl">Async / Supply-Chain</div><div class="val" style="color:var(--warn)">{rep.async_findings} / {rep.supply_chain_findings}</div></div>
</div>
<h2>1. L1 Symbolic &amp; Boundary Safety</h2>
<table><thead><tr><th>Location</th><th>Function</th><th>Status</th><th>Detail</th></tr></thead><tbody>{l1_rows}</tbody></table>
<h2 style="margin-top:22px">2. Asyncio Deadlock &amp; Blocking-Call Analysis</h2>
<table><thead><tr><th>Location</th><th>Function</th><th>Kind</th><th>Detail</th></tr></thead><tbody>{async_rows}</tbody></table>
<h2 style="margin-top:22px">3. Supply-Chain &amp; AI Hallucinated Dependencies</h2>
<table><thead><tr><th>Import</th><th>PyPI Name</th><th>Kind</th><th>Detail</th></tr></thead><tbody>{sc_rows}</tbody></table>
</div></body></html>"""
