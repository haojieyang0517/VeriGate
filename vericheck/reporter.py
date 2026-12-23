"""Terminal, JSON, and Markdown report formatters."""

from __future__ import annotations

import json
from pathlib import Path

from .analytics import (
    export_reports_jsonl,
    quality_grade,
    summarize_batch,
    summarize_project_scan,
)
from .models import Verdict, VerificationReport
from .scanner import ProjectScanReport


def _verdict_badge(verdict: Verdict) -> str:
    return {
        Verdict.VERIFIED_BOUNDED: "[PASS] VERIFIED_BOUNDED",
        Verdict.REFUTED: "[FAIL] REFUTED (Bug Proven)",
        Verdict.CHEATING_DETECTED: "[CHEAT] CHEATING_DETECTED (Blocked)",
        Verdict.STATIC_REJECTED: "[REJECT] STATIC_REJECTED",
        Verdict.UNKNOWN: "[WARN] UNKNOWN",
    }[verdict]


def format_terminal_report(report: VerificationReport) -> str:
    """Format a single VerificationReport for human-readable terminal output."""
    m = report.static_check.metrics
    lines: list[str] = [
        "=" * 72,
        f"File     : {report.file_path}",
        f"Spec     : {report.spec_name}  (func: {report.function_name})",
        f"Verdict  : {_verdict_badge(report.verdict)}",
        f"Score    : {report.score}/100 ({quality_grade(report.score)})   |   "
        f"Stage: {report.engine_stage}   |   Time: {report.elapsed_seconds:.2f}s"
        + (f"   |   Postamble: {report.postamble_passed}/{report.postamble_total}" if report.postamble_total else ""),
        f"Hashes   : spec={report.spec_hash or '-'} | code={report.code_hash or '-'} | cached={report.cached}",
        f"Metrics  : lines={m.line_count}, cc={m.cyclomatic_complexity}, "
        f"code_chars={m.code_chars}, spec_chars={m.spec_chars}, spec_ratio={m.spec_ratio}",
        "-" * 72,
    ]

    if report.static_check.cheating_flags:
        lines.append("L0 Anti-Cheating Flags:")
        for flag in report.static_check.cheating_flags:
            lines.append(f"  ! {flag}")

    if report.static_check.errors:
        lines.append("L0 Static Errors:")
        for err in report.static_check.errors:
            lines.append(f"  - {err}")

    if report.static_check.warnings:
        lines.append("L0 Static Warnings:")
        for warn in report.static_check.warnings:
            lines.append(f"  - {warn}")

    if report.counterexamples:
        lines.append("Formal Counterexamples:")
        for idx, ce in enumerate(report.counterexamples, 1):
            confirmed_tag = "CONFIRMED" if ce.confirmed else "UNCONFIRMED"
            lines.append(
                f"  #{idx} [{ce.level.value} | {confirmed_tag}] {ce.violated_property}"
            )
            lines.append(f"      Input Call   : {ce.call_expr}")
            if ce.actual_result:
                lines.append(f"      Concrete Run : {ce.actual_result}")

    if report.issue_weights:
        weights_str = ", ".join(f"{k}=-{int(v * 100)}" for k, v in report.issue_weights.items())
        lines.append(f"Quality Deductions: {weights_str}")

    if report.notes:
        lines.append("Notes:")
        for note in report.notes:
            lines.append(f"  * {note}")

    lines.append("=" * 72)
    return "\n".join(lines)


def format_markdown_summary(reports: list[VerificationReport]) -> str:
    """Generate a Markdown summary table with dual-level scoring & FailureCollector breakdown."""
    summary = summarize_batch(reports)
    lines: list[str] = [
        "# VeriGate 形式化质检报告",
        "",
        f"- **批次归一化总分（Dual-Level Score）**：**{summary.benchmark_score}/100 ({summary.grade})**",
        f"- **分布统计**：总计 {summary.total_entries} | 通过 {summary.verified_count} | "
        f"反例证伪 {summary.refuted_count} | 作弊拦截 {summary.cheating_count} | "
        f"静态拒绝 {summary.static_rejected_count} | 未知 {summary.unknown_count}",
        f"- **加速统计**：Hypothesis 毫秒拦截 {summary.hypothesis_fast_catches} 项 | "
        f"Hash 增量缓存命中 {summary.cache_hits} 项 | 总耗时 {summary.total_elapsed_seconds:.2f}s",
    ]
    if summary.error_categories:
        cats = ", ".join(f"`{k}`: {v}" for k, v in sorted(summary.error_categories.items()))
        lines.append(f"- **FailureCollector 失败归因**：{cats}")

    lines.extend(
        [
            "",
            "| 样本文件 | 算法规约 | 判定结果 | 阶段 | 评分 | 复杂度(CC) | 耗时(s) | 关键反例 / 说明 |",
            "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |",
        ]
    )

    for r in reports:
        fname = Path(r.file_path).name
        m = r.static_check.metrics
        if r.static_check.cheating_flags:
            detail = r.static_check.cheating_flags[0]
        elif r.counterexamples:
            ce = r.counterexamples[0]
            detail = f"`{ce.call_expr}` → {ce.actual_result or ce.violated_property}"
        elif r.static_check.errors:
            detail = r.static_check.errors[0]
        else:
            detail = r.notes[0] if r.notes else "Passed"
        detail = detail.replace("|", "\\|")
        lines.append(
            f"| `{fname}` | `{r.spec_name}` | **{r.verdict.value}** | `{r.engine_stage}` | {r.score} | "
            f"{m.cyclomatic_complexity} | {r.elapsed_seconds:.2f} | {detail} |"
        )

    lines.append("")
    return "\n".join(lines)


def save_reports(
    reports: list[VerificationReport],
    json_path: str | Path | None = None,
    md_path: str | Path | None = None,
    jsonl_path: str | Path | None = None,
) -> None:
    if json_path is not None:
        p = Path(json_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        summary = summarize_batch(reports)
        payload = {
            "summary": summary.__dict__,
            "entries": [r.to_dict() for r in reports],
        }
        p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    if md_path is not None:
        p = Path(md_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(format_markdown_summary(reports), encoding="utf-8")

    if jsonl_path is not None:
        export_reports_jsonl(reports, jsonl_path)


def format_scan_terminal(report: ProjectScanReport) -> str:
    """Format a ProjectScanReport for terminal output with dual-level project score."""
    pq = summarize_project_scan(report)
    cats_str = ", ".join(f"{k}:{v}" for k, v in sorted(pq["error_categories"].items())) or "None"
    lines: list[str] = [
        "=" * 78,
        f"VeriGate Read-Only Project Scan : {report.target_path}",
        f"Project Score: {pq['project_score']}/100 ({pq['grade']})   |   Error Categories: {cats_str}",
        f"Files: {report.total_files} | Total Funcs: {report.total_functions} "
        f"| Pure-Logic Candidates: {report.pure_logic_functions} "
        f"| L1 Probed: {report.probed_functions} | Bugs Found: {report.bugs_found}",
        f"Elapsed: {report.elapsed_seconds:.2f}s  (Zero files modified in target project)",
        "-" * 78,
    ]

    probed = [c for c in report.candidates if c.l1_probed]
    if probed:
        lines.append("L1 Zero-Spec Formal Probe Results:")
        for c in probed:
            tag = "[BUG] " if c.l1_status == "BUG_FOUND" else "[SAFE]" if c.l1_status == "SAFE_BOUNDED" else f"[{c.l1_status}]"
            risk = ",".join(c.risk_tags)
            lines.append(
                f"  {tag} {c.rel_path}:{c.lineno} def {c.name}({', '.join(c.params)}) "
                f"[{risk}] ({c.elapsed_seconds:.2f}s)"
            )
            for f in c.l1_findings:
                lines.append(f"         -> [{f['source']} | {f['kind']}] {f['call_expr']}")
                lines.append(f"            {f['detail']}")
        lines.append("-" * 78)

    unprobed = [c for c in report.candidates if not c.l1_probed]
    if unprobed:
        lines.append(f"Other Pure-Logic Candidates (AST Triage Only: {len(unprobed)}):")
        for c in unprobed[:20]:
            risk = ",".join(c.risk_tags)
            kind = "method" if c.is_method else "func"
            lines.append(f"  - {c.rel_path}:{c.lineno} ({kind}) def {c.name}({', '.join(c.params)}) [{risk}]")
        if len(unprobed) > 20:
            lines.append(f"  ... and {len(unprobed) - 20} more (see JSON/Markdown report)")

    lines.append("=" * 78)
    return "\n".join(lines)


def format_scan_markdown(report: ProjectScanReport) -> str:
    """Format a ProjectScanReport into a Markdown document with dual-level quality score."""
    pq = summarize_project_scan(report)
    cats = ", ".join(f"`{k}`: {v}" for k, v in sorted(pq["error_categories"].items())) or "无"
    lines: list[str] = [
        "# VeriGate 通用 Python 工程只读形式化体检报告",
        "",
        f"- **目标路径**：`{report.target_path}`（只读扫描，未修改任何文件）",
        f"- **工程归一化总分**：**{pq['project_score']}/100 ({pq['grade']})**",
        f"- **失败归因分布（FailureCollector）**：{cats}",
        f"- **扫描概览**：{report.total_files} 个 `.py` 文件 / {report.total_functions} 个函数 / "
        f"**{report.pure_logic_functions}** 个纯计算候选函数 / **{report.probed_functions}** 个已执行 L1 形式化探测",
        f"- **检出隐患**：**{report.bugs_found}** 个函数存在可复现的边界/定义域/运行时隐患",
        f"- **总耗时**：{report.elapsed_seconds:.2f}s",
        "",
        "## 一、L1 零规约形式化探测结果（Z3/CrossHair + 定义域/边界探针）",
        "",
        "| 文件与位置 | 函数名 | 风险标签 | 判定状态 | 耗时(s) | 发现的反例 / 详情 |",
        "| :--- | :--- | :--- | :--- | :---: | :--- |",
    ]

    probed = [c for c in report.candidates if c.l1_probed]
    for c in probed:
        risk = ", ".join(c.risk_tags)
        if c.l1_findings:
            f0 = c.l1_findings[0]
            detail = f"[{f0['source']}] `{f0['call_expr']}` — {f0['detail']}"
        else:
            detail = "预算内未发现未捕获崩溃或定义域异常"
        detail = detail.replace("|", "\\|")
        lines.append(
            f"| `{c.rel_path}:{c.lineno}` | `{c.name}` | `{risk}` | **{c.l1_status}** | {c.elapsed_seconds:.2f} | {detail} |"
        )

    lines.extend(
        [
            "",
            "## 二、AST 分诊出的其他纯计算候选函数（适合补充 L2 业务数学规约）",
            "",
            "| 文件与位置 | 类型 | 函数签名 | 行数 | 风险标签 |",
            "| :--- | :---: | :--- | :---: | :--- |",
        ]
    )
    for c in report.candidates:
        if c.l1_probed:
            continue
        kind = "方法" if c.is_method else "函数"
        sig = f"{c.name}({', '.join(c.params)})"
        risk = ", ".join(c.risk_tags)
        lines.append(f"| `{c.rel_path}:{c.lineno}` | {kind} | `{sig}` | {c.line_count} | `{risk}` |")

    lines.append("")
    return "\n".join(lines)


def save_scan_reports(
    report: ProjectScanReport,
    json_path: str | Path | None = None,
    md_path: str | Path | None = None,
) -> None:
    if json_path is not None:
        p = Path(json_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    if md_path is not None:
        p = Path(md_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(format_scan_markdown(report), encoding="utf-8")
