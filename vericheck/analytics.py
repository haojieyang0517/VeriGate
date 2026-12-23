"""P1 Analytics: Dual-level scoring, FailureCollector, Hash-based incremental cache, and JSONL export.

Inspired by Beneficial-AI-Foundation/vericoding:
- src/quality_analysis/ (Dual-level normalized 0-100 scoring + 5-tier grading + JSONL)
- src/vericoding/analysis/failure_collector.py (Categorized failure summary + spec_hash/code_hash)
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import (
    CodeMetrics,
    Counterexample,
    FindingLevel,
    StaticCheckResult,
    Verdict,
    VerificationReport,
)

DEFAULT_CACHE_PATH = Path(__file__).resolve().parent.parent / ".vericheck_cache.json"

# Benchmark/Project-level normalized weights (sum to 1.0)
BATCH_QUALITY_WEIGHTS: dict[str, float] = {
    "cheating": 0.35,
    "static_rejected": 0.25,
    "refuted": 0.30,
    "unknown": 0.10,
}

SCAN_QUALITY_WEIGHTS: dict[str, float] = {
    "crash_bug": 0.55,
    "domain_nan": 0.30,
    "timeout_error": 0.15,
}


def sha256_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def quality_grade(score: float) -> str:
    """5-tier quality rating matching Beneficial-AI-Foundation/vericoding quality_analysis."""
    if score >= 90.0:
        return "Excellent"
    if score >= 70.0:
        return "Good"
    if score >= 50.0:
        return "Moderate"
    if score >= 30.0:
        return "Poor"
    return "Very Poor"


@dataclass
class BatchSummary:
    total_entries: int
    verified_count: int
    refuted_count: int
    cheating_count: int
    static_rejected_count: int
    unknown_count: int
    cache_hits: int
    hypothesis_fast_catches: int
    benchmark_score: float
    grade: str
    error_categories: dict[str, int] = field(default_factory=dict)
    top_risk_files: list[dict[str, Any]] = field(default_factory=list)
    total_elapsed_seconds: float = 0.0


def categorize_report_failure(report: VerificationReport) -> str:
    """Heuristic failure categorization (FailureCollector style)."""
    if report.verdict == Verdict.VERIFIED_BOUNDED:
        return "none"
    if report.verdict == Verdict.CHEATING_DETECTED:
        return "cheating"
    if report.verdict == Verdict.STATIC_REJECTED:
        return "static_rejected"
    if report.verdict == Verdict.UNKNOWN:
        return "timeout_or_unknown"
    if report.counterexamples:
        lvl = report.counterexamples[0].level
        if lvl == FindingLevel.L1_HYPOTHESIS:
            return "hypothesis_fast_bug"
        if lvl == FindingLevel.L1_SAFETY:
            return "l1_runtime_crash"
        if lvl == FindingLevel.L2_POSTAMBLE:
            return "postamble_mismatch"
        return "l2_spec_violation"
    return "other"


def summarize_batch(reports: list[VerificationReport]) -> BatchSummary:
    """Compute dual-level benchmark score, grade, and FailureCollector breakdown."""
    total = len(reports)
    if total == 0:
        return BatchSummary(
            total_entries=0,
            verified_count=0,
            refuted_count=0,
            cheating_count=0,
            static_rejected_count=0,
            unknown_count=0,
            cache_hits=0,
            hypothesis_fast_catches=0,
            benchmark_score=100.0,
            grade="Excellent",
        )

    verified = sum(1 for r in reports if r.verdict == Verdict.VERIFIED_BOUNDED)
    refuted = sum(1 for r in reports if r.verdict == Verdict.REFUTED)
    cheating = sum(1 for r in reports if r.verdict == Verdict.CHEATING_DETECTED)
    static_rej = sum(1 for r in reports if r.verdict == Verdict.STATIC_REJECTED)
    unknown = sum(1 for r in reports if r.verdict == Verdict.UNKNOWN)
    cache_hits = sum(1 for r in reports if r.cached)
    hypo_catches = sum(1 for r in reports if r.engine_stage == "HYPOTHESIS_FAST")

    penalty_fraction = (
        BATCH_QUALITY_WEIGHTS["cheating"] * (cheating / total)
        + BATCH_QUALITY_WEIGHTS["static_rejected"] * (static_rej / total)
        + BATCH_QUALITY_WEIGHTS["refuted"] * (refuted / total)
        + BATCH_QUALITY_WEIGHTS["unknown"] * (unknown / total)
    )
    bench_score = round(max(0.0, 100.0 * (1.0 - penalty_fraction)), 1)

    categories: dict[str, int] = {}
    risk_rows: list[dict[str, Any]] = []
    for r in reports:
        cat = categorize_report_failure(r)
        if cat != "none":
            categories[cat] = categories.get(cat, 0) + 1
            risk_rows.append(
                {
                    "file": Path(r.file_path).name,
                    "spec": r.spec_name,
                    "category": cat,
                    "score": r.score,
                    "code_hash": r.code_hash,
                }
            )
    risk_rows.sort(key=lambda x: x["score"])

    return BatchSummary(
        total_entries=total,
        verified_count=verified,
        refuted_count=refuted,
        cheating_count=cheating,
        static_rejected_count=static_rej,
        unknown_count=unknown,
        cache_hits=cache_hits,
        hypothesis_fast_catches=hypo_catches,
        benchmark_score=bench_score,
        grade=quality_grade(bench_score),
        error_categories=categories,
        top_risk_files=risk_rows[:5],
        total_elapsed_seconds=round(sum(r.elapsed_seconds for r in reports), 3),
    )


def summarize_project_scan(scan_report: Any) -> dict[str, Any]:
    """Compute project-level normalized 0-100 score + failure categories for `vericheck scan`."""
    probed = [c for c in scan_report.candidates if c.l1_probed]
    total = len(probed)
    if total == 0:
        return {
            "project_score": 100.0,
            "grade": "Excellent",
            "probed_total": 0,
            "error_categories": {},
            "top_risk_functions": [],
        }

    crash_funcs = 0
    nan_funcs = 0
    timeout_funcs = 0
    categories: dict[str, int] = {}
    risky: list[dict[str, Any]] = []

    for c in probed:
        has_crash = False
        has_nan = False
        has_timeout = False
        for f in c.l1_findings:
            kind = str(f.get("kind", "Other"))
            categories[kind] = categories.get(kind, 0) + 1
            if kind == "NaN_PROPAGATION":
                has_nan = True
            elif kind == "Timeout":
                has_timeout = True
            else:
                has_crash = True
        if has_crash:
            crash_funcs += 1
        elif has_nan:
            nan_funcs += 1
        elif has_timeout:
            timeout_funcs += 1

        if c.l1_findings:
            risky.append(
                {
                    "location": f"{c.rel_path}:{c.lineno}",
                    "function": c.name,
                    "findings_count": len(c.l1_findings),
                    "primary_kind": c.l1_findings[0].get("kind", "Other"),
                }
            )

    penalty = (
        SCAN_QUALITY_WEIGHTS["crash_bug"] * (crash_funcs / total)
        + SCAN_QUALITY_WEIGHTS["domain_nan"] * (nan_funcs / total)
        + SCAN_QUALITY_WEIGHTS["timeout_error"] * (timeout_funcs / total)
    )
    score = round(max(0.0, 100.0 * (1.0 - penalty)), 1)
    risky.sort(key=lambda x: -x["findings_count"])

    return {
        "project_score": score,
        "grade": quality_grade(score),
        "probed_total": total,
        "error_categories": categories,
        "top_risk_functions": risky[:8],
    }


def export_reports_jsonl(reports: list[VerificationReport], jsonl_path: str | Path) -> None:
    """Export per-entry QA metadata in JSONL format (matching vericoding *_with_entry_qa.jsonl)."""
    p = Path(jsonl_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for r in reports:
        entry = {
            "file": Path(r.file_path).name,
            "file_path": r.file_path,
            "spec": r.spec_name,
            "function": r.function_name,
            "spec_hash": r.spec_hash,
            "code_hash": r.code_hash,
            "verdict": r.verdict.value,
            "engine_stage": r.engine_stage,
            "cached": r.cached,
            "qa_entry_metadata": {
                "individual_score": round(r.score / 100.0, 4),
                "score_100": r.score,
                "grade": quality_grade(r.score),
                "failure_category": categorize_report_failure(r),
                "issue_weights": r.issue_weights,
                "postamble": f"{r.postamble_passed}/{r.postamble_total}",
                "metrics": r.to_dict()["static_check"]["metrics"],
            },
            "counterexamples": r.to_dict()["counterexamples"],
        }
        lines.append(json.dumps(entry, ensure_ascii=False))
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


class VerificationCache:
    """Local JSON cache keyed by (spec_name, spec_hash, code_hash) for incremental re-checks."""

    def __init__(self, cache_path: Path = DEFAULT_CACHE_PATH) -> None:
        self.cache_path = cache_path
        self._data: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if self.cache_path.exists():
            try:
                self._data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            except Exception:
                self._data = {}

    def _save(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(
                json.dumps(self._data, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception:
            pass

    @staticmethod
    def make_key(spec_name: str, spec_hash: str, code_hash: str) -> str:
        return f"{spec_name}:{spec_hash}:{code_hash}"

    def get(self, spec_name: str, spec_hash: str, code_hash: str, file_path: str) -> VerificationReport | None:
        key = self.make_key(spec_name, spec_hash, code_hash)
        raw = self._data.get(key)
        if not raw:
            return None
        try:
            sc_raw = raw["static_check"]
            metrics = CodeMetrics(**sc_raw.get("metrics", {}))
            sc = StaticCheckResult(
                passed=sc_raw["passed"],
                errors=sc_raw.get("errors", []),
                warnings=sc_raw.get("warnings", []),
                cheating_flags=sc_raw.get("cheating_flags", []),
                function_found=sc_raw.get("function_found", False),
                param_names=sc_raw.get("param_names", []),
                metrics=metrics,
            )
            ces = [
                Counterexample(
                    level=FindingLevel(c["level"]),
                    call_expr=c["call_expr"],
                    violated_property=c["violated_property"],
                    raw_message=c["raw_message"],
                    confirmed=c.get("confirmed", False),
                    actual_result=c.get("actual_result"),
                )
                for c in raw.get("counterexamples", [])
            ]
            notes = list(raw.get("notes", []))
            if not any("Cache hit" in n for n in notes):
                notes.append("Cache hit (spec_hash + code_hash unchanged; skipped re-solving).")
            return VerificationReport(
                file_path=file_path,
                spec_name=raw["spec_name"],
                function_name=raw["function_name"],
                verdict=Verdict(raw["verdict"]),
                score=raw["score"],
                elapsed_seconds=0.0,
                static_check=sc,
                counterexamples=ces,
                spec_clauses=raw.get("spec_clauses", []),
                issue_weights=raw.get("issue_weights", {}),
                postamble_passed=raw.get("postamble_passed", 0),
                postamble_total=raw.get("postamble_total", 0),
                spec_hash=spec_hash,
                code_hash=code_hash,
                cached=True,
                engine_stage="CACHE",
                notes=notes,
                raw_verifier_output=raw.get("raw_verifier_output", ""),
            )
        except Exception:
            return None

    def put(self, report: VerificationReport) -> None:
        if not report.spec_hash or not report.code_hash:
            return
        if report.verdict == Verdict.UNKNOWN:
            return  # Never cache transient timeouts
        key = self.make_key(report.spec_name, report.spec_hash, report.code_hash)
        self._data[key] = report.to_dict()
        self._save()
