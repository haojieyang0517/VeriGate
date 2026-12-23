"""#5 GitHub PR One-Command Trust Passport (`verigate pr-gate`).

Aggregates all Vibe-to-Vericoding gates into a single PR-ready Markdown review card
with an optional HMAC-SHA256 cryptographic Proof Passport when all gates pass:
- Vibe Diff (silent tampering: dropped asserts/contracts/auth + hallucinated imports)
- Web/SaaS Security Invariants (unauthenticated writes, IDOR, open CORS)
- TypeScript / React / Next.js Frontend Contract Guard
- Hardcoded Secrets & High-Entropy Scan
- Python Common Pitfalls
- Optional FSM Model Check & API Contract Breaking-Change Gate
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .api_contract import compare_api_contracts
from .attestation import create_attestation
from .fsm_checker import verify_fsm
from .pitfalls import scan_pitfalls
from .race_checker import scan_race_conditions
from .secrets_scanner import scan_secrets
from .ts_audit import scan_ts_project
from .vibe_diff import analyze_vibe_diff
from .web_audit import scan_web_invariants


@dataclass
class GateCheckSummary:
    gate: str
    passed: bool
    high_findings: int
    total_findings: int
    summary: str


@dataclass
class PRGateReport:
    target_path: str
    passed: bool
    gates: list[GateCheckSummary] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    markdown_comment: str = ""
    passport_receipt: dict[str, Any] | None = None
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_pr_gate(
    target_path: str | Path,
    base_ref: str = "HEAD",
    old_api: str | Path | None = None,
    new_api: str | Path | None = None,
    fsm_path: str | Path | None = None,
    signing_key: str | None = None,
) -> PRGateReport:
    """Run all applicable VeriGate v3.0 PR gates and render a GitHub PR Markdown passport."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    gates: list[GateCheckSummary] = []
    blockers: list[str] = []

    # 1. Vibe Diff (if inside a git repo)
    if (root / ".git").exists():
        vd = analyze_vibe_diff(root, base_ref=base_ref, run_equiv=False)
        highs = [f for f in vd.findings if f.severity == "HIGH"]
        gates.append(
            GateCheckSummary(
                gate="Vibe Diff (Anti-Tamper)",
                passed=vd.passed,
                high_findings=len(highs),
                total_findings=len(vd.findings),
                summary=f"{vd.files_compared} py file(s) compared",
            )
        )
        for f in highs[:5]:
            blockers.append(f"[vibe-diff] {f.kind} in `{f.file}:{f.symbol}` — {f.detail}")

    # 2. Web/SaaS Security Invariants
    wa = scan_web_invariants(root)
    wa_highs = [f for f in wa.findings if f.severity == "HIGH"]
    gates.append(
        GateCheckSummary(
            gate="Web/SaaS Invariants",
            passed=wa.passed,
            high_findings=len(wa_highs),
            total_findings=len(wa.findings),
            summary=f"{wa.endpoints_inspected} endpoint(s) inspected",
        )
    )
    for f in wa_highs[:5]:
        blockers.append(f"[web-audit] {f.kind} @ `{f.endpoint}` — {f.detail}")

    # 3. TypeScript / React / Next.js Guard
    ts = scan_ts_project(root)
    ts_highs = [f for f in ts.findings if f.severity == "HIGH"]
    gates.append(
        GateCheckSummary(
            gate="TypeScript / Frontend",
            passed=ts.passed,
            high_findings=len(ts_highs),
            total_findings=len(ts.findings),
            summary=f"{ts.files_scanned} frontend file(s) scanned",
        )
    )
    for f in ts_highs[:5]:
        blockers.append(f"[ts-audit] {f.kind} @ `{Path(f.file).name}:{f.line}` — {f.detail}")

    # 4. Secrets Scan
    sec = scan_secrets(root)
    sec_highs = [f for f in sec.findings if f.severity == "HIGH"]
    gates.append(
        GateCheckSummary(
            gate="Hardcoded Secrets",
            passed=len(sec_highs) == 0,
            high_findings=len(sec_highs),
            total_findings=len(sec.findings),
            summary=f"{sec.files_scanned} file(s) scanned",
        )
    )
    for f in sec_highs[:5]:
        blockers.append(f"[secrets] {f.kind} @ `{Path(f.file_path).name}:{f.lineno}`")

    # 5. Python Pitfalls
    pit = scan_pitfalls(root)
    pit_highs = [f for f in pit.findings if f.severity == "HIGH"]
    gates.append(
        GateCheckSummary(
            gate="Python Pitfalls",
            passed=len(pit_highs) == 0,
            high_findings=len(pit_highs),
            total_findings=len(pit.findings),
            summary=f"{pit.files_scanned} py file(s) scanned",
        )
    )
    for f in pit_highs[:5]:
        blockers.append(f"[pitfalls] {f.kind} @ `{Path(f.file_path).name}:{f.lineno}` — {f.detail}")

    # 5b. Concurrency Races & Double-Spend TOCTOU
    rc = scan_race_conditions(root)
    rc_highs = [f for f in rc.findings if f.severity == "HIGH"]
    gates.append(
        GateCheckSummary(
            gate="Concurrency Races",
            passed=rc.passed,
            high_findings=len(rc_highs),
            total_findings=len(rc.findings),
            summary=f"{rc.files_scanned} py file(s) scanned",
        )
    )
    for f in rc_highs[:5]:
        blockers.append(f"[race-check] {f.kind} @ `{Path(f.file).name}:{f.line}` — {f.detail}")

    # 6. Optional FSM Model Check
    if fsm_path is not None:
        fsm = verify_fsm(fsm_path)
        fsm_highs = [f for f in fsm.findings if f.severity == "HIGH"]
        gates.append(
            GateCheckSummary(
                gate="FSM Model Check",
                passed=fsm.passed,
                high_findings=len(fsm_highs),
                total_findings=len(fsm.findings),
                summary=f"{fsm.states_count} states, {fsm.transitions_count} transitions",
            )
        )
        for f in fsm_highs[:5]:
            blockers.append(f"[fsm-check] {f.kind} ({f.state}) — {f.detail}")

    # 7. Optional API Contract Diff
    if old_api is not None and new_api is not None:
        api = compare_api_contracts(old_api, new_api)
        gates.append(
            GateCheckSummary(
                gate="API Contract Gate",
                passed=api.passed,
                high_findings=api.breaking_changes,
                total_findings=len(api.findings),
                summary=f"{api.breaking_changes} breaking change(s) ({api.mode})",
            )
        )
        for f in api.findings[:5]:
            if f.severity == "HIGH":
                blockers.append(f"[api-contract] {f.kind} @ `{f.location}` — {f.detail}")

    all_passed = all(g.passed for g in gates)
    receipt = create_attestation(
        subject_paths=[],
        predicate={
            "kind": "verigate_pr_trust_passport",
            "target": str(root),
            "verdict": "VERICODED_PASS" if all_passed else "BLOCKED",
            "gates": [asdict(g) for g in gates],
        },
        signing_key=signing_key,
    )
    sig_short = receipt["signature"]["value"][:16]

    # Render GitHub PR Markdown Card
    badge = (
        f"![VeriGate Verified](https://img.shields.io/badge/VeriGate-VERICODED_PASS-22c55e) "
        f"`HMAC:{sig_short}`"
        if all_passed
        else "![VeriGate Blocked](https://img.shields.io/badge/VeriGate-BLOCKED-ef4444)"
    )
    md: list[str] = [
        "## VeriGate PR Trust Passport",
        "",
        badge,
        "",
        "| Gate | Verdict | High | Total | Summary |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ]
    for g in gates:
        icon = "PASS" if g.passed else "BLOCKED"
        md.append(f"| {g.gate} | **{icon}** | {g.high_findings} | {g.total_findings} | {g.summary} |")

    if blockers:
        md.append("")
        md.append("### Blocking Findings (Fix Before Merge)")
        for b in blockers:
            md.append(f"- {b}")
        md.append("")
        md.append("### Copy-Paste Repair Prompt for Cursor / Claude / Antigravity")
        md.append("```text")
        md.append("VeriGate PR Gate blocked this change. Fix every blocking issue below WITHOUT deleting tests, assertions, or auth guards:")
        for b in blockers:
            md.append(f"- {b}")
        md.append("```")
    else:
        md.append("")
        md.append(f"> All VeriGate formal & security gates passed. Cryptographic receipt signature: `{receipt['signature']['value']}`")

    return PRGateReport(
        target_path=str(root),
        passed=all_passed,
        gates=gates,
        blockers=blockers,
        markdown_comment="\n".join(md) + "\n",
        passport_receipt=receipt,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
