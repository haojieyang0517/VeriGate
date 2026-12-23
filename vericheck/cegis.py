"""#3 Universal CEGIS Auto-Repair Loop (`verigate repair`).

Counterexample-Guided Inductive Synthesis (CEGIS):
- Offline mode (zero API): builds a locked-spec Repair Prompt Packet containing the
  exact shrunk counterexample, concrete runtime failure, and anti-cheating rules.
- Closed-loop mode (OpenAI-compatible endpoint: local Ollama / DeepSeek / OpenAI / custom callback):
  Iteratively feeds counterexamples back to the model, rejects cheating/bypass patches,
  and stops ONLY when Hypothesis + Z3 + Hidden Postamble all verify cleanly.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .models import Verdict, VerificationReport
from .verifier import verify_file


@dataclass
class RepairRound:
    round_num: int
    verdict: str
    score: int
    counterexample: str | None = None
    cheating_flags: list[str] = field(default_factory=list)


@dataclass
class RepairResult:
    file_path: str
    spec_name: str
    success: bool
    mode: str                   # "packet_only" | "cegis_closed_loop"
    rounds_used: int
    final_verdict: str
    final_score: int
    output_path: str | None = None
    repair_packet: str = ""
    history: list[RepairRound] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_repair_packet(source_code: str, report: VerificationReport, round_num: int = 1) -> str:
    """Build a structured, spec-locked CEGIS repair prompt packet from a verification failure."""
    lines: list[str] = [
        f"# VeriGate CEGIS Repair Packet (Round {round_num})",
        "",
        f"- **Target Function**: `{report.function_name}` (spec: `{report.spec_name}`, spec_hash: `{report.spec_hash}`)",
        f"- **Current Verdict**: `{report.verdict.value}` (score: {report.score}/100)",
        "",
        "## Immutable Formal Specification (DO NOT WEAKEN OR BYPASS)",
    ]
    for clause in report.spec_clauses:
        lines.append(f"- {clause}")

    if report.static_check.cheating_flags:
        lines.append("\n## Blocked Cheating / Bypass Violations")
        for flag in report.static_check.cheating_flags:
            lines.append(f"- [FORBIDDEN] {flag}")

    if report.counterexamples:
        lines.append("\n## Concrete Confirmed Counterexamples to Fix")
        for idx, ce in enumerate(report.counterexamples[:5], 1):
            lines.append(f"{idx}. Input: `{ce.call_expr}`")
            lines.append(f"   - Actual: `{ce.actual_result or ce.violated_property}`")
            lines.append(f"   - Level: `{ce.level.value}`")

    lines.extend(
        [
            "",
            "## Strict Rules",
            "- Return ONLY valid Python source code for the fixed module (no explanations).",
            "- NEVER import `icontract`, `crosshair`, `z3`, `os`, `sys`, or `subprocess`.",
            "- NEVER use `assert False`, `pass`, or trivial constant returns.",
            "- Preserve the exact function name and parameter signature.",
            "",
            "## Current Faulty Source Code",
            "```python",
            source_code.rstrip(),
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def _extract_python_code(raw_reply: str) -> str:
    m = re.search(r"```(?:python)?\s*\n(.*?)```", raw_reply, re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1).strip() + "\n"
    return raw_reply.strip() + "\n"


def _call_openai_compatible(
    prompt: str,
    endpoint: str,
    model: str,
    api_key: str | None = None,
    timeout: float = 60.0,
) -> str:
    url = endpoint.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    key = api_key or os.environ.get("VERIGATE_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if key:
        headers["Authorization"] = f"Bearer {key}"

    payload = {
        "model": model,
        "temperature": 0.1,
        "messages": [
            {
                "role": "system",
                "content": "You are a formal verification repair engineer. Return ONLY clean, complete Python code.",
            },
            {"role": "user", "content": prompt},
        ],
    }
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    return _extract_python_code(data["choices"][0]["message"]["content"])


def run_cegis_repair(
    file_path: str | Path,
    spec_name: str,
    out_path: str | Path | None = None,
    max_rounds: int = 5,
    endpoint: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    proposer: Callable[[str, int], str] | None = None,
    timeout: float = 6.0,
) -> RepairResult:
    """Run offline Repair Packet generation or full closed-loop CEGIS auto-repair."""
    start = time.perf_counter()
    src_path = Path(file_path).resolve()
    cur_code = src_path.read_text(encoding="utf-8", errors="replace")

    # Initial verification
    rep = verify_file(src_path, spec_name, per_condition_timeout=timeout, use_cache=False)
    history: list[RepairRound] = [
        RepairRound(
            round_num=0,
            verdict=rep.verdict.value,
            score=rep.score,
            counterexample=rep.counterexamples[0].call_expr if rep.counterexamples else None,
            cheating_flags=list(rep.static_check.cheating_flags),
        )
    ]

    if rep.verdict == Verdict.VERIFIED_BOUNDED:
        return RepairResult(
            file_path=str(src_path),
            spec_name=spec_name,
            success=True,
            mode="already_verified",
            rounds_used=0,
            final_verdict=rep.verdict.value,
            final_score=rep.score,
            output_path=str(src_path),
            history=history,
            elapsed_seconds=round(time.perf_counter() - start, 3),
        )

    packet = build_repair_packet(cur_code, rep, round_num=1)

    # Offline packet-only mode when no LLM endpoint or custom proposer is provided
    if proposer is None and not (endpoint and model):
        return RepairResult(
            file_path=str(src_path),
            spec_name=spec_name,
            success=False,
            mode="packet_only",
            rounds_used=0,
            final_verdict=rep.verdict.value,
            final_score=rep.score,
            repair_packet=packet,
            history=history,
            elapsed_seconds=round(time.perf_counter() - start, 3),
        )

    # Closed-loop CEGIS iterations
    with tempfile.TemporaryDirectory(prefix="verigate_cegis_") as td:
        tmp_file = Path(td) / src_path.name
        for r_idx in range(1, max_rounds + 1):
            packet = build_repair_packet(cur_code, rep, round_num=r_idx)
            if proposer is not None:
                candidate = _extract_python_code(proposer(packet, r_idx))
            else:
                assert endpoint and model
                candidate = _call_openai_compatible(packet, endpoint=endpoint, model=model, api_key=api_key)

            tmp_file.write_text(candidate, encoding="utf-8")
            rep = verify_file(tmp_file, spec_name, per_condition_timeout=timeout, use_cache=False)
            cur_code = candidate
            history.append(
                RepairRound(
                    round_num=r_idx,
                    verdict=rep.verdict.value,
                    score=rep.score,
                    counterexample=rep.counterexamples[0].call_expr if rep.counterexamples else None,
                    cheating_flags=list(rep.static_check.cheating_flags),
                )
            )

            if rep.verdict == Verdict.VERIFIED_BOUNDED:
                target_out = Path(out_path) if out_path else src_path.with_name(f"{src_path.stem}_repaired.py")
                target_out.parent.mkdir(parents=True, exist_ok=True)
                target_out.write_text(cur_code, encoding="utf-8")
                return RepairResult(
                    file_path=str(src_path),
                    spec_name=spec_name,
                    success=True,
                    mode="cegis_closed_loop",
                    rounds_used=r_idx,
                    final_verdict=rep.verdict.value,
                    final_score=rep.score,
                    output_path=str(target_out),
                    repair_packet=packet,
                    history=history,
                    elapsed_seconds=round(time.perf_counter() - start, 3),
                )

    return RepairResult(
        file_path=str(src_path),
        spec_name=spec_name,
        success=False,
        mode="cegis_closed_loop",
        rounds_used=max_rounds,
        final_verdict=rep.verdict.value,
        final_score=rep.score,
        repair_packet=packet,
        history=history,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
