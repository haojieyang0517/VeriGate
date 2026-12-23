"""#5 SARIF 2.1.0 Exporter for GitHub Code Scanning / VS Code / JetBrains integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import __version__
from .models import Verdict, VerificationReport
from .scanner import ProjectScanReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _make_sarif_envelope(rules: list[dict[str, Any]], results: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VeriGate",
                        "version": __version__,
                        "informationUri": "https://github.com/Beneficial-AI-Foundation/vericoding",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def verification_reports_to_sarif(reports: list[VerificationReport]) -> dict[str, Any]:
    """Convert VerificationReport list into SARIF 2.1.0 JSON."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def _ensure_rule(rule_id: str, short_desc: str) -> None:
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": short_desc},
            }

    for r in reports:
        uri = Path(r.file_path).as_posix()
        if r.verdict == Verdict.CHEATING_DETECTED:
            _ensure_rule("VC001-CHEATING", "Verification bypass, tampering, or trivial stub detected")
            for flag in r.static_check.cheating_flags:
                results.append(
                    {
                        "ruleId": "VC001-CHEATING",
                        "level": "error",
                        "message": {"text": f"[{r.spec_name}] {flag}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                )
        elif r.verdict == Verdict.STATIC_REJECTED:
            _ensure_rule("VC002-STATIC", "Static AST security or signature check failed")
            for err in r.static_check.errors:
                results.append(
                    {
                        "ruleId": "VC002-STATIC",
                        "level": "error",
                        "message": {"text": f"[{r.spec_name}] {err}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                )
        elif r.verdict == Verdict.REFUTED:
            _ensure_rule("VC003-COUNTEREXAMPLE", "Formal specification violated with concrete counterexample")
            for ce in r.counterexamples:
                results.append(
                    {
                        "ruleId": "VC003-COUNTEREXAMPLE",
                        "level": "error",
                        "message": {
                            "text": (
                                f"[{ce.level.value}] {ce.call_expr} -> {ce.actual_result or ce.violated_property}"
                            )
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                )

    return _make_sarif_envelope(list(rules_map.values()), results)


def project_scan_to_sarif(scan_report: ProjectScanReport) -> dict[str, Any]:
    """Convert ProjectScanReport into SARIF 2.1.0 JSON with exact function line numbers."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for c in scan_report.candidates:
        if not c.l1_findings:
            continue
        uri = Path(c.rel_path).as_posix()
        for f in c.l1_findings:
            kind = str(f.get("kind", "RUNTIME_RISK"))
            rule_id = f"VC-L1-{kind.upper()}"
            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": f"L1 formal safety finding: {kind}"},
                }
            level = "warning" if kind in ("NaN_PROPAGATION", "Timeout") else "error"
            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {
                        "text": f"[{f.get('source')}] {f.get('call_expr')}: {f.get('detail')}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": c.lineno, "endLine": c.end_lineno},
                            }
                        }
                    ],
                }
            )

    return _make_sarif_envelope(list(rules_map.values()), results)


def save_sarif(sarif_data: dict[str, Any], out_path: str | Path) -> None:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(sarif_data, ensure_ascii=False, indent=2), encoding="utf-8")
