"""#2 Baseline Diffing Engine (`--save-baseline` / `--baseline`).

Allows legacy codebases to adopt VeriGate immediately without failing CI on
pre-existing findings:
- Freezes current findings as content-stable fingerprints into a baseline JSON file.
- On subsequent runs, separates NEW regressions (CI blocker) from BASELINE debt
  and reports how many legacy issues were RESOLVED.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _fingerprint(category: str, file_path: str, symbol: str, kind: str) -> str:
    # Intentionally omit line numbers so shifting lines above does not break baseline stability
    raw = f"{category}|{Path(file_path).as_posix()}|{symbol}|{kind}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def extract_audit_fingerprints(audit_dict: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Extract stable finding fingerprints from a FullAuditReport dict."""
    items: dict[str, dict[str, str]] = {}
    sections = audit_dict.get("sections") or {}

    for c in (sections.get("l1_scan") or {}).get("candidates", []):
        for f in c.get("l1_findings", []):
            fp = _fingerprint("L1", c.get("rel_path", ""), c.get("name", ""), str(f.get("kind", "")))
            items[fp] = {
                "category": "L1",
                "file": c.get("rel_path", ""),
                "symbol": c.get("name", ""),
                "kind": str(f.get("kind", "")),
                "detail": str(f.get("detail", "")),
            }

    for f in (sections.get("taint") or {}).get("findings", []):
        fp = _fingerprint("TAINT", f["file_path"], f["function_name"], f["sink"])
        items[fp] = {
            "category": "TAINT",
            "file": f["file_path"],
            "symbol": f["function_name"],
            "kind": f["sink"],
            "detail": f["reason"],
        }

    for f in (sections.get("redos") or {}).get("findings", []):
        fp = _fingerprint("REDOS", f["file_path"], f["pattern"], f["severity"])
        items[fp] = {
            "category": "REDOS",
            "file": f["file_path"],
            "symbol": f["pattern"],
            "kind": "REDOS",
            "detail": f["reason"],
        }

    for f in (sections.get("async") or {}).get("findings", []):
        fp = _fingerprint("ASYNC", f["file_path"], f["function_name"], f["kind"])
        items[fp] = {
            "category": "ASYNC",
            "file": f["file_path"],
            "symbol": f["function_name"],
            "kind": f["kind"],
            "detail": f["detail"],
        }

    for f in (sections.get("supply_chain") or {}).get("findings", []):
        fp = _fingerprint("SUPPLY_CHAIN", ",".join(f.get("locations", [])), f["package"], f["kind"])
        items[fp] = {
            "category": "SUPPLY_CHAIN",
            "file": ",".join(f.get("locations", [])),
            "symbol": f["package"],
            "kind": f["kind"],
            "detail": f["detail"],
        }

    for f in (sections.get("secrets") or {}).get("findings", []):
        fp = _fingerprint("SECRETS", f["file_path"], f["masked_preview"], f["kind"])
        items[fp] = {
            "category": "SECRETS",
            "file": f["file_path"],
            "symbol": f["masked_preview"],
            "kind": f["kind"],
            "detail": f["detail"],
        }

    for f in (sections.get("dead_code") or {}).get("findings", []):
        fp = _fingerprint("DEAD_CODE", f["file_path"], f["symbol"], f["kind"])
        items[fp] = {
            "category": "DEAD_CODE",
            "file": f["file_path"],
            "symbol": f["symbol"],
            "kind": f["kind"],
            "detail": f["detail"],
        }

    for f in (sections.get("pitfalls") or {}).get("findings", []):
        fp = _fingerprint("PITFALLS", f["file_path"], f["function_name"], f["kind"])
        items[fp] = {
            "category": "PITFALLS",
            "file": f["file_path"],
            "symbol": f["function_name"],
            "kind": f["kind"],
            "detail": f["detail"],
        }

    return items


def save_baseline(audit_dict: dict[str, Any], out_path: str | Path) -> dict[str, Any]:
    fps = extract_audit_fingerprints(audit_dict)
    payload = {
        "schema": "verigate-baseline-v1",
        "target_path": audit_dict.get("target_path", ""),
        "count": len(fps),
        "fingerprints": fps,
    }
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"baseline_file": str(p), "recorded_count": len(fps)}


def compare_against_baseline(audit_dict: dict[str, Any], baseline_path: str | Path) -> dict[str, Any]:
    base_data = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    base_fps: dict[str, dict[str, str]] = base_data.get("fingerprints") or {}
    cur_fps = extract_audit_fingerprints(audit_dict)

    new_keys = sorted(set(cur_fps.keys()) - set(base_fps.keys()))
    resolved_keys = sorted(set(base_fps.keys()) - set(cur_fps.keys()))
    unchanged_keys = sorted(set(cur_fps.keys()) & set(base_fps.keys()))

    return {
        "baseline_file": str(baseline_path),
        "new_count": len(new_keys),
        "resolved_count": len(resolved_keys),
        "unchanged_count": len(unchanged_keys),
        "passed": len(new_keys) == 0,
        "new_findings": [cur_fps[k] for k in new_keys],
        "resolved_findings": [base_fps[k] for k in resolved_keys],
    }
