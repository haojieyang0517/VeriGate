"""#1 One-Command Vibe-to-Vericoding Onboarding (`verigate init-vibe`).

Tames popular AI coding agents (Cursor, Claude Code, Antigravity, Windsurf, Codex)
by wiring VeriGate's formal verification protocol directly into the repository:
- `AGENTS.md` & `CLAUDE.md` & `.cursorrules`: Spec-First + anti-cheating + CEGIS loop rules
- `.mcp.json`: Zero-config local MCP registration for VeriGate's 29 formal tools
- `.claude/settings.json`: Post-edit hook running fast read-only checks on Python saves
- `.verigate/policy.json`: Default Z3 formal policy guardrail for destructive tool calls
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_VERIGATE_PROTOCOL_MD = """# VeriGate Vericoding Protocol (Auto-Generated)

This repository uses **VeriGate** to upgrade Vibe Coding into mathematically verified **Vericoding**.
Every AI coding agent working in this repo MUST follow these rules:

1. **Spec-First & Immutable Spec Lock**:
   - Before writing or modifying core business/algorithmic logic, check for `.verispec.json` or `@icontract` contracts.
   - NEVER weaken, delete, or comment out existing `assert`, `@require`, `@ensure`, auth decorators, or unit tests to make a check pass.
2. **Mandatory Formal Gate Before Replying**:
   - After editing Python code, call VeriGate MCP tools (`vericheck_verify_file`, `vericheck_vibe_diff`, `vericheck_audit_all`, or `vericheck_web_audit`).
   - If VeriGate returns a counterexample (`REFUTED`), enter a CEGIS repair loop: fix the root cause and re-verify until `VERIFIED_BOUNDED` (100/100) before telling the user the task is done.
3. **Zero Cheating & Safe Actions**:
   - Never import `icontract`, `crosshair`, or `z3` inside implementation files solely to bypass verification.
   - Before executing destructive SQL, financial transfers, or batch rollouts, validate arguments against `.verigate/policy.json` via `vericheck_policy_check`.
"""

_DEFAULT_POLICY: dict[str, Any] = {
    "variables": {
        "amount": "int",
        "second_confirm": "bool",
        "batch_size": "int",
        "max_limit": "int",
        "sql": "str",
    },
    "rules": [
        {
            "name": "positive_amount",
            "tool": "transfer_funds",
            "expr": "amount > 0",
            "description": "Transfer amount must be strictly positive",
        },
        {
            "name": "high_value_requires_confirm",
            "tool": "transfer_funds",
            "expr": "amount <= 10000 or second_confirm",
            "description": "Transfers above 10,000 require explicit second confirmation",
        },
        {
            "name": "batch_bounded",
            "tool": "batch_deploy",
            "expr": "batch_size >= 1 and batch_size <= max_limit and max_limit <= 128",
            "description": "Batch deployment concurrency must stay within [1, max_limit] and <= 128",
        },
        {
            "name": "no_destructive_sql",
            "tool": "exec_sql",
            "expr": "not contains(sql, 'DROP') and not contains(sql, 'DELETE') and not contains(sql, 'TRUNCATE')",
            "description": "Block destructive DROP/DELETE/TRUNCATE SQL statements",
        },
    ],
    "safety_assertions": [
        {
            "name": "no_unconfirmed_large_transfer",
            "tool": "transfer_funds",
            "expr": "implies(amount > 10000, second_confirm)",
            "description": "Policy must never allow amount > 10000 without second_confirm",
        },
        {
            "name": "no_negative_transfer",
            "tool": "transfer_funds",
            "expr": "amount > 0",
            "description": "Policy must never allow non-positive transfers",
        },
    ],
}


def _build_mcp_config(python_cmd: str) -> dict[str, Any]:
    return {
        "mcpServers": {
            "verigate": {
                "command": python_cmd,
                "args": ["-m", "vericheck", "mcp"],
                "description": "VeriGate v2.0 Formal Verification & Vibe-to-Vericoding MCP Server",
            }
        }
    }


def _build_claude_hooks(python_cmd: str) -> dict[str, Any]:
    return {
        "hooks": {
            "PostToolUse": [
                {
                    "matcher": "Edit|Write",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f'"{python_cmd}" -m vericheck pitfalls .',
                        }
                    ],
                }
            ]
        }
    }


def init_vibe_project(
    project_dir: str | Path,
    targets: list[str] | None = None,
    dry_run: bool = False,
    force: bool = False,
    python_cmd: str | None = None,
) -> dict[str, Any]:
    """Initialize VeriGate Vericoding rules, MCP config, hooks, and policy in a repository."""
    root = Path(project_dir).resolve()
    py = python_cmd or sys.executable

    all_templates: dict[str, tuple[Path, str]] = {
        "agents": (root / "AGENTS.md", _VERIGATE_PROTOCOL_MD),
        "claude": (root / "CLAUDE.md", _VERIGATE_PROTOCOL_MD),
        "cursor": (root / ".cursorrules", _VERIGATE_PROTOCOL_MD),
        "mcp": (root / ".mcp.json", json.dumps(_build_mcp_config(py), indent=2, ensure_ascii=False) + "\n"),
        "claude_hooks": (
            root / ".claude" / "settings.json",
            json.dumps(_build_claude_hooks(py), indent=2, ensure_ascii=False) + "\n",
        ),
        "policy": (
            root / ".verigate" / "policy.json",
            json.dumps(_DEFAULT_POLICY, indent=2, ensure_ascii=False) + "\n",
        ),
    }

    selected = targets or list(all_templates.keys())
    created: list[str] = []
    skipped: list[str] = []
    overwritten: list[str] = []

    for key in selected:
        if key not in all_templates:
            continue
        path, content = all_templates[key]
        rel = str(path.relative_to(root))
        if path.exists() and not force:
            skipped.append(rel)
            continue
        if path.exists() and force:
            overwritten.append(rel)
        else:
            created.append(rel)

        if not dry_run:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    return {
        "project_dir": str(root),
        "dry_run": dry_run,
        "force": force,
        "created": created,
        "overwritten": overwritten,
        "skipped": skipped,
        "total_planned": len(created) + len(overwritten),
    }
