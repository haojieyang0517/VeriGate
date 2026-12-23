"""P3 Local MCP Server for VeriCheck (Zero-dependency JSON-RPC 2.0 over stdio).

Implements the Model Context Protocol (MCP) stdio transport so any coding agent
(Antigravity, Claude Code, Cursor, Windsurf, etc.) can invoke formal verification tools:
- vericheck_list_specs
- vericheck_verify_file
- vericheck_scan_project (strictly read-only)
- vericheck_audit_spec

Run via:
    python -m vericheck mcp
"""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .analytics import summarize_project_scan
from .api_contract import compare_api_contracts
from .async_checker import scan_async_issues
from .attestation import create_attestation, verify_receipt
from .audit_all import run_full_audit
from .autofix import run_autofix
from .backends import get_backend, list_backends_status
from .cegis import run_cegis_repair
from .complexity import measure_big_o, scan_redos
from .dead_code import scan_dead_code
from .equiv import check_equivalence
from .fsm_checker import verify_fsm
from .guardrail import FormalPolicyGuard
from .lsp_server import diagnose_document
from .metamorphic import run_metamorphic_check
from .mutator import run_mutation_test
from .numerical import check_numerical_stability
from .pitfalls import scan_pitfalls
from .pr_gate import run_pr_gate
from .race_checker import scan_race_conditions
from .scanner import scan_project
from .secrets_scanner import scan_secrets
from .spec_miner import mine_specifications
from .specify import compile_vibe_spec
from .specs.algorithms import list_specs
from .stateful import run_stateful_check
from .supply_chain import scan_supply_chain
from .sympy_checker import analyze_file_domains, check_identity
from .taint import scan_taint
from .ts_audit import scan_ts_project
from .verifier import audit_spec, verify_file
from .vibe_diff import analyze_source_pair, analyze_vibe_diff
from .vibe_init import init_vibe_project
from .web_audit import scan_web_invariants

PROTOCOL_VERSION = "2024-11-05"

TOOLS_MANIFEST: list[dict[str, Any]] = [
    {
        "name": "vericheck_list_specs",
        "description": "List all built-in formal mathematical algorithm specifications available in VeriCheck.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_verify_file",
        "description": (
            "Formally verify a Python file against a built-in spec (or 'self' for inline @icontract) "
            "using L0 Anti-Cheating + Hypothesis fast pre-filter + Z3/CrossHair + hidden postamble checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string", "description": "Absolute or relative path to the Python file"},
                "spec_name": {
                    "type": "string",
                    "description": "Built-in spec name (e.g. 'binary_search', 'sort_list', 'two_sum') or 'self'",
                },
                "timeout": {"type": "number", "default": 6.0, "description": "Per-condition Z3 timeout in seconds"},
                "use_cache": {"type": "boolean", "default": True, "description": "Use spec_hash+code_hash cache"},
                "use_fast_probe": {"type": "boolean", "default": True, "description": "Run Hypothesis pre-filter first"},
            },
            "required": ["file_path", "spec_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_scan_project",
        "description": (
            "Strictly read-only AST triage + L1 zero-spec formal safety scan (Z3/CrossHair + NaN/boundary probes) "
            "on any external Python project directory or file. Never modifies target files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Path to Python project directory or file"},
                "triage_only": {"type": "boolean", "default": False, "description": "Only run AST triage without Z3"},
                "max_funcs": {"type": "integer", "default": 10, "description": "Max typed pure functions to probe"},
                "timeout": {"type": "number", "default": 4.0, "description": "Per-condition Z3 timeout in seconds"},
            },
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_audit_spec",
        "description": "Run Vacuity Check (satisfiability) and Mutation/Trivial-Solution Audit on a built-in spec.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec_name": {"type": "string", "description": "Built-in spec name to audit"},
                "timeout": {"type": "number", "default": 5.0, "description": "Per-condition Z3 timeout in seconds"},
            },
            "required": ["spec_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_diff_equiv",
        "description": "Semantic equivalence check between two Python implementations without needing a manual spec.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_a": {"type": "string"},
                "file_b": {"type": "string"},
                "func_name": {"type": "string"},
                "timeout": {"type": "number", "default": 6.0},
            },
            "required": ["file_a", "file_b", "func_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_metamorphic",
        "description": "Run metamorphic property checks (idempotent, permutation_invariant, monotone_non_decreasing, additive_shift, roundtrip_inverse).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "func_name": {"type": "string"},
                "relations": {"type": "array", "items": {"type": "string"}},
                "inverse_name": {"type": "string"},
                "tol": {"type": "number", "default": 0.0001},
            },
            "required": ["file_path", "func_name", "relations"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_mutate",
        "description": "Run AST mutation testing on a verified Python file to measure formal spec strength (Mutation Score).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "spec_name": {"type": "string"},
                "max_mutants": {"type": "integer", "default": 12},
            },
            "required": ["file_path", "spec_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_sympy_check",
        "description": "SymPy symbolic algebra checker: prove an identity ('lhs == rhs') or inspect a Python file for poles & sqrt/log domain errors.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "identity": {"type": "string"},
                "file_path": {"type": "string"},
                "func_name": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_prove_backend",
        "description": "Invoke unbounded deductive proof backend (dafny or nagini) or inspect backend availability.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "backend": {"type": "string", "enum": ["dafny", "nagini", "list"]},
                "file_path": {"type": "string"},
                "smt_out": {"type": "string"},
            },
            "required": ["backend"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_mine_spec",
        "description": "Dynamically mine candidate @icontract postconditions from Hypothesis execution traces.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "func_name": {"type": "string"},
                "samples": {"type": "integer", "default": 120},
            },
            "required": ["file_path", "func_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_stateful",
        "description": "Stateful model checking on a Python class via Hypothesis RuleBasedStateMachine.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "class_name": {"type": "string"},
                "invariant_expr": {"type": "string"},
            },
            "required": ["file_path", "class_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_complexity",
        "description": "Read-only ReDoS regex backtracking scan and optional empirical Big-O time complexity check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
                "func_name": {"type": "string"},
                "max_order": {"type": "string"},
            },
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_taint",
        "description": "Read-only AST taint analysis tracing untrusted sources to dangerous sinks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
            },
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_numerical",
        "description": "Check floating-point numerical stability & catastrophic cancellation against 50-digit mpmath.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "expr": {"type": "string"},
                "var": {"type": "string", "default": "x"},
            },
            "required": ["expr"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_supply_chain",
        "description": "Read-only AI hallucinated package & slopsquatting dependency audit (supports optional live PyPI check).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
                "check_pypi": {"type": "boolean", "default": False},
            },
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_async_check",
        "description": "Read-only asyncio deadlock, lock-order cycle, unawaited coroutine & event-loop blocking scan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
            },
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_attest",
        "description": "Verify a file and issue a tamper-evident in-toto HMAC-SHA256 proof receipt (or verify an existing receipt).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "spec_name": {"type": "string"},
                "receipt_path": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_audit_all",
        "description": "One-shot read-only full-stack audit combining L1 Symbolic, Taint, ReDoS, SymPy, Asyncio, Supply-Chain, Secrets, and Dead-Code checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
                "max_funcs": {"type": "integer", "default": 10},
                "check_pypi": {"type": "boolean", "default": False},
                "triage_only": {"type": "boolean", "default": False},
            },
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_secrets",
        "description": "Read-only scan for hardcoded API keys, tokens, private keys, and high-entropy credentials.",
        "inputSchema": {
            "type": "object",
            "properties": {"target_path": {"type": "string"}},
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_dead_code",
        "description": "Read-only AST scan for unreachable code, silent except:pass, unused imports, and unused helpers.",
        "inputSchema": {
            "type": "object",
            "properties": {"target_path": {"type": "string"}},
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_pitfalls",
        "description": "Read-only scan for unclosed files, mutable default args, loop late-binding lambdas, float==, and Pandas chained indexing.",
        "inputSchema": {
            "type": "object",
            "properties": {"target_path": {"type": "string"}},
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_fix_preview",
        "description": "Generate unified-diff preview for safe deterministic autofixes (unused imports & mutable defaults) without modifying disk.",
        "inputSchema": {
            "type": "object",
            "properties": {"target_path": {"type": "string"}},
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_policy_audit",
        "description": "Audit an AI Agent JSON policy with Z3 SMT solver for logical contradictions and safety bypass loopholes.",
        "inputSchema": {
            "type": "object",
            "properties": {"policy_path": {"type": "string"}},
            "required": ["policy_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_policy_check",
        "description": "Evaluate a concrete AI Agent tool call against a Z3 formal policy guardrail (ALLOWED / BLOCKED + optional receipt).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_path": {"type": "string"},
                "tool": {"type": "string"},
                "arguments": {"type": "object"},
                "emit_receipt": {"type": "boolean", "default": True},
            },
            "required": ["policy_path", "tool", "arguments"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_repair_packet",
        "description": "Generate a spec-locked CEGIS counterexample Repair Packet for a faulty Python file to guide automated repair.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "spec_name": {"type": "string"},
            },
            "required": ["file_path", "spec_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_init_vibe",
        "description": "Generate Vibe-to-Vericoding agent rules (AGENTS.md, CLAUDE.md, .cursorrules, .mcp.json, hooks, policy) in a repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "dry_run": {"type": "boolean", "default": True},
                "force": {"type": "boolean", "default": False},
            },
            "required": ["project_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_specify",
        "description": "Compile natural-language Vibe Coding requirements into a SHA-256 locked .verispec.json and @icontract skeleton.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string"},
                "func_name": {"type": "string"},
                "template": {"type": "string"},
                "out_dir": {"type": "string"},
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_vibe_diff",
        "description": "Detect AI silent tampering (removed asserts, contracts, auth guards), scope drift, and hallucinated imports.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "old_code": {"type": "string"},
                "new_code": {"type": "string"},
                "repo_dir": {"type": "string"},
                "base_ref": {"type": "string", "default": "HEAD"},
                "run_equiv": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_web_audit",
        "description": "Strictly read-only Web/SaaS security invariant scan (unauthenticated write endpoints, IDOR, open CORS, unchecked amounts).",
        "inputSchema": {
            "type": "object",
            "properties": {"target_path": {"type": "string"}},
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_fsm_check",
        "description": "Model-check a finite state machine (JSON or Python transition dict) for deadlocks, unreachable states, and forbidden transition paths.",
        "inputSchema": {
            "type": "object",
            "properties": {"spec_path": {"type": "string"}},
            "required": ["spec_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_api_contract",
        "description": "Detect breaking API contract changes between two OpenAPI JSONs or FastAPI/Pydantic Python files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "old_path": {"type": "string"},
                "new_path": {"type": "string"},
            },
            "required": ["old_path", "new_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_ts_audit",
        "description": "Zero-dependency read-only TypeScript/React/Next.js frontend security and type-bypass audit.",
        "inputSchema": {
            "type": "object",
            "properties": {"target_path": {"type": "string"}},
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_pr_gate",
        "description": "Aggregate all VeriGate gates into a GitHub PR Markdown Trust Passport with HMAC-SHA256 receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
                "base_ref": {"type": "string", "default": "HEAD"},
                "fsm_path": {"type": "string"},
            },
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_race_check",
        "description": "Read-only AST scan for concurrency race conditions, async TOCTOU double-spend/oversell, and unsynchronized shared-state mutations.",
        "inputSchema": {
            "type": "object",
            "properties": {"target_path": {"type": "string"}},
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericheck_lsp_diagnose",
        "description": "Run fast LSP-style inline diagnostics (line ranges + severity + message) on a single Python or TypeScript file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "text": {"type": "string"},
            },
            "required": ["file_path"],
            "additionalProperties": False,
        },
    },
]


def _handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "vericheck_list_specs":
        specs = [
            {
                "name": s.name,
                "function": s.function_name,
                "signature": f"{s.function_name}({s.signature}) -> {s.return_type}",
                "summary": s.summary,
                "preconditions": len(s.requires),
                "postconditions": len(s.ensures),
            }
            for s in list_specs()
        ]
        return {"specs": specs}

    if name == "vericheck_verify_file":
        report = verify_file(
            file_path=arguments["file_path"],
            spec_name=arguments["spec_name"],
            per_condition_timeout=float(arguments.get("timeout", 6.0)),
            use_cache=bool(arguments.get("use_cache", True)),
            use_fast_probe=bool(arguments.get("use_fast_probe", True)),
        )
        return report.to_dict()

    if name == "vericheck_scan_project":
        scan_rep = scan_project(
            target_path=arguments["target_path"],
            triage_only=bool(arguments.get("triage_only", False)),
            max_probe_funcs=int(arguments.get("max_funcs", 10)),
            per_condition_timeout=float(arguments.get("timeout", 4.0)),
        )
        payload = scan_rep.to_dict()
        payload["project_quality"] = summarize_project_scan(scan_rep)
        return payload

    if name == "vericheck_audit_spec":
        return audit_spec(
            spec_name=arguments["spec_name"],
            per_condition_timeout=float(arguments.get("timeout", 5.0)),
        )

    if name == "vericheck_diff_equiv":
        return check_equivalence(
            file_a=arguments["file_a"],
            file_b=arguments["file_b"],
            func_name=arguments["func_name"],
            timeout=float(arguments.get("timeout", 6.0)),
        ).to_dict()

    if name == "vericheck_metamorphic":
        return run_metamorphic_check(
            file_path=arguments["file_path"],
            func_name=arguments["func_name"],
            relations=list(arguments["relations"]),
            inverse_name=arguments.get("inverse_name"),
            tol=float(arguments.get("tol", 1e-4)),
        ).to_dict()

    if name == "vericheck_mutate":
        return run_mutation_test(
            file_path=arguments["file_path"],
            spec_name=arguments["spec_name"],
            max_mutants=int(arguments.get("max_mutants", 12)),
        ).to_dict()

    if name == "vericheck_sympy_check":
        if arguments.get("identity"):
            lhs, rhs = str(arguments["identity"]).split("==", 1)
            return check_identity(lhs.strip(), rhs.strip()).to_dict()
        return analyze_file_domains(
            file_path=arguments["file_path"],
            func_name=arguments.get("func_name"),
        ).to_dict()

    if name == "vericheck_prove_backend":
        b = str(arguments["backend"])
        if b == "list":
            return {"backends": list_backends_status()}
        return get_backend(b).verify_file(
            file_path=arguments["file_path"],
            smt_out=arguments.get("smt_out"),
        ).to_dict()

    if name == "vericheck_mine_spec":
        return mine_specifications(
            file_path=arguments["file_path"],
            func_name=arguments["func_name"],
            max_samples=int(arguments.get("samples", 120)),
        ).to_dict()

    if name == "vericheck_stateful":
        return run_stateful_check(
            file_path=arguments["file_path"],
            class_name=arguments["class_name"],
            invariant_expr=arguments.get("invariant_expr"),
        ).to_dict()

    if name == "vericheck_complexity":
        out: dict[str, Any] = {"redos": scan_redos(arguments["target_path"]).to_dict()}
        if arguments.get("func_name"):
            out["big_o"] = measure_big_o(
                arguments["target_path"],
                arguments["func_name"],
                max_allowed_order=arguments.get("max_order"),
            ).to_dict()
        return out

    if name == "vericheck_taint":
        return scan_taint(arguments["target_path"]).to_dict()

    if name == "vericheck_numerical":
        return check_numerical_stability(
            expr_str=arguments["expr"],
            var_name=str(arguments.get("var", "x")),
        ).to_dict()

    if name == "vericheck_supply_chain":
        return scan_supply_chain(
            target_path=arguments["target_path"],
            check_pypi=bool(arguments.get("check_pypi", False)),
        ).to_dict()

    if name == "vericheck_async_check":
        return scan_async_issues(arguments["target_path"]).to_dict()

    if name == "vericheck_attest":
        if arguments.get("receipt_path"):
            return verify_receipt(arguments["receipt_path"])
        rep = verify_file(arguments["file_path"], arguments["spec_name"])
        return create_attestation(
            subject_paths=[arguments["file_path"]],
            predicate={"verdict": rep.verdict.value, "score": rep.score, "specHash": rep.spec_hash},
        )

    if name == "vericheck_audit_all":
        return run_full_audit(
            target_path=arguments["target_path"],
            max_probe_funcs=int(arguments.get("max_funcs", 10)),
            check_pypi=bool(arguments.get("check_pypi", False)),
            triage_only=bool(arguments.get("triage_only", False)),
        ).to_dict()

    if name == "vericheck_secrets":
        return scan_secrets(arguments["target_path"]).to_dict()

    if name == "vericheck_dead_code":
        return scan_dead_code(arguments["target_path"]).to_dict()

    if name == "vericheck_pitfalls":
        return scan_pitfalls(arguments["target_path"]).to_dict()

    if name == "vericheck_fix_preview":
        return run_autofix(arguments["target_path"], apply=False).to_dict()

    if name == "vericheck_policy_audit":
        return FormalPolicyGuard.from_json_file(arguments["policy_path"]).audit_policy().to_dict()

    if name == "vericheck_policy_check":
        guard = FormalPolicyGuard.from_json_file(arguments["policy_path"])
        return guard.check_action(
            tool=arguments["tool"],
            arguments=dict(arguments["arguments"]),
            emit_receipt=bool(arguments.get("emit_receipt", True)),
        ).to_dict()

    if name == "vericheck_repair_packet":
        return run_cegis_repair(
            file_path=arguments["file_path"],
            spec_name=arguments["spec_name"],
        ).to_dict()

    if name == "vericheck_init_vibe":
        return init_vibe_project(
            project_dir=arguments["project_dir"],
            dry_run=bool(arguments.get("dry_run", True)),
            force=bool(arguments.get("force", False)),
        )

    if name == "vericheck_specify":
        return compile_vibe_spec(
            prompt_text=arguments["prompt"],
            func_name=arguments.get("func_name"),
            template=arguments.get("template"),
            out_dir=arguments.get("out_dir"),
        )

    if name == "vericheck_vibe_diff":
        if "old_code" in arguments and "new_code" in arguments:
            return analyze_source_pair(
                old_source=arguments["old_code"],
                new_source=arguments["new_code"],
                run_equiv=bool(arguments.get("run_equiv", False)),
            ).to_dict()
        return analyze_vibe_diff(
            repo_dir=arguments.get("repo_dir", "."),
            base_ref=arguments.get("base_ref", "HEAD"),
            run_equiv=bool(arguments.get("run_equiv", False)),
        ).to_dict()

    if name == "vericheck_web_audit":
        return scan_web_invariants(arguments["target_path"]).to_dict()

    if name == "vericheck_fsm_check":
        return verify_fsm(arguments["spec_path"]).to_dict()

    if name == "vericheck_api_contract":
        return compare_api_contracts(arguments["old_path"], arguments["new_path"]).to_dict()

    if name == "vericheck_ts_audit":
        return scan_ts_project(arguments["target_path"]).to_dict()

    if name == "vericheck_pr_gate":
        return run_pr_gate(
            target_path=arguments["target_path"],
            base_ref=arguments.get("base_ref", "HEAD"),
            fsm_path=arguments.get("fsm_path"),
        ).to_dict()

    if name == "vericheck_race_check":
        return scan_race_conditions(arguments["target_path"]).to_dict()

    if name == "vericheck_lsp_diagnose":
        diags = diagnose_document(arguments["file_path"], text=arguments.get("text"))
        return {"file_path": arguments["file_path"], "count": len(diags), "diagnostics": diags}

    raise ValueError(f"Unknown tool: {name}")


def dispatch_jsonrpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Handle a single JSON-RPC 2.0 MCP request and return a response dict (or None for notifications)."""
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications (no id) require no response
    if req_id is None and method.startswith("notifications/"):
        return None

    try:
        if method == "initialize":
            result = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "verigate-mcp", "version": __version__},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS_MANIFEST}
        elif method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            data = _handle_tool_call(tool_name, tool_args)
            result = {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(data, ensure_ascii=False, indent=2),
                    }
                ],
                "isError": False,
            }
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    except Exception as exc:
        if method == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {type(exc).__name__}: {exc}"}],
                    "isError": True,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32603, "message": f"{type(exc).__name__}: {exc}"},
        }


def run_stdio_server() -> int:
    """Serve MCP over newline-delimited JSON-RPC 2.0 on stdin/stdout."""
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        resp = dispatch_jsonrpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()

    return 0
