"""VeriGate v4.0: Full-stack real-time Vibe-to-Vericoding mathematical trust layer."""

__app_name__ = "VeriGate"
__version__ = "4.0.0"

from .api_contract import compare_api_contracts, compare_openapi_dicts, compare_python_api_sources
from .cegis import build_repair_packet, run_cegis_repair
from .fsm_checker import verify_fsm, verify_fsm_dict
from .guardrail import FormalPolicyGuard, PolicyRule, PolicyViolationError
from .lsp_server import VeriGateLSPServer, diagnose_document
from .pr_gate import run_pr_gate
from .race_checker import fuzz_concurrent_invariant, scan_race_conditions
from .runtime import replay_recorded_cases, shadow_compare, shadow_guard
from .specify import compile_vibe_spec, verify_spec_lock
from .ts_audit import scan_ts_project
from .vibe_diff import analyze_source_pair, analyze_vibe_diff
from .vibe_init import init_vibe_project
from .web_audit import scan_web_invariants

__all__ = [
    "__app_name__",
    "__version__",
    "FormalPolicyGuard",
    "PolicyRule",
    "PolicyViolationError",
    "shadow_guard",
    "shadow_compare",
    "replay_recorded_cases",
    "build_repair_packet",
    "run_cegis_repair",
    "init_vibe_project",
    "compile_vibe_spec",
    "verify_spec_lock",
    "analyze_source_pair",
    "analyze_vibe_diff",
    "scan_web_invariants",
    "verify_fsm",
    "verify_fsm_dict",
    "compare_api_contracts",
    "compare_openapi_dicts",
    "compare_python_api_sources",
    "scan_ts_project",
    "run_pr_gate",
    "scan_race_conditions",
    "fuzz_concurrent_invariant",
    "diagnose_document",
    "VeriGateLSPServer",
]
