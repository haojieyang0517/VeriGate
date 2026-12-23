"""VeriGate v2.0: Vibe-to-Vericoding mathematical trust layer for AI-generated Python code."""

__app_name__ = "VeriGate"
__version__ = "2.0.0"

from .cegis import build_repair_packet, run_cegis_repair
from .guardrail import FormalPolicyGuard, PolicyRule, PolicyViolationError
from .runtime import replay_recorded_cases, shadow_compare, shadow_guard
from .specify import compile_vibe_spec, verify_spec_lock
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
]
