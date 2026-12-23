"""VeriGate v1.0: Full-lifecycle mathematical trust layer for AI-generated Python code."""

__app_name__ = "VeriGate"
__version__ = "1.0.0"

from .cegis import build_repair_packet, run_cegis_repair
from .guardrail import FormalPolicyGuard, PolicyRule, PolicyViolationError
from .runtime import replay_recorded_cases, shadow_compare, shadow_guard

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
]
