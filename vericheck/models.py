"""Core data structures for formal verification reports (aligned with Vericoding Benchmark)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    """Overall formal verification verdict for a target function."""

    VERIFIED_BOUNDED = "VERIFIED_BOUNDED"  # Passed L0 + Z3 L1/L2 + Postamble checks
    REFUTED = "REFUTED"                    # Concrete counterexample or postamble failure
    CHEATING_DETECTED = "CHEATING_DETECTED"  # Bypass / verifier tampering / trivial stub
    STATIC_REJECTED = "STATIC_REJECTED"    # Failed AST / security / signature pre-check
    UNKNOWN = "UNKNOWN"                    # Solver timeout / unsupported construct / error


class FindingLevel(str, Enum):
    L0_STATIC = "L0_STATIC"          # Syntax, forbidden constructs, signature mismatch
    L0_CHEATING = "L0_CHEATING"      # Verification bypass / tampering / trivial stub
    L1_HYPOTHESIS = "L1_HYPOTHESIS"  # Caught in milliseconds by Hypothesis fast property pre-filter
    L1_SAFETY = "L1_SAFETY"          # Runtime exception (IndexError, ZeroDivisionError, etc.)
    L2_SPEC = "L2_SPEC"              # Formal business postcondition violation
    L2_POSTAMBLE = "L2_POSTAMBLE"    # Hidden postamble unit-test failure (catches weak-spec exploits)


@dataclass
class Counterexample:
    """A concrete input that refutes L1 safety, L2 formal spec, or hidden postamble tests."""

    level: FindingLevel
    call_expr: str                   # e.g. "binary_search([0], 0)"
    violated_property: str           # Description of the broken postcondition or exception
    raw_message: str                 # Raw message from CrossHair/Z3 or postamble runner
    confirmed: bool = False          # True if re-executed on real Python and reproduced
    actual_result: str | None = None # Actual return value or exception during confirmation


@dataclass
class CodeMetrics:
    """Complexity & size metrics inspired by Vericoding Benchmark (Section 4.2)."""

    code_chars: int = 0
    spec_chars: int = 0
    spec_ratio: float = 0.0          # code_chars / spec_chars
    line_count: int = 0
    cyclomatic_complexity: int = 1


@dataclass
class StaticCheckResult:
    passed: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    cheating_flags: list[str] = field(default_factory=list)
    function_found: bool = False
    param_names: list[str] = field(default_factory=list)
    metrics: CodeMetrics = field(default_factory=CodeMetrics)


@dataclass
class VerificationReport:
    """Structured formal verification report for a single Python file/function."""

    file_path: str
    spec_name: str
    function_name: str
    verdict: Verdict
    score: int                       # 0-100 normalized weighted quality score
    elapsed_seconds: float
    static_check: StaticCheckResult
    counterexamples: list[Counterexample] = field(default_factory=list)
    spec_clauses: list[str] = field(default_factory=list)
    issue_weights: dict[str, float] = field(default_factory=dict)
    postamble_passed: int = 0
    postamble_total: int = 0
    spec_hash: str = ""
    code_hash: str = ""
    cached: bool = False
    engine_stage: str = "Z3_CROSSHAIR"  # L0_GATE / HYPOTHESIS_FAST / Z3_CROSSHAIR / CACHE
    notes: list[str] = field(default_factory=list)
    raw_verifier_output: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["verdict"] = self.verdict.value
        for ce in data["counterexamples"]:
            ce["level"] = ce["level"].value if isinstance(ce["level"], Enum) else ce["level"]
        return data
