"""Abstract base interface for unbounded deductive verification backends."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class BackendResult:
    backend: str
    file_path: str
    status: str                  # PROVEN_UNBOUNDED / REFUTED / UNAVAILABLE / ERROR / TIMEOUT
    elapsed_seconds: float
    smt_proof_path: str | None = None
    diagnostics: list[str] = field(default_factory=list)
    raw_output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ProofBackend(ABC):
    name: str = "base"

    @abstractmethod
    def is_available(self) -> bool:
        ...

    @abstractmethod
    def check_environment(self) -> dict[str, object]:
        ...

    @abstractmethod
    def verify_file(
        self,
        file_path: str | Path,
        timeout: float = 30.0,
        smt_out: str | Path | None = None,
    ) -> BackendResult:
        ...
