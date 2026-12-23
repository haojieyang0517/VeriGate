"""#6 Pluggable Unbounded Deductive Proof Backends (Dafny / Nagini)."""

from .base import BackendResult, ProofBackend
from .dafny_backend import DafnyBackend
from .nagini_backend import NaginiBackend

BACKEND_REGISTRY: dict[str, ProofBackend] = {
    "dafny": DafnyBackend(),
    "nagini": NaginiBackend(),
}


def get_backend(name: str) -> ProofBackend:
    key = name.lower()
    if key not in BACKEND_REGISTRY:
        raise KeyError(f"Unknown proof backend '{name}'. Available: {', '.join(BACKEND_REGISTRY)}")
    return BACKEND_REGISTRY[key]


def list_backends_status() -> list[dict[str, object]]:
    return [b.check_environment() for b in BACKEND_REGISTRY.values()]


__all__ = [
    "BackendResult",
    "ProofBackend",
    "DafnyBackend",
    "NaginiBackend",
    "get_backend",
    "list_backends_status",
]
