"""Nagini (ETH Zurich) static deductive verifier backend for Python (Viper/Z3)."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

from .base import BackendResult, ProofBackend


class NaginiBackend(ProofBackend):
    name = "nagini"

    def is_available(self) -> bool:
        return shutil.which("nagini") is not None

    def check_environment(self) -> dict[str, object]:
        exe = shutil.which("nagini")
        return {
            "backend": self.name,
            "available": exe is not None,
            "executable": exe,
            "version": None,
            "guarantee": "PROVEN_UNBOUNDED (Separation Logic via Viper + Z3, supports concurrency)",
            "install_hint": "Requires Java 11+ & Z3; install via: pip install nagini (or ETH Zurich Docker image)",
        }

    def verify_file(
        self,
        file_path: str | Path,
        timeout: float = 45.0,
        smt_out: str | Path | None = None,
    ) -> BackendResult:
        start = time.perf_counter()
        path = Path(file_path)
        exe = shutil.which("nagini")
        if not exe:
            return BackendResult(
                backend=self.name,
                file_path=str(path),
                status="UNAVAILABLE",
                elapsed_seconds=round(time.perf_counter() - start, 3),
                diagnostics=[
                    "Nagini CLI is not installed in PATH.",
                    "See https://github.com/marcoeilers/nagini (requires JVM + Viper + Z3).",
                ],
            )
        if not path.exists():
            return BackendResult(
                backend=self.name,
                file_path=str(path),
                status="ERROR",
                elapsed_seconds=round(time.perf_counter() - start, 3),
                diagnostics=[f"File not found: {path}"],
            )

        cmd = [exe, str(path.resolve())]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                encoding="utf-8",
                errors="replace",
            )
        except subprocess.TimeoutExpired:
            return BackendResult(
                backend=self.name,
                file_path=str(path),
                status="TIMEOUT",
                elapsed_seconds=round(time.perf_counter() - start, 3),
                diagnostics=[f"Nagini verification timed out after {timeout}s."],
            )

        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        elapsed = round(time.perf_counter() - start, 3)
        if proc.returncode == 0 and "Verification successful" in out:
            return BackendResult(
                backend=self.name,
                file_path=str(path),
                status="PROVEN_UNBOUNDED",
                elapsed_seconds=elapsed,
                diagnostics=["Nagini proved unbounded correctness & memory/concurrency safety."],
                raw_output=out,
            )

        diag_lines = [ln.strip() for ln in out.splitlines() if ln.strip()][:10]
        return BackendResult(
            backend=self.name,
            file_path=str(path),
            status="REFUTED",
            elapsed_seconds=elapsed,
            diagnostics=diag_lines or ["Nagini verification failed."],
            raw_output=out,
        )
