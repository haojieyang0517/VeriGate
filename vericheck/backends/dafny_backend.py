"""Dafny unbounded deductive verification backend (with SMT-LIB2 proof artifact export)."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

from .base import BackendResult, ProofBackend


class DafnyBackend(ProofBackend):
    name = "dafny"

    def is_available(self) -> bool:
        return shutil.which("dafny") is not None

    def check_environment(self) -> dict[str, object]:
        exe = shutil.which("dafny")
        version = None
        if exe:
            try:
                proc = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
                version = (proc.stdout or proc.stderr).strip().splitlines()[0]
            except Exception:
                version = "unknown"
        return {
            "backend": self.name,
            "available": exe is not None,
            "executable": exe,
            "version": version,
            "guarantee": "PROVEN_UNBOUNDED (Deductive SMT via Boogie + Z3)",
            "install_hint": "Install .NET 8 SDK then run: dotnet tool install --global dafny",
        }

    def verify_file(
        self,
        file_path: str | Path,
        timeout: float = 30.0,
        smt_out: str | Path | None = None,
    ) -> BackendResult:
        start = time.perf_counter()
        path = Path(file_path)
        exe = shutil.which("dafny")
        if not exe:
            return BackendResult(
                backend=self.name,
                file_path=str(path),
                status="UNAVAILABLE",
                elapsed_seconds=round(time.perf_counter() - start, 3),
                diagnostics=[
                    "Dafny CLI is not installed in PATH.",
                    "Install .NET 8 SDK and run: dotnet tool install --global dafny",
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

        cmd = [exe, "verify", str(path.resolve())]
        smt_path_str: str | None = None
        if smt_out is not None:
            smt_p = Path(smt_out).resolve()
            smt_p.parent.mkdir(parents=True, exist_ok=True)
            cmd.append(f"--boogie-opt:/proverLog:{smt_p}")
            smt_path_str = str(smt_p)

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
                diagnostics=[f"Dafny verification timed out after {timeout}s."],
            )

        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        elapsed = round(time.perf_counter() - start, 3)
        if proc.returncode == 0 and "0 errors" in out:
            return BackendResult(
                backend=self.name,
                file_path=str(path),
                status="PROVEN_UNBOUNDED",
                elapsed_seconds=elapsed,
                smt_proof_path=smt_path_str,
                diagnostics=["Dafny verified 0 errors across the unbounded input domain."],
                raw_output=out,
            )

        diag_lines = [ln.strip() for ln in out.splitlines() if "Error" in ln or "error" in ln][:10]
        return BackendResult(
            backend=self.name,
            file_path=str(path),
            status="REFUTED",
            elapsed_seconds=elapsed,
            smt_proof_path=smt_path_str,
            diagnostics=diag_lines or ["Dafny verification failed."],
            raw_output=out,
        )
