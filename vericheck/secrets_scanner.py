"""#2 Hardcoded Secrets & High-Entropy Credential Scanner (`vericheck secrets`, Gitleaks style).

Strictly read-only scanner combining:
1. Known provider token signatures (OpenAI, GitHub, AWS, Private Keys, JWT, Slack, generic password/secret assignments).
2. Shannon entropy detection on suspicious credential variable assignments.
"""

from __future__ import annotations

import ast
import math
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .scanner import _iter_python_files

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("OPENAI_API_KEY", "HIGH", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("AWS_ACCESS_KEY", "HIGH", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", "HIGH", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("PRIVATE_KEY_HEADER", "HIGH", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("SLACK_TOKEN", "HIGH", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("JWT_TOKEN", "MEDIUM", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
]

CREDENTIAL_VAR_HINTS = (
    "api_key", "apikey", "secret", "password", "passwd", "pwd",
    "token", "access_key", "private_key", "auth_key", "signing_key",
)

PLACEHOLDER_WORDS = {
    "changeme", "change-in-ci", "example", "placeholder", "your_key_here",
    "your-api-key", "test", "dummy", "fake", "none", "null", "xxx",
}


@dataclass
class SecretFinding:
    file_path: str
    lineno: int
    kind: str
    severity: str       # HIGH / MEDIUM
    masked_preview: str
    detail: str


@dataclass
class SecretsReport:
    target_path: str
    files_scanned: int
    findings: list[SecretFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _mask(secret: str) -> str:
    if len(secret) <= 8:
        return "****"
    return f"{secret[:4]}...{secret[-4:]}"


def _is_placeholder(val: str) -> bool:
    low = val.lower().strip()
    return any(w in low for w in PLACEHOLDER_WORDS) or low.startswith(("http://", "https://", "env:"))


def scan_secrets(target_path: str | Path) -> SecretsReport:
    """Strictly read-only secret & high-entropy credential scan."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    files = _iter_python_files(root)
    findings: list[SecretFinding] = []
    seen: set[tuple[str, int, str]] = set()

    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        rel = fp.name if root.is_file() else str(fp.relative_to(root))

        # 1. Regex signature scan line by line
        for lineno, line in enumerate(src.splitlines(), 1):
            for kind, sev, pat in SECRET_PATTERNS:
                m = pat.search(line)
                if m and not _is_placeholder(m.group(0)):
                    key = (rel, lineno, kind)
                    if key not in seen:
                        seen.add(key)
                        findings.append(
                            SecretFinding(
                                file_path=rel,
                                lineno=lineno,
                                kind=kind,
                                severity=sev,
                                masked_preview=_mask(m.group(0)),
                                detail=f"Detected {kind} literal in source code.",
                            )
                        )

        # 2. AST high-entropy credential assignment check
        try:
            tree = ast.parse(src, filename=str(fp))
        except Exception:
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                var_name = node.targets[0].id
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    val = node.value.value.strip()
                    low_var = var_name.lower()
                    if (
                        any(h in low_var for h in CREDENTIAL_VAR_HINTS)
                        and len(val) >= 16
                        and not _is_placeholder(val)
                        and " " not in val
                    ):
                        ent = _shannon_entropy(val)
                        if ent >= 3.5:
                            lineno = getattr(node, "lineno", 0)
                            key = (rel, lineno, "HIGH_ENTROPY_CREDENTIAL")
                            if key not in seen:
                                seen.add(key)
                                findings.append(
                                    SecretFinding(
                                        file_path=rel,
                                        lineno=lineno,
                                        kind="HIGH_ENTROPY_CREDENTIAL",
                                        severity="MEDIUM",
                                        masked_preview=_mask(val),
                                        detail=f"Variable '{var_name}' assigned high-entropy string (entropy={ent:.2f}, len={len(val)}).",
                                    )
                                )

    return SecretsReport(
        target_path=str(root),
        files_scanned=len(files),
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
