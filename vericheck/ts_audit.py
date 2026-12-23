"""#4 TypeScript / React / Next.js Vibe Coding Contract Guard (`verigate ts-audit`).

Zero-dependency (no Node.js / tsc required) read-only scanner catching the most
frequent frontend Vibe Coding security & type-safety regressions:
1. FRONTEND_SECRET_EXPOSURE: `NEXT_PUBLIC_*` / `VITE_*` / `REACT_APP_*` exposing secret keys/tokens.
2. XSS_DANGEROUS_HTML: `dangerouslySetInnerHTML`, `.innerHTML =`, `document.write(`.
3. UNSAFE_EVAL: `eval(`, `new Function(`.
4. TS_TYPE_BYPASS: AI silently inserting `@ts-ignore`, `@ts-nocheck`, `as any`, or `: any`.
5. UNBOUNDED_USE_EFFECT: `useEffect(() => { ... setX(...) })` missing dependency array (infinite loop risk).
6. SILENT_EMPTY_CATCH: Empty `catch (...) {}` blocks swallowing runtime errors.
7. PACKAGE_JSON_RISK: Wildcard `*` versions, risky `postinstall` commands, or typo-squatted npm packages.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SKIP_DIRS = {"node_modules", ".next", "dist", "build", ".git", ".venv", "venv", "coverage", "__pycache__"}
TS_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}

POPULAR_NPM = {
    "react", "react-dom", "next", "axios", "lodash", "express", "zod",
    "typescript", "tailwindcss", "prisma", "drizzle-orm", "vite", "eslint",
    "prettier", "zustand", "redux", "lucide-react", "framer-motion", "stripe",
}

_RE_PUBLIC_SECRET = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|TOKEN|PASSWORD|SERVICE_ROLE|API_KEY)[A-Z0-9_]*\b"
)
_RE_XSS = re.compile(r"(dangerouslySetInnerHTML|\.innerHTML\s*=|\bdocument\.write\s*\()")
_RE_EVAL = re.compile(r"(\beval\s*\(|\bnew\s+Function\s*\()")
_RE_TS_BYPASS = re.compile(r"(@ts-ignore|@ts-nocheck|\bas\s+any\b|:\s*any\b)")
_RE_EMPTY_CATCH = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
_RE_USE_EFFECT_NO_DEPS = re.compile(
    r"useEffect\s*\(\s*(?:async\s*)?\(\s*\)\s*=>\s*\{[^}]*\bset[A-Z][A-Za-z0-9_]*\s*\([^}]*\}\s*\)"
)


@dataclass
class TSAuditFinding:
    severity: str       # HIGH / MEDIUM / LOW
    kind: str
    file: str
    line: int
    detail: str


@dataclass
class TSAuditReport:
    target_path: str
    files_scanned: int
    passed: bool
    findings: list[TSAuditFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = curr
    return prev[-1]


def _iter_frontend_files(root: Path) -> tuple[list[Path], list[Path], list[Path]]:
    code_files: list[Path] = []
    env_files: list[Path] = []
    pkg_files: list[Path] = []

    if root.is_file():
        if root.suffix.lower() in TS_EXTENSIONS:
            code_files.append(root)
        elif root.name == "package.json":
            pkg_files.append(root)
        elif root.name.startswith(".env"):
            env_files.append(root)
        return code_files, env_files, pkg_files

    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file():
            continue
        if p.suffix.lower() in TS_EXTENSIONS:
            code_files.append(p)
        elif p.name == "package.json":
            pkg_files.append(p)
        elif p.name.startswith(".env"):
            env_files.append(p)

    return code_files, env_files, pkg_files


def scan_ts_project(target_path: str | Path) -> TSAuditReport:
    """Strictly read-only scan of TypeScript/JavaScript/React/Next.js frontend files."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    code_files, env_files, pkg_files = _iter_frontend_files(root)

    findings: list[TSAuditFinding] = []
    total_scanned = len(code_files) + len(env_files) + len(pkg_files)

    # 1. Code files (.ts/.tsx/.js/.jsx)
    for fp in code_files:
        text = fp.read_text(encoding="utf-8", errors="replace")
        rel = str(fp)
        lines = text.splitlines()

        for idx, line in enumerate(lines, 1):
            if _RE_PUBLIC_SECRET.search(line):
                findings.append(
                    TSAuditFinding(
                        severity="HIGH",
                        kind="FRONTEND_SECRET_EXPOSURE",
                        file=rel,
                        line=idx,
                        detail=f"Public browser env var exposes sensitive secret name: `{line.strip()[:80]}`",
                    )
                )
            if _RE_XSS.search(line):
                findings.append(
                    TSAuditFinding(
                        severity="HIGH",
                        kind="XSS_DANGEROUS_HTML",
                        file=rel,
                        line=idx,
                        detail="Potential XSS vector (`dangerouslySetInnerHTML` / `innerHTML` / `document.write`).",
                    )
                )
            if _RE_EVAL.search(line):
                findings.append(
                    TSAuditFinding(
                        severity="HIGH",
                        kind="UNSAFE_EVAL",
                        file=rel,
                        line=idx,
                        detail="Dynamic code execution (`eval` / `new Function`) detected.",
                    )
                )
            m_bypass = _RE_TS_BYPASS.search(line)
            if m_bypass:
                findings.append(
                    TSAuditFinding(
                        severity="MEDIUM",
                        kind="TS_TYPE_BYPASS",
                        file=rel,
                        line=idx,
                        detail=f"TypeScript safety bypass `{m_bypass.group(1)}` weakens static guarantees.",
                    )
                )

        # Multi-line patterns: empty catch & useEffect missing deps
        for m in _RE_EMPTY_CATCH.finditer(text):
            lineno = text[: m.start()].count("\n") + 1
            findings.append(
                TSAuditFinding(
                    severity="MEDIUM",
                    kind="SILENT_EMPTY_CATCH",
                    file=rel,
                    line=lineno,
                    detail="Empty `catch {}` block silently swallows runtime errors.",
                )
            )
        for m in _RE_USE_EFFECT_NO_DEPS.finditer(text):
            lineno = text[: m.start()].count("\n") + 1
            findings.append(
                TSAuditFinding(
                    severity="MEDIUM",
                    kind="UNBOUNDED_USE_EFFECT",
                    file=rel,
                    line=lineno,
                    detail="`useEffect` calls state setter without a dependency array (infinite re-render loop risk).",
                )
            )

    # 2. .env files
    for ef in env_files:
        rel = str(ef)
        for idx, line in enumerate(ef.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if line.strip().startswith("#"):
                continue
            if _RE_PUBLIC_SECRET.search(line):
                findings.append(
                    TSAuditFinding(
                        severity="HIGH",
                        kind="FRONTEND_SECRET_EXPOSURE",
                        file=rel,
                        line=idx,
                        detail=f"Secret exposed to client bundle via public env prefix: `{line.split('=', 1)[0].strip()}`",
                    )
                )

    # 3. package.json checks
    for pf in pkg_files:
        rel = str(pf)
        try:
            data = json.loads(pf.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue

        scripts = data.get("scripts") or {}
        for hook in ("preinstall", "postinstall", "install"):
            cmd = str(scripts.get(hook, ""))
            if cmd and any(k in cmd.lower() for k in ("curl ", "wget ", "powershell", "bash -c", "sh -c")):
                findings.append(
                    TSAuditFinding(
                        severity="HIGH",
                        kind="PACKAGE_JSON_RISK",
                        file=rel,
                        line=1,
                        detail=f"Suspicious lifecycle script `{hook}` runs external shell command: `{cmd[:80]}`",
                    )
                )

        for dep_key in ("dependencies", "devDependencies"):
            deps = data.get(dep_key) or {}
            for pkg, ver in deps.items():
                if str(ver).strip() in {"*", "latest"}:
                    findings.append(
                        TSAuditFinding(
                            severity="MEDIUM",
                            kind="PACKAGE_JSON_RISK",
                            file=rel,
                            line=1,
                            detail=f"Unpinned wildcard dependency `{pkg}: {ver}` risks supply-chain drift.",
                        )
                    )
                if pkg not in POPULAR_NPM and not pkg.startswith("@"):
                    close = [p for p in POPULAR_NPM if 0 < _levenshtein(pkg.lower(), p) <= 1]
                    if close:
                        findings.append(
                            TSAuditFinding(
                                severity="HIGH",
                                kind="PACKAGE_JSON_RISK",
                                file=rel,
                                line=1,
                                detail=f"Dependency `{pkg}` looks like typo-squatted/slopsquatted version of {close}.",
                            )
                        )

    high_count = sum(1 for f in findings if f.severity == "HIGH")
    return TSAuditReport(
        target_path=str(root),
        files_scanned=total_scanned,
        passed=high_count == 0,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 4),
    )
