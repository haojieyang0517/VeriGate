"""#3 Vibe Diff Semantic Drift & Silent Tampering Guard (`verigate vibe-diff`).

Protects Vibe Coding sessions from the most dangerous AI failure modes during edits:
1. CONTRACT_WEAKENED / ASSERT_REMOVED: AI silently deletes/comments out `assert`,
   `@icontract.require`, `@icontract.ensure`, or test assertions to make checks pass.
2. AUTH_REMOVED: AI drops auth/RBAC decorators (`login_required`, `jwt_required`,
   `permission_required`) or FastAPI `Depends(get_current_user)` guards.
3. SCOPE_DRIFT: Unexpected deletion or signature change of functions outside intent.
4. HALLUCINATED_IMPORT / SLOPSQUATTING: Newly added non-stdlib, non-installed,
   or typo-squatted package imports.
5. Optional Z3 behavioral equivalence check (`diff-equiv`) on refactored functions.
"""

from __future__ import annotations

import ast
import importlib.util
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .equiv import check_equivalence

AUTH_KEYWORDS = (
    "login_required",
    "jwt_required",
    "auth_required",
    "permission_required",
    "requires_auth",
    "require_role",
    "require_permission",
    "admin_required",
    "get_current_user",
    "verify_token",
    "check_auth",
)

POPULAR_PACKAGES = {
    "requests", "numpy", "pandas", "fastapi", "flask", "django", "pydantic",
    "sqlalchemy", "pytest", "httpx", "aiohttp", "celery", "redis", "boto3",
    "scipy", "sympy", "z3", "hypothesis", "icontract", "crosshair", "mpmath",
    "uvicorn", "starlette", "click", "typer", "rich", "yaml", "PIL", "cv2",
    "sklearn", "torch", "transformers", "openai", "anthropic",
}


@dataclass
class VibeDiffFinding:
    severity: str       # HIGH / MEDIUM / INFO
    kind: str           # ASSERT_REMOVED / CONTRACT_WEAKENED / AUTH_REMOVED / FUNCTION_DELETED / SIGNATURE_CHANGED / HALLUCINATED_IMPORT / BEHAVIOR_DIVERGED
    file: str
    symbol: str
    detail: str


@dataclass
class VibeDiffReport:
    target: str
    files_compared: int
    passed: bool
    findings: list[VibeDiffFinding] = field(default_factory=list)
    added_functions: list[str] = field(default_factory=list)
    modified_functions: list[str] = field(default_factory=list)
    deleted_functions: list[str] = field(default_factory=list)
    equiv_checks: list[dict[str, Any]] = field(default_factory=list)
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


def _extract_file_facts(source: str) -> dict[str, Any]:
    tree = ast.parse(source)
    funcs: dict[str, dict[str, Any]] = {}
    imports: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imports.add(node.module.split(".")[0])

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decs = [ast.unparse(d) for d in node.decorator_list]
            contracts = [d for d in decs if "require" in d or "ensure" in d or "invariant" in d]
            auth_guards = [d for d in decs if any(k in d.lower() for k in AUTH_KEYWORDS)]
            # Also check FastAPI Depends(...) default args
            for default in node.args.defaults:
                txt = ast.unparse(default)
                if "Depends" in txt and any(k in txt.lower() for k in AUTH_KEYWORDS):
                    auth_guards.append(txt)

            assert_count = sum(1 for sub in ast.walk(node) if isinstance(sub, ast.Assert))
            args = [a.arg for a in node.args.args]
            funcs[node.name] = {
                "args": args,
                "contracts": contracts,
                "auth_guards": auth_guards,
                "assert_count": assert_count,
                "body_dump": ast.dump(node),
            }

    return {"functions": funcs, "imports": imports}


def _check_new_imports(
    new_imports: set[str],
    filename: str,
    local_names: set[str] | None = None,
) -> list[VibeDiffFinding]:
    findings: list[VibeDiffFinding] = []
    stdlib = getattr(sys, "stdlib_module_names", set())
    locals_set = local_names or set()

    for pkg in sorted(new_imports):
        if pkg in stdlib or pkg in locals_set or pkg.startswith("_"):
            continue
        # Check if installed in current Python environment
        try:
            spec = importlib.util.find_spec(pkg)
        except (ValueError, ModuleNotFoundError):
            spec = None
        if spec is not None:
            continue

        # Not stdlib and not installed: check if it looks like a typo-squatted popular package
        close = [p for p in POPULAR_PACKAGES if 0 < _levenshtein(pkg.lower(), p.lower()) <= 2]
        if close:
            findings.append(
                VibeDiffFinding(
                    severity="HIGH",
                    kind="HALLUCINATED_IMPORT",
                    file=filename,
                    symbol=pkg,
                    detail=f"New import '{pkg}' is not installed and looks like slopsquatting/typo of {close}",
                )
            )
        else:
            findings.append(
                VibeDiffFinding(
                    severity="MEDIUM",
                    kind="HALLUCINATED_IMPORT",
                    file=filename,
                    symbol=pkg,
                    detail=f"New import '{pkg}' is neither stdlib nor installed in current environment (verify package exists).",
                )
            )
    return findings


def analyze_source_pair(
    old_source: str,
    new_source: str,
    filename: str = "<memory>",
    run_equiv: bool = False,
    check_packages: bool = True,
    local_names: set[str] | None = None,
) -> VibeDiffReport:
    """Compare old vs new Python source strings for semantic drift, silent tampering, and hallucinated deps."""
    start = time.perf_counter()
    old_f = _extract_file_facts(old_source)
    new_f = _extract_file_facts(new_source)

    old_funcs = old_f["functions"]
    new_funcs = new_f["functions"]

    findings: list[VibeDiffFinding] = []
    added = sorted(set(new_funcs) - set(old_funcs))
    deleted = sorted(set(old_funcs) - set(new_funcs))
    modified: list[str] = []
    equiv_checks: list[dict[str, Any]] = []

    for fn in deleted:
        findings.append(
            VibeDiffFinding(
                severity="MEDIUM",
                kind="FUNCTION_DELETED",
                file=filename,
                symbol=fn,
                detail=f"Function '{fn}' was deleted in the edit (check for unintended scope drift).",
            )
        )

    for fn in sorted(set(old_funcs) & set(new_funcs)):
        of = old_funcs[fn]
        nf = new_funcs[fn]
        if of["body_dump"] != nf["body_dump"]:
            modified.append(fn)

        # 1. Contract weakening / removal
        if len(nf["contracts"]) < len(of["contracts"]):
            findings.append(
                VibeDiffFinding(
                    severity="HIGH",
                    kind="CONTRACT_WEAKENED",
                    file=filename,
                    symbol=fn,
                    detail=(
                        f"Formal contracts dropped on '{fn}': had {len(of['contracts'])}, "
                        f"now {len(nf['contracts'])}."
                    ),
                )
            )

        # 2. Auth guard removal
        if len(nf["auth_guards"]) < len(of["auth_guards"]):
            findings.append(
                VibeDiffFinding(
                    severity="HIGH",
                    kind="AUTH_REMOVED",
                    file=filename,
                    symbol=fn,
                    detail=(
                        f"Authentication/authorization guard removed on '{fn}': "
                        f"old={of['auth_guards']}, new={nf['auth_guards']}."
                    ),
                )
            )

        # 3. Assert removal
        if nf["assert_count"] < of["assert_count"]:
            findings.append(
                VibeDiffFinding(
                    severity="HIGH",
                    kind="ASSERT_REMOVED",
                    file=filename,
                    symbol=fn,
                    detail=(
                        f"Assertions reduced in '{fn}': had {of['assert_count']}, "
                        f"now {nf['assert_count']} (possible AI test/check weakening)."
                    ),
                )
            )

        # 4. Signature change
        if of["args"] != nf["args"]:
            findings.append(
                VibeDiffFinding(
                    severity="MEDIUM",
                    kind="SIGNATURE_CHANGED",
                    file=filename,
                    symbol=fn,
                    detail=f"Signature changed on '{fn}': {of['args']} -> {nf['args']}.",
                )
            )

        # 5. Optional Z3 behavioral equivalence check for modified same-signature functions
        if run_equiv and of["body_dump"] != nf["body_dump"] and of["args"] == nf["args"]:
            with tempfile.TemporaryDirectory(prefix="verigate_vdiff_") as td:
                fa = Path(td) / "old.py"
                fb = Path(td) / "new.py"
                fa.write_text(old_source, encoding="utf-8")
                fb.write_text(new_source, encoding="utf-8")
                eq = check_equivalence(fa, fb, func_name=fn, timeout=3.0)
                equiv_checks.append(eq.to_dict())
                if eq.status == "DIVERGENT" or eq.equivalent is False:
                    cex = (
                        f"args={eq.diffs[0].call_args} old={eq.diffs[0].result_a} new={eq.diffs[0].result_b}"
                        if eq.diffs
                        else eq.status
                    )
                    findings.append(
                        VibeDiffFinding(
                            severity="MEDIUM",
                            kind="BEHAVIOR_DIVERGED",
                            file=filename,
                            symbol=fn,
                            detail=f"Behavioral divergence proven: {cex}",
                        )
                    )

    if check_packages:
        added_imports = set(new_f["imports"]) - set(old_f["imports"])
        findings.extend(_check_new_imports(added_imports, filename=filename, local_names=local_names))

    high_count = sum(1 for f in findings if f.severity == "HIGH")
    return VibeDiffReport(
        target=filename,
        files_compared=1,
        passed=high_count == 0,
        findings=findings,
        added_functions=added,
        modified_functions=modified,
        deleted_functions=deleted,
        equiv_checks=equiv_checks,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )


def analyze_vibe_diff(
    repo_dir: str | Path,
    base_ref: str = "HEAD",
    run_equiv: bool = False,
    check_packages: bool = True,
) -> VibeDiffReport:
    """Analyze changed Python files in a Git repository against `base_ref`."""
    start = time.perf_counter()
    root = Path(repo_dir).resolve()
    proc = subprocess.run(
        ["git", "diff", "--name-only", base_ref, "--", "*.py"],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    changed_files = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    all_findings: list[VibeDiffFinding] = []
    all_added: list[str] = []
    all_mod: list[str] = []
    all_del: list[str] = []
    all_equiv: list[dict[str, Any]] = []
    compared = 0

    local_names = {p.stem for p in root.rglob("*.py") if ".venv" not in p.parts}

    for rel in changed_files:
        cur_path = root / rel
        if not cur_path.exists():
            continue
        old_proc = subprocess.run(
            ["git", "show", f"{base_ref}:{rel}"],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
        if old_proc.returncode != 0:
            continue
        new_src = cur_path.read_text(encoding="utf-8", errors="replace")
        try:
            sub = analyze_source_pair(
                old_proc.stdout,
                new_src,
                filename=rel,
                run_equiv=run_equiv,
                check_packages=check_packages,
                local_names=local_names,
            )
        except SyntaxError:
            continue
        compared += 1
        all_findings.extend(sub.findings)
        all_added.extend([f"{rel}:{x}" for x in sub.added_functions])
        all_mod.extend([f"{rel}:{x}" for x in sub.modified_functions])
        all_del.extend([f"{rel}:{x}" for x in sub.deleted_functions])
        all_equiv.extend(sub.equiv_checks)

    high_count = sum(1 for f in all_findings if f.severity == "HIGH")
    return VibeDiffReport(
        target=str(root),
        files_compared=compared,
        passed=high_count == 0,
        findings=all_findings,
        added_functions=all_added,
        modified_functions=all_mod,
        deleted_functions=all_del,
        equiv_checks=all_equiv,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
