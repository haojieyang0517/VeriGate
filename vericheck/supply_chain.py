"""#1 AI Hallucinated Dependency & Slopsquatting Supply-Chain Checker (`vericheck supply-chain`).

Strictly read-only scanner that:
1. Parses all `import` / `from ... import` statements, `requirements*.txt`, and `pyproject.toml`.
2. Filters out Python stdlib (`sys.stdlib_module_names`) and local project modules.
3. Checks for undeclared phantom imports and (with `--check-pypi`) queries the PyPI JSON API
   to detect 404 hallucinated packages and newly-registered (<30 days) slopsquatting risks.
"""

from __future__ import annotations

import ast
import datetime
import json
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .scanner import _iter_python_files

# Common import-name -> PyPI distribution-name aliases to avoid false positives
IMPORT_TO_PYPI: dict[str, str] = {
    "cv2": "opencv-python",
    "PIL": "Pillow",
    "yaml": "PyYAML",
    "serial": "pyserial",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "z3": "z3-solver",
    "dateutil": "python-dateutil",
    "dotenv": "python-dotenv",
    "jwt": "PyJWT",
    "Crypto": "pycryptodome",
    "OpenSSL": "pyOpenSSL",
    "win32api": "pywin32",
    "win32con": "pywin32",
    "win32com": "pywin32",
    "wx": "wxPython",
    "MySQLdb": "mysqlclient",
    "psycopg2": "psycopg2-binary",
    "usb": "pyusb",
}


@dataclass
class SupplyChainFinding:
    package: str
    pypi_name: str
    severity: str       # HIGH / MEDIUM / INFO
    kind: str           # HALLUCINATED_404 / NEWLY_REGISTERED / UNDECLARED_DEP / LOOKUP_ERROR
    locations: list[str] = field(default_factory=list)
    detail: str = ""


@dataclass
class SupplyChainReport:
    target_path: str
    files_scanned: int
    third_party_packages: list[str] = field(default_factory=list)
    declared_packages: list[str] = field(default_factory=list)
    checked_pypi: bool = False
    findings: list[SupplyChainFinding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def _collect_local_modules(root: Path, py_files: list[Path]) -> set[str]:
    local: set[str] = set()
    for fp in py_files:
        local.add(fp.stem)
        if fp.parent != root:
            local.add(fp.parent.name)
    return local


def _parse_declared_deps(root: Path) -> set[str]:
    declared: set[str] = set()
    base = root.parent if root.is_file() else root

    for req_file in base.glob("requirements*.txt"):
        try:
            for raw in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-]+)", line)
                if m:
                    declared.add(_normalize_pkg(m.group(1)))
        except Exception:
            pass

    pyproject = base / "pyproject.toml"
    if pyproject.exists():
        try:
            text = pyproject.read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(r'["\']([A-Za-z0-9_.\-]+)\s*(?:[><=!~]|["\'])', text):
                declared.add(_normalize_pkg(m.group(1)))
        except Exception:
            pass

    return declared


def _query_pypi(pypi_name: str, timeout: float = 5.0) -> tuple[str, str]:
    """Query PyPI JSON API; returns (status, detail)."""
    url = f"https://pypi.org/pypi/{pypi_name}/json"
    req = urllib.request.Request(url, headers={"User-Agent": "VeriCheck-SupplyChain/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "HALLUCINATED_404", f"Package '{pypi_name}' does NOT exist on PyPI (HTTP 404 — high slopsquatting / AI hallucination risk)."
        return "LOOKUP_ERROR", f"PyPI HTTP {exc.code}"
    except Exception as exc:
        return "LOOKUP_ERROR", f"PyPI lookup failed: {exc}"

    # Check earliest release upload timestamp to spot newly-squatted packages (< 30 days)
    releases = data.get("releases") or {}
    earliest: datetime.datetime | None = None
    for files in releases.values():
        for f in files:
            ts = f.get("upload_time_iso_8601") or f.get("upload_time")
            if not ts:
                continue
            try:
                dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                if earliest is None or dt < earliest:
                    earliest = dt
            except Exception:
                continue

    if earliest is not None:
        age_days = (datetime.datetime.now(datetime.timezone.utc) - earliest).days
        if age_days < 30:
            return (
                "NEWLY_REGISTERED",
                f"Package '{pypi_name}' was first published only {age_days} day(s) ago ({earliest.date()}) — verify against slopsquatting.",
            )
    return "OK", "Verified on PyPI"


def scan_supply_chain(
    target_path: str | Path,
    check_pypi: bool = False,
) -> SupplyChainReport:
    """Strictly read-only supply-chain & AI hallucinated import audit."""
    start = time.perf_counter()
    root = Path(target_path).resolve()
    py_files = _iter_python_files(root)
    stdlib = set(sys.stdlib_module_names) | {"__future__", "builtins"}
    local_mods = _collect_local_modules(root, py_files)
    declared = _parse_declared_deps(root)

    imports_map: dict[str, list[str]] = {}
    for fp in py_files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=str(fp))
        except Exception:
            continue
        rel = fp.name if root.is_file() else str(fp.relative_to(root))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in stdlib and top not in local_mods:
                        imports_map.setdefault(top, []).append(f"{rel}:{node.lineno}")
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue  # Relative local import
                if node.module:
                    top = node.module.split(".")[0]
                    if top not in stdlib and top not in local_mods:
                        imports_map.setdefault(top, []).append(f"{rel}:{node.lineno}")

    findings: list[SupplyChainFinding] = []
    third_party = sorted(imports_map.keys())

    for pkg in third_party:
        pypi_name = IMPORT_TO_PYPI.get(pkg, pkg)
        norm_pypi = _normalize_pkg(pypi_name)
        locs = sorted(set(imports_map[pkg]))[:5]

        # 1. Check if declared in requirements.txt / pyproject.toml (only if manifest exists)
        if declared and norm_pypi not in declared and _normalize_pkg(pkg) not in declared:
            findings.append(
                SupplyChainFinding(
                    package=pkg,
                    pypi_name=pypi_name,
                    severity="MEDIUM",
                    kind="UNDECLARED_DEP",
                    locations=locs,
                    detail=f"Imported '{pkg}' (PyPI: '{pypi_name}') is not declared in requirements.txt / pyproject.toml.",
                )
            )

        # 2. Optional live PyPI existence & age check
        if check_pypi:
            status, detail = _query_pypi(pypi_name)
            if status == "HALLUCINATED_404":
                findings.append(
                    SupplyChainFinding(
                        package=pkg,
                        pypi_name=pypi_name,
                        severity="HIGH",
                        kind=status,
                        locations=locs,
                        detail=detail,
                    )
                )
            elif status == "NEWLY_REGISTERED":
                findings.append(
                    SupplyChainFinding(
                        package=pkg,
                        pypi_name=pypi_name,
                        severity="HIGH",
                        kind=status,
                        locations=locs,
                        detail=detail,
                    )
                )

    return SupplyChainReport(
        target_path=str(root),
        files_scanned=len(py_files),
        third_party_packages=third_party,
        declared_packages=sorted(declared),
        checked_pypi=check_pypi,
        findings=findings,
        elapsed_seconds=round(time.perf_counter() - start, 3),
    )
