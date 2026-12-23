"""#3 Cryptographic Proof Receipt / Verification Attestation (`vericheck attest` & `verify-receipt`).

Produces tamper-evident in-toto v1 Statements signed with HMAC-SHA256, binding:
- Subject: exact SHA-256 digests of the verified source file(s)
- Predicate: VeriCheck verdict, score, spec_hash, timestamp, tool version

Any post-verification modification to either the source file or the receipt JSON
is immediately detected by `verify_receipt()`.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

from . import __version__

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
VERICHECK_PREDICATE_TYPE = "https://vericheck.local/attestation/v1"
DEFAULT_DEV_KEY = "vericheck-local-dev-signing-key-change-in-ci"


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _resolve_key(signing_key: str | None) -> tuple[bytes, str]:
    if signing_key:
        return signing_key.encode("utf-8"), "explicit"
    env_key = os.environ.get("VERICHECK_SIGNING_KEY")
    if env_key:
        return env_key.encode("utf-8"), "env:VERICHECK_SIGNING_KEY"
    return DEFAULT_DEV_KEY.encode("utf-8"), "local-dev-default"


def create_attestation(
    subject_paths: list[str | Path],
    predicate: dict[str, Any],
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Create an in-toto v1 signed attestation envelope for one or more verified source files."""
    subjects: list[dict[str, Any]] = []
    for sp in subject_paths:
        p = Path(sp).resolve()
        if p.is_file():
            subjects.append(
                {
                    "name": p.name,
                    "path": str(p),
                    "digest": {"sha256": _file_sha256(p)},
                }
            )

    key_bytes, key_mode = _resolve_key(signing_key)
    statement: dict[str, Any] = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": VERICHECK_PREDICATE_TYPE,
        "predicate": {
            "tool": {"name": "VeriGate", "version": __version__},
            "issuedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            **predicate,
        },
    }

    sig = hmac.new(key_bytes, _canonical_bytes(statement), hashlib.sha256).hexdigest()
    return {
        "statement": statement,
        "signature": {
            "algorithm": "HMAC-SHA256",
            "keyMode": key_mode,
            "value": sig,
        },
    }


def save_attestation(attestation: dict[str, Any], out_path: str | Path) -> None:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(attestation, ensure_ascii=False, indent=2), encoding="utf-8")


def verify_receipt(
    receipt_path: str | Path,
    signing_key: str | None = None,
    check_files: bool = True,
) -> dict[str, Any]:
    """Verify both the HMAC-SHA256 signature and current on-disk SHA-256 digests of subjects."""
    p = Path(receipt_path)
    data = json.loads(p.read_text(encoding="utf-8"))
    statement = data.get("statement") or {}
    sig_info = data.get("signature") or {}
    stored_sig = str(sig_info.get("value", ""))

    key_bytes, _ = _resolve_key(signing_key)
    expected_sig = hmac.new(key_bytes, _canonical_bytes(statement), hashlib.sha256).hexdigest()
    sig_valid = hmac.compare_digest(stored_sig, expected_sig)

    file_checks: list[dict[str, Any]] = []
    all_files_match = True
    if check_files:
        for subj in statement.get("subject") or []:
            fpath = Path(subj.get("path", ""))
            expected_hash = (subj.get("digest") or {}).get("sha256", "")
            if not fpath.exists():
                all_files_match = False
                file_checks.append({"file": str(fpath), "status": "MISSING"})
            else:
                actual_hash = _file_sha256(fpath)
                ok = actual_hash == expected_hash
                if not ok:
                    all_files_match = False
                file_checks.append(
                    {
                        "file": str(fpath),
                        "status": "MATCH" if ok else "TAMPERED_SOURCE",
                        "expected_sha256": expected_hash[:16],
                        "actual_sha256": actual_hash[:16],
                    }
                )

    return {
        "receipt": str(p),
        "signature_valid": sig_valid,
        "files_intact": all_files_match,
        "verified": sig_valid and all_files_match,
        "issued_at": (statement.get("predicate") or {}).get("issuedAt"),
        "file_checks": file_checks,
    }
