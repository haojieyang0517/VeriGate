"""Comprehensive pytest suite for VeriGate v4.0 Real-Time LSP & Concurrency Race Guard.

Covers:
1. Concurrency Race Condition & Double-Spend Detector (`vericheck.race_checker`)
   - Static AST: async TOCTOU, ORM read-modify-write, global mutation, file exists+write
   - Safe locked code passes cleanly
   - Dynamic barrier-synchronized multi-thread fuzzer catches double-spend and passes when locked
2. Zero-Dependency LSP 3.17 Server (`vericheck.lsp_server`)
   - initialize / didOpen / didChange / hover / didClose for Python & TypeScript
   - Content-Length framing encode/decode round-trip
3. CLI (`race-check`) & MCP 35-tool integration
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

from vericheck import (
    VeriGateLSPServer,
    diagnose_document,
    fuzz_concurrent_invariant,
    scan_race_conditions,
)
from vericheck.lsp_server import encode_lsp_message, read_lsp_message
from vericheck.mcp_server import TOOLS_MANIFEST, dispatch_jsonrpc

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Concurrency Race Condition & Double-Spend Detector
# ---------------------------------------------------------------------------


def test_race_check_catches_all_4_static_patterns(tmp_path: Path) -> None:
    buggy = tmp_path / "wallet.py"
    buggy.write_text(
        """
import os

COUNTER = 0

async def withdraw(self, amount: int):
    if self.balance >= amount:
        await self.audit_log(amount)
        self.balance -= amount

def deduct_stock(db, item_id: int, qty: int):
    item = db.query(Item).filter(id=item_id).first()
    if item.stock >= qty:
        item.stock -= qty
        db.commit()

def bump_global():
    global COUNTER
    COUNTER += 1

def unsafe_write(path: str):
    if os.path.exists(path):
        with open(path, "w") as f:
            f.write("data")
""",
        encoding="utf-8",
    )
    rep = scan_race_conditions(buggy)
    assert rep.passed is False
    kinds = {f.kind for f in rep.findings}
    assert "CHECK_THEN_ACT_TOCTOU" in kinds
    assert "ORM_READ_MODIFY_WRITE_NO_LOCK" in kinds
    assert "SHARED_GLOBAL_MUTATION" in kinds
    assert "NON_ATOMIC_FILE_CHECK_WRITE" in kinds


def test_race_check_passes_properly_locked_code(tmp_path: Path) -> None:
    safe = tmp_path / "safe_wallet.py"
    safe.write_text(
        """
async def withdraw(self, amount: int):
    async with self.lock:
        if self.balance >= amount:
            await self.audit_log(amount)
            self.balance -= amount

def deduct_stock(db, item_id: int, qty: int):
    item = db.query(Item).filter(id=item_id).with_for_update().first()
    if item.stock >= qty:
        item.stock -= qty
        db.commit()
""",
        encoding="utf-8",
    )
    rep = scan_race_conditions(safe)
    assert rep.passed is True
    assert rep.findings == []


def test_dynamic_concurrent_fuzzer_catches_double_spend_and_passes_with_lock() -> None:
    class UnsafeWallet:
        def __init__(self) -> None:
            self.balance = 100

        def withdraw(self, amount: int) -> bool:
            if self.balance >= amount:
                time.sleep(0.005)  # Simulate I/O yield between check and act
                self.balance -= amount
                return True
            return False

    res_bad = fuzz_concurrent_invariant(
        state_factory=UnsafeWallet,
        action=lambda w: w.withdraw(80),
        invariant=lambda w: w.balance >= 0,
        workers=4,
        rounds=5,
    )
    assert res_bad["race_detected"] is True
    assert res_bad["verdict"] == "RACE_DETECTED"

    class SafeWallet:
        def __init__(self) -> None:
            self.balance = 100
            self._lock = threading.Lock()

        def withdraw(self, amount: int) -> bool:
            with self._lock:
                if self.balance >= amount:
                    time.sleep(0.002)
                    self.balance -= amount
                    return True
                return False

    res_good = fuzz_concurrent_invariant(
        state_factory=SafeWallet,
        action=lambda w: w.withdraw(80),
        invariant=lambda w: w.balance >= 0,
        workers=4,
        rounds=5,
    )
    assert res_good["race_detected"] is False
    assert res_good["verdict"] == "NO_RACE_OBSERVED"


# ---------------------------------------------------------------------------
# 2. Zero-Dependency LSP 3.17 Server
# ---------------------------------------------------------------------------


def test_lsp_server_lifecycle_diagnostics_and_hover() -> None:
    srv = VeriGateLSPServer()

    # 1. initialize
    init_res = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert len(init_res) == 1
    assert init_res[0]["result"]["capabilities"]["hoverProvider"] is True
    assert init_res[0]["result"]["serverInfo"]["name"] == "verigate-lsp"

    # 2. didOpen on a buggy Python file (async race + mutable default)
    py_uri = "file:///F:/demo/wallet.py"
    py_text = (
        "def bad_default(items=[]):\n"
        "    return items\n\n"
        "async def withdraw(self, amount):\n"
        "    if self.balance >= amount:\n"
        "        await self.log()\n"
        "        self.balance -= amount\n"
    )
    pub = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": py_uri, "languageId": "python", "version": 1, "text": py_text}},
        }
    )
    assert len(pub) == 1
    assert pub[0]["method"] == "textDocument/publishDiagnostics"
    diags = pub[0]["params"]["diagnostics"]
    codes = {d["code"] for d in diags}
    assert "MUTABLE_DEFAULT_ARG" in codes
    assert "CHECK_THEN_ACT_TOCTOU" in codes

    # 3. hover on line 0 (mutable default) returns Markdown diagnostic card
    hover = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover",
            "params": {"textDocument": {"uri": py_uri}, "position": {"line": 0, "character": 4}},
        }
    )
    assert hover[0]["result"] is not None
    assert "MUTABLE_DEFAULT_ARG" in hover[0]["result"]["contents"]["value"]

    # 4. didOpen on a TypeScript file catches XSS & secret exposure
    ts_uri = "file:///F:/demo/Page.tsx"
    ts_pub = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": ts_uri,
                    "languageId": "typescriptreact",
                    "version": 1,
                    "text": "const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n",
                }
            },
        }
    )
    ts_codes = {d["code"] for d in ts_pub[0]["params"]["diagnostics"]}
    assert "FRONTEND_SECRET_EXPOSURE" in ts_codes

    # 5. didClose clears diagnostics
    closed = srv.handle_message(
        {"jsonrpc": "2.0", "method": "textDocument/didClose", "params": {"textDocument": {"uri": py_uri}}}
    )
    assert closed[0]["params"]["diagnostics"] == []


def test_lsp_content_length_framing_roundtrip() -> None:
    msg = {"jsonrpc": "2.0", "id": 99, "method": "shutdown"}
    raw = encode_lsp_message(msg)
    assert raw.startswith(b"Content-Length: ")
    decoded = read_lsp_message(io.BytesIO(raw))
    assert decoded == msg


# ---------------------------------------------------------------------------
# 3. CLI & MCP 35-Tool Integration
# ---------------------------------------------------------------------------


def test_cli_race_check_and_mcp_35_tools(tmp_path: Path) -> None:
    py = sys.executable
    safe_file = tmp_path / "ok.py"
    safe_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    r_cli = subprocess.run(
        [py, "-m", "vericheck", "race-check", str(safe_file)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert r_cli.returncode == 0
    assert "PASS" in r_cli.stdout

    assert len(TOOLS_MANIFEST) == 35
    names = {t["name"] for t in TOOLS_MANIFEST}
    assert {"vericheck_race_check", "vericheck_lsp_diagnose"} <= names

    resp = dispatch_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "vericheck_lsp_diagnose",
                "arguments": {
                    "file_path": "demo.tsx",
                    "text": "const x = eval('1+1');\n",
                },
            },
        }
    )
    assert resp is not None
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["count"] >= 1
    assert payload["diagnostics"][0]["code"] == "UNSAFE_EVAL"
