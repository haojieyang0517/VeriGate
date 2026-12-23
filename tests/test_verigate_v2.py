"""Comprehensive pytest suite for VeriGate v2.0 Vibe-to-Vericoding modules.

Covers:
1. `verigate init-vibe` (`vericheck.vibe_init`)
2. `verigate specify` & `check-spec-lock` (`vericheck.specify`)
3. `verigate vibe-diff` (`vericheck.vibe_diff`)
4. `verigate web-audit` (`vericheck.web_audit`)
5. Upgraded Web UI Vibe Gate Cockpit APIs (`vericheck.web_ui`)
6. CLI & MCP 29-tool integration
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from vericheck import (
    analyze_source_pair,
    compile_vibe_spec,
    init_vibe_project,
    scan_web_invariants,
    verify_spec_lock,
)
from vericheck.guardrail import FormalPolicyGuard
from vericheck.mcp_server import TOOLS_MANIFEST, dispatch_jsonrpc
from vericheck.web_ui import _VeriCheckHandler

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. One-Command Vibe-to-Vericoding Onboarding (init-vibe)
# ---------------------------------------------------------------------------


def test_init_vibe_dry_run_and_apply_and_idempotency(tmp_path: Path) -> None:
    # Dry-run writes nothing
    dry = init_vibe_project(tmp_path, dry_run=True)
    assert dry["dry_run"] is True
    assert dry["total_planned"] == 6
    assert not (tmp_path / "AGENTS.md").exists()

    # Apply creates all 6 files
    applied = init_vibe_project(tmp_path, dry_run=False)
    assert len(applied["created"]) == 6
    assert (tmp_path / "AGENTS.md").exists()
    assert (tmp_path / "CLAUDE.md").exists()
    assert (tmp_path / ".cursorrules").exists()
    assert (tmp_path / ".mcp.json").exists()
    assert (tmp_path / ".claude" / "settings.json").exists()
    assert (tmp_path / ".verigate" / "policy.json").exists()

    # Generated default policy itself passes Z3 formal audit!
    guard = FormalPolicyGuard.from_json_file(tmp_path / ".verigate" / "policy.json")
    audit = guard.audit_policy()
    assert audit.consistent is True
    assert audit.safety_verified is True

    # Re-running without --force skips existing files safely
    second = init_vibe_project(tmp_path, dry_run=False, force=False)
    assert len(second["created"]) == 0
    assert len(second["skipped"]) == 6


# ---------------------------------------------------------------------------
# 2. Vibe-to-Spec Autoformalization Compiler & SHA-256 Spec Lock
# ---------------------------------------------------------------------------


def test_specify_domain_templates_and_tamper_lock(tmp_path: Path) -> None:
    res = compile_vibe_spec(
        "计算订单折扣：原价必须正数，折扣率在 0 到 1 之间，折后价不能超过原价且非负",
        out_dir=tmp_path,
    )
    spec = res["spec"]
    assert spec["template_used"] == "discount"
    assert spec["func_name"] == "apply_discount"
    assert spec["vacuity_ok"] is True
    assert len(spec["spec_hash"]) == 64
    assert "@icontract.require" in res["skeleton_code"]
    assert "@icontract.ensure" in res["skeleton_code"]

    spec_file = Path(res["spec_file"])
    assert spec_file.exists()
    assert Path(res["skeleton_file"]).exists()

    # Lock intact initially
    lock_ok = verify_spec_lock(spec_file)
    assert lock_ok["intact"] is True
    assert lock_ok["status"] == "LOCK_INTACT"

    # Tampering with a clause breaks the SHA-256 lock!
    raw = json.loads(spec_file.read_text(encoding="utf-8"))
    raw["clauses"][0]["expr"] = "True"
    spec_file.write_text(json.dumps(raw), encoding="utf-8")
    lock_bad = verify_spec_lock(spec_file)
    assert lock_bad["intact"] is False
    assert lock_bad["status"] == "SPEC_TAMPERED"


def test_specify_general_nl_extraction() -> None:
    res = compile_vibe_spec("对整数列表排序，输入非空，结果升序且长度不变", func_name="my_sort")
    spec = res["spec"]
    assert spec["func_name"] == "my_sort"
    assert spec["vacuity_ok"] is True
    exprs = [c["expr"] for c in spec["clauses"]]
    assert any("len(items) > 0" in e for e in exprs)
    assert any("all(result[i] <= result[i + 1]" in e for e in exprs)
    assert any("len(result) == len(items)" in e for e in exprs)


# ---------------------------------------------------------------------------
# 3. Vibe Diff Semantic Drift & Silent Tampering Guard
# ---------------------------------------------------------------------------


def test_vibe_diff_catches_silent_tampering_and_slopsquatting() -> None:
    old_code = """
import icontract

@login_required
@icontract.require(lambda amount: amount > 0)
@icontract.ensure(lambda amount, result: result >= 0)
def refund(amount: int) -> int:
    assert amount <= 10000
    return amount

def keep_me() -> int:
    return 1
"""
    # AI silently drops @login_required, drops @icontract.ensure, removes assert,
    # deletes keep_me(), and hallucinates typo-squatted `reqeusts`!
    new_code = """
import icontract
import reqeusts

@icontract.require(lambda amount: amount > 0)
def refund(amount: int) -> int:
    return amount
"""
    rep = analyze_source_pair(old_code, new_code, filename="payments.py")
    assert rep.passed is False
    kinds = {f.kind for f in rep.findings}
    assert "CONTRACT_WEAKENED" in kinds
    assert "AUTH_REMOVED" in kinds
    assert "ASSERT_REMOVED" in kinds
    assert "FUNCTION_DELETED" in kinds
    assert "HALLUCINATED_IMPORT" in kinds


def test_vibe_diff_equiv_detects_behavior_divergence() -> None:
    old_code = """
def add_positive(a: int, b: int) -> int:
    return a + b
"""
    new_code = """
def add_positive(a: int, b: int) -> int:
    return a - b
"""
    rep = analyze_source_pair(old_code, new_code, filename="math_util.py", run_equiv=True)
    assert any(f.kind == "BEHAVIOR_DIVERGED" for f in rep.findings)


# ---------------------------------------------------------------------------
# 4. Web/SaaS Business & Security Invariant Audit
# ---------------------------------------------------------------------------


def test_web_audit_catches_vibe_coded_backend_flaws(tmp_path: Path) -> None:
    bad_api = tmp_path / "app.py"
    bad_api.write_text(
        """
from fastapi import FastAPI

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)

@app.post("/orders/{order_id}/refund")
def refund_order(order_id: int, amount: float):
    db.refund(order_id, amount)
    return {"ok": True}

@app.get("/orders/{order_id}")
def get_order(order_id: int):
    return db.query(order_id)

if __name__ == "__main__":
    app.run(debug=True)
""",
        encoding="utf-8",
    )
    rep = scan_web_invariants(bad_api)
    assert rep.passed is False
    assert rep.endpoints_inspected == 2
    kinds = {f.kind for f in rep.findings}
    assert "OPEN_CORS_WILDCARD" in kinds
    assert "UNAUTHENTICATED_WRITE_ENDPOINT" in kinds
    assert "POTENTIAL_IDOR" in kinds
    assert "UNCHECKED_NEGATIVE_AMOUNT" in kinds
    assert "DEBUG_MODE_ENABLED" in kinds


def test_web_audit_passes_properly_guarded_backend(tmp_path: Path) -> None:
    good_api = tmp_path / "safe_app.py"
    good_api.write_text(
        """
from fastapi import FastAPI, Depends

app = FastAPI()

@app.post("/orders/{order_id}/refund")
def refund_order(order_id: int, amount: float, current_user=Depends(get_current_user)):
    if amount <= 0:
        raise ValueError("amount must be positive")
    return db.refund(order_id=order_id, owner_id=current_user.id, amount=amount)
""",
        encoding="utf-8",
    )
    rep = scan_web_invariants(good_api)
    assert rep.passed is True
    assert rep.findings == []


# ---------------------------------------------------------------------------
# 5. Upgraded Web UI Vibe Gate Cockpit HTTP APIs
# ---------------------------------------------------------------------------


def test_web_ui_v2_cockpit_endpoints(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VeriCheckHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"

        # HTML page includes Tab 5 Vibe-to-Vericode Cockpit
        html = urllib.request.urlopen(f"{base}/", timeout=5).read().decode("utf-8")
        assert "Vibe-to-Vericode" in html

        # POST /api/specify
        req_sp = urllib.request.Request(
            f"{base}/api/specify",
            data=json.dumps({"prompt": "库存扣减不能超卖"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        sp_data = json.loads(urllib.request.urlopen(req_sp, timeout=5).read().decode("utf-8"))
        assert sp_data["spec"]["template_used"] == "inventory"
        assert sp_data["spec"]["vacuity_ok"] is True

        # POST /api/vibe-diff
        req_vd = urllib.request.Request(
            f"{base}/api/vibe-diff",
            data=json.dumps(
                {
                    "old_code": "def f(x):\n    assert x > 0\n    return x\n",
                    "new_code": "def f(x):\n    return x\n",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        vd_data = json.loads(urllib.request.urlopen(req_vd, timeout=5).read().decode("utf-8"))
        assert vd_data["passed"] is False

        # POST /api/web-audit
        req_wa = urllib.request.Request(
            f"{base}/api/web-audit",
            data=json.dumps({"target_path": str(tmp_path)}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        wa_data = json.loads(urllib.request.urlopen(req_wa, timeout=5).read().decode("utf-8"))
        assert wa_data["passed"] is True
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 6. CLI & MCP 29-Tool Integration
# ---------------------------------------------------------------------------


def test_cli_and_mcp_v2_integration(tmp_path: Path) -> None:
    py = sys.executable

    # CLI: init-vibe --dry-run
    r_init = subprocess.run(
        [py, "-m", "vericheck", "init-vibe", str(tmp_path), "--dry-run"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert r_init.returncode == 0
    assert "DRY-RUN" in r_init.stdout

    # CLI: specify + check-spec-lock
    r_spec = subprocess.run(
        [py, "-m", "vericheck", "specify", "转账总账守恒", "--out", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert r_spec.returncode == 0
    spec_json = tmp_path / "transfer_balance.verispec.json"
    assert spec_json.exists()

    r_lock = subprocess.run(
        [py, "-m", "vericheck", "check-spec-lock", str(spec_json)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert r_lock.returncode == 0
    assert "LOCK_INTACT" in r_lock.stdout

    # MCP: 35 tools registered & v2 calls succeed
    assert len(TOOLS_MANIFEST) == 35
    names = {t["name"] for t in TOOLS_MANIFEST}
    assert {"vericheck_init_vibe", "vericheck_specify", "vericheck_vibe_diff", "vericheck_web_audit"} <= names

    resp = dispatch_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {"name": "vericheck_specify", "arguments": {"prompt": "分页边界检查"}},
        }
    )
    assert resp is not None
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["spec"]["template_used"] == "pagination"
