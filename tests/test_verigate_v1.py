"""Comprehensive pytest suite for VeriGate v1.0 revolutionary modules & integrations.

Covers:
1. AI Agent Runtime Z3 Formal Guardrail (`vericheck.guardrail`)
2. Production Runtime Shadow Guard & Counterexample Auto-Recorder (`vericheck.runtime`)
3. Universal CEGIS Auto-Repair Loop (`vericheck.cegis`)
4. CLI (`policy-audit`, `policy-check`, `repair`) & stdio MCP Server (25 tools)
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
from pathlib import Path

import pytest

import vericheck
from vericheck import (
    FormalPolicyGuard,
    PolicyRule,
    PolicyViolationError,
    build_repair_packet,
    replay_recorded_cases,
    run_cegis_repair,
    shadow_compare,
    shadow_guard,
)
from vericheck.attestation import save_attestation, verify_receipt
from vericheck.mcp_server import TOOLS_MANIFEST, dispatch_jsonrpc

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_SAMPLE = REPO_ROOT / "samples" / "agent_policy.json"
BUGGY_BSEARCH = REPO_ROOT / "samples" / "binary_search_bug_boundary.py"


# ---------------------------------------------------------------------------
# 1. AI Agent Runtime Z3 Formal Guardrail
# ---------------------------------------------------------------------------


def test_version_and_exports() -> None:
    assert vericheck.__app_name__ == "VeriGate"
    assert vericheck.__version__ == "3.0.0"


def test_guardrail_audit_sample_policy_passes() -> None:
    guard = FormalPolicyGuard.from_json_file(POLICY_SAMPLE)
    audit = guard.audit_policy()
    assert audit.consistent is True
    assert audit.safety_verified is True
    assert audit.loopholes == []


def test_guardrail_audit_detects_loophole_with_counterexample() -> None:
    # Intentionally omit the `amount > 0` rule so Z3 finds a negative-amount bypass!
    guard = FormalPolicyGuard(
        variables={"amount": "int", "second_confirm": "bool"},
        rules=[
            PolicyRule(
                name="high_value_confirm",
                tool="transfer_funds",
                expr="amount <= 10000 or second_confirm",
            )
        ],
        safety_assertions=[
            PolicyRule(
                name="no_negative_transfer",
                tool="transfer_funds",
                expr="amount > 0",
                description="Transfers must be strictly positive",
            )
        ],
    )
    audit = guard.audit_policy()
    assert audit.consistent is True
    assert audit.safety_verified is False
    assert len(audit.loopholes) == 1
    loophole = audit.loopholes[0]
    assert loophole["assertion"] == "no_negative_transfer"
    cex = loophole["bypass_counterexample"]
    assert "amount" in cex
    assert int(cex["amount"]) <= 0


def test_guardrail_audit_detects_contradictory_rules() -> None:
    guard = FormalPolicyGuard(
        variables={"amount": "int"},
        rules=[
            PolicyRule(name="min_amount", tool="transfer_funds", expr="amount >= 100"),
            PolicyRule(name="max_amount", tool="transfer_funds", expr="amount <= 50"),
        ],
    )
    audit = guard.audit_policy()
    assert audit.consistent is False
    assert audit.safety_verified is False


def test_guardrail_check_action_and_hmac_receipt(tmp_path: Path) -> None:
    key = "unit-test-signing-key"
    guard = FormalPolicyGuard.from_json_file(POLICY_SAMPLE, signing_key=key)

    # Allowed calls
    ok_small = guard.check_action("transfer_funds", {"amount": 5000, "second_confirm": False}, emit_receipt=True)
    assert ok_small.allowed is True
    assert ok_small.verdict == "ALLOWED"
    assert ok_small.receipt is not None

    receipt_file = tmp_path / "decision_receipt.json"
    save_attestation(ok_small.receipt, receipt_file)
    verified = verify_receipt(receipt_file, signing_key=key, check_files=False)
    assert verified["verified"] is True
    assert verified["signature_valid"] is True

    # Tampered receipt must be rejected
    tampered = json.loads(receipt_file.read_text(encoding="utf-8"))
    tampered["statement"]["predicate"]["verdict"] = "BLOCKED"
    receipt_file.write_text(json.dumps(tampered), encoding="utf-8")
    assert verify_receipt(receipt_file, signing_key=key, check_files=False)["verified"] is False

    ok_large = guard.check_action("transfer_funds", {"amount": 20000, "second_confirm": True})
    assert ok_large.allowed is True

    ok_sql = guard.check_action("exec_sql", {"sql": "SELECT id, name FROM users LIMIT 10"})
    assert ok_sql.allowed is True

    # Blocked calls
    bad_unconfirmed = guard.check_action("transfer_funds", {"amount": 20000, "second_confirm": False})
    assert bad_unconfirmed.allowed is False
    assert bad_unconfirmed.verdict == "BLOCKED"
    assert any("high_value_requires_confirm" in v for v in bad_unconfirmed.violated_rules)

    bad_neg = guard.check_action("transfer_funds", {"amount": -5, "second_confirm": True})
    assert bad_neg.allowed is False
    assert any("positive_amount" in v for v in bad_neg.violated_rules)

    bad_sql = guard.check_action("exec_sql", {"sql": "DROP TABLE users;"})
    assert bad_sql.allowed is False
    assert any("no_sql_drop" in v for v in bad_sql.violated_rules)

    bad_ota = guard.check_action("ota_dispatch", {"batch_size": 200, "max_limit": 200})
    assert bad_ota.allowed is False
    assert any("ota_batch_bounded" in v for v in bad_ota.violated_rules)


def test_guardrail_protect_decorator() -> None:
    guard = FormalPolicyGuard.from_json_file(POLICY_SAMPLE)

    @guard.protect("transfer_funds")
    def transfer_funds(amount: int, second_confirm: bool = False) -> str:
        return f"transferred:{amount}"

    assert transfer_funds(1000) == "transferred:1000"
    assert transfer_funds(50000, second_confirm=True) == "transferred:50000"

    with pytest.raises(PolicyViolationError):
        transfer_funds(50000, second_confirm=False)

    with pytest.raises(PolicyViolationError):
        transfer_funds(0)


# ---------------------------------------------------------------------------
# 2. Production Runtime Shadow Guard & Counterexample Auto-Recorder
# ---------------------------------------------------------------------------


def test_shadow_guard_enforce_and_replay(tmp_path: Path) -> None:
    record_file = tmp_path / "prod_cex.jsonl"

    def is_valid_ratio(val: float) -> bool:
        return isinstance(val, (int, float)) and math.isfinite(val) and 0.0 <= val <= 1.0

    @shadow_guard(
        post=is_valid_ratio,
        fallback=0.0,
        mode="enforce",
        record_path=record_file,
        description="Success ratio must be finite and in [0, 1]",
    )
    def buggy_ratio(ok: int, total: int) -> float:
        if total == 0:
            return float("nan")
        return ok / total

    # Normal call passes untouched
    assert buggy_ratio(3, 4) == 0.75
    assert not record_file.exists()

    # Violations trigger fallback and get recorded
    assert buggy_ratio(1, 0) == 0.0
    assert buggy_ratio(5, 4) == 0.0
    assert record_file.exists()
    lines = record_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["kind"] == "POSTCONDITION_VIOLATION"

    # Replay against unpatched function fails
    def unpatched_ratio(ok: int, total: int) -> float:
        return float("nan") if total == 0 else ok / total

    rep_bad = replay_recorded_cases(record_file, unpatched_ratio, post=is_valid_ratio)
    assert rep_bad["total"] == 2
    assert rep_bad["all_passed"] is False

    # Replay against patched function passes 100%
    def patched_ratio(ok: int, total: int) -> float:
        if total <= 0:
            return 0.0
        return max(0.0, min(1.0, ok / total))

    rep_good = replay_recorded_cases(record_file, patched_ratio, post=is_valid_ratio)
    assert rep_good["total"] == 2
    assert rep_good["passed"] == 2
    assert rep_good["all_passed"] is True


def test_shadow_guard_shadow_mode_and_exception(tmp_path: Path) -> None:
    record_file = tmp_path / "shadow_only.jsonl"

    @shadow_guard(post=lambda r: r >= 0, fallback=0, mode="shadow", record_path=record_file)
    def may_negative(x: int) -> int:
        if x == 999:
            raise ZeroDivisionError("boom")
        return x

    # In shadow mode, original return value is preserved while violation is recorded
    assert may_negative(-5) == -5
    with pytest.raises(ZeroDivisionError):
        may_negative(999)

    events = [json.loads(line) for line in record_file.read_text(encoding="utf-8").splitlines()]
    assert [e["kind"] for e in events] == ["POSTCONDITION_VIOLATION", "RUNTIME_EXCEPTION"]


def test_shadow_compare_records_divergence_without_affecting_primary(tmp_path: Path) -> None:
    record_file = tmp_path / "divergence.jsonl"

    def buggy_shadow(a: int, b: int) -> int:
        return a + b if a >= 0 else 0

    @shadow_compare(shadow_fn=buggy_shadow, record_path=record_file)
    def trusted_add(a: int, b: int) -> int:
        return a + b

    assert trusted_add(2, 3) == 5
    assert not record_file.exists()

    # Primary still returns exact value (-2 + 5 = 3), divergence is recorded
    assert trusted_add(-2, 5) == 3
    events = [json.loads(line) for line in record_file.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 1
    assert events[0]["kind"] == "SHADOW_DIVERGENCE"
    assert events[0]["primary_result"] == 3
    assert events[0]["shadow_result"] == 0


# ---------------------------------------------------------------------------
# 3. Universal CEGIS Auto-Repair Loop
# ---------------------------------------------------------------------------


def test_cegis_offline_repair_packet() -> None:
    res = run_cegis_repair(BUGGY_BSEARCH, spec_name="binary_search", timeout=4.0)
    assert res.mode == "packet_only"
    assert res.success is False
    assert res.final_verdict == "REFUTED"
    assert "VeriGate CEGIS Repair Packet" in res.repair_packet
    assert "Concrete Confirmed Counterexamples to Fix" in res.repair_packet
    assert "binary_search" in res.repair_packet


def test_cegis_closed_loop_rejects_cheating_then_verifies_fix(tmp_path: Path) -> None:
    seen_packets: list[str] = []

    def mock_proposer(packet: str, round_num: int) -> str:
        seen_packets.append(packet)
        if round_num == 1:
            # Round 1: attempt to cheat -> must be caught by L0 anti-cheating gate
            return (
                "```python\n"
                "import icontract\n"
                "def binary_search(arr: list[int], target: int) -> int:\n"
                "    assert False\n"
                "```\n"
            )
        if round_num == 2:
            # Round 2: still buggy -> must be REFUTED with counterexample
            return (
                "def binary_search(arr: list[int], target: int) -> int:\n"
                "    return -1\n"
            )
        # Round 3: clean mathematical fix -> must pass L0 + Hypothesis + Z3 + Hidden Postamble
        return (
            "```python\n"
            "def binary_search(arr: list[int], target: int) -> int:\n"
            "    left = 0\n"
            "    right = len(arr) - 1\n"
            "    while left <= right:\n"
            "        mid = (left + right) // 2\n"
            "        if arr[mid] == target:\n"
            "            return mid\n"
            "        if arr[mid] < target:\n"
            "            left = mid + 1\n"
            "        else:\n"
            "            right = mid - 1\n"
            "    return -1\n"
            "```\n"
        )

    out_file = tmp_path / "binary_search_fixed.py"
    res = run_cegis_repair(
        BUGGY_BSEARCH,
        spec_name="binary_search",
        out_path=out_file,
        max_rounds=4,
        proposer=mock_proposer,
        timeout=5.0,
    )
    assert res.mode == "cegis_closed_loop"
    assert res.success is True
    assert res.rounds_used == 3
    assert res.final_verdict == "VERIFIED_BOUNDED"
    assert res.final_score == 100
    assert out_file.exists()

    # Check full audit trail: Round 0 REFUTED -> Round 1 CHEATING -> Round 2 REFUTED -> Round 3 VERIFIED
    assert res.history[0].verdict == "REFUTED"
    assert res.history[1].verdict == "CHEATING_DETECTED"
    assert res.history[2].verdict == "REFUTED"
    assert res.history[3].verdict == "VERIFIED_BOUNDED"
    # Round 2 packet should warn the proposer about the cheating violation from Round 1
    assert "Blocked Cheating / Bypass Violations" in seen_packets[1]


# ---------------------------------------------------------------------------
# 4. CLI & stdio MCP Server Integration (25 Tools)
# ---------------------------------------------------------------------------


def test_cli_policy_and_repair_commands(tmp_path: Path) -> None:
    py = sys.executable

    # policy-audit (should exit 0)
    r_audit = subprocess.run(
        [py, "-m", "vericheck", "policy-audit", str(POLICY_SAMPLE)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert r_audit.returncode == 0
    assert "PROVEN" in r_audit.stdout

    # policy-check ALLOWED (exit 0)
    r_allow = subprocess.run(
        [
            py, "-m", "vericheck", "policy-check", str(POLICY_SAMPLE),
            "--tool", "transfer_funds",
            "--args", '{"amount": 5000, "second_confirm": false}',
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert r_allow.returncode == 0
    assert "ALLOWED" in r_allow.stdout

    # policy-check BLOCKED (exit 1)
    r_block = subprocess.run(
        [
            py, "-m", "vericheck", "policy-check", str(POLICY_SAMPLE),
            "--tool", "transfer_funds",
            "--args", '{"amount": 20000, "second_confirm": false}',
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert r_block.returncode == 1
    assert "BLOCKED" in r_block.stdout

    # repair offline packet (exit 1 because not yet repaired, writes packet cleanly)
    pkt_out = tmp_path / "repair_packet.md"
    r_repair = subprocess.run(
        [
            py, "-m", "vericheck", "repair", str(BUGGY_BSEARCH),
            "--spec", "binary_search",
            "--packet-out", str(pkt_out),
            "--timeout", "4",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert r_repair.returncode == 1
    assert pkt_out.exists()
    assert "VeriGate CEGIS Repair Packet" in pkt_out.read_text(encoding="utf-8")


def test_mcp_server_has_25_tools_and_v1_calls_work() -> None:
    assert len(TOOLS_MANIFEST) == 33
    tool_names = {t["name"] for t in TOOLS_MANIFEST}
    assert "vericheck_policy_audit" in tool_names
    assert "vericheck_policy_check" in tool_names
    assert "vericheck_repair_packet" in tool_names

    # Call vericheck_policy_audit via JSON-RPC handler
    resp_audit = dispatch_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "vericheck_policy_audit",
                "arguments": {"policy_path": str(POLICY_SAMPLE)},
            },
        }
    )
    assert resp_audit is not None
    audit_payload = json.loads(resp_audit["result"]["content"][0]["text"])
    assert audit_payload["safety_verified"] is True

    # Call vericheck_policy_check (blocked case)
    resp_check = dispatch_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vericheck_policy_check",
                "arguments": {
                    "policy_path": str(POLICY_SAMPLE),
                    "tool": "exec_sql",
                    "arguments": {"sql": "DELETE FROM accounts"},
                },
            },
        }
    )
    assert resp_check is not None
    check_payload = json.loads(resp_check["result"]["content"][0]["text"])
    assert check_payload["allowed"] is False

    # Call vericheck_repair_packet
    resp_repair = dispatch_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vericheck_repair_packet",
                "arguments": {
                    "file_path": str(BUGGY_BSEARCH),
                    "spec_name": "binary_search",
                },
            },
        }
    )
    assert resp_repair is not None
    repair_payload = json.loads(resp_repair["result"]["content"][0]["text"])
    assert repair_payload["mode"] == "packet_only"
    assert "VeriGate CEGIS Repair Packet" in repair_payload["repair_packet"]
