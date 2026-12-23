"""#2 Business State Machine & Agent Workflow Model Checker (`verigate fsm-check`).

Proves structural & safety invariants on finite-state machines (orders, payments,
OTA rollouts, multi-step AI agent workflows) using graph reachability + bounded path search:
1. UNREACHABLE_STATE: Zombie states unreachable from the initial state.
2. DEADLOCK_STATE: Non-terminal states with no outgoing transitions or no path to any terminal state.
3. FORBIDDEN_TRANSITION_PATH: Shortest counterexample path violating safety invariants
   (e.g., REFUNDED -> SHIPPED or CANCELLED -> PAID).
4. Emits a Mermaid `stateDiagram-v2` visualization highlighting fault transitions.
"""

from __future__ import annotations

import ast
import json
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class FSMFinding:
    severity: str       # HIGH / MEDIUM / LOW
    kind: str           # UNREACHABLE_STATE / DEADLOCK_STATE / FORBIDDEN_TRANSITION_PATH / UNKNOWN_STATE_REF
    state: str
    detail: str
    counterexample_path: list[str] = field(default_factory=list)


@dataclass
class FSMReport:
    name: str
    initial: str
    states_count: int
    transitions_count: int
    passed: bool
    unreachable_states: list[str] = field(default_factory=list)
    deadlock_states: list[str] = field(default_factory=list)
    findings: list[FSMFinding] = field(default_factory=list)
    mermaid: str = ""
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _shortest_path(adj: dict[str, list[tuple[str, str]]], start: str, target: str) -> list[str] | None:
    """BFS shortest path returning list of 'STATE --event--> NEXT' steps."""
    if start == target:
        return [start]
    q: deque[tuple[str, list[str]]] = deque([(start, [start])])
    visited = {start}
    while q:
        cur, path = q.popleft()
        for nxt, evt in adj.get(cur, []):
            step = f"{evt}->{nxt}" if evt else nxt
            if nxt == target:
                return path + [step]
            if nxt not in visited:
                visited.add(nxt)
                q.append((nxt, path + [step]))
    return None


def _extract_fsm_from_python(py_path: Path) -> dict[str, Any]:
    """Extract a transition dict like `TRANSITIONS = {'A': ['B', 'C'], ...}` from Python source."""
    tree = ast.parse(py_path.read_text(encoding="utf-8", errors="replace"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            name = ast.unparse(node.targets[0]) if node.targets else "python_fsm"
            if not any(k in name.lower() for k in ("transition", "fsm", "state", "workflow", "graph")):
                continue
            transitions: list[dict[str, str]] = []
            states: list[str] = []
            for k, v in zip(node.value.keys, node.value.values):
                if not isinstance(k, ast.Constant) or not isinstance(k.value, str):
                    continue
                src = k.value
                if src not in states:
                    states.append(src)
                if isinstance(v, (ast.List, ast.Tuple, ast.Set)):
                    for elt in v.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            dst = elt.value
                            if dst not in states:
                                states.append(dst)
                            transitions.append({"from": src, "to": dst, "event": f"{src}_to_{dst}"})
            if states:
                terminals = [s for s in states if not any(t["from"] == s for t in transitions)]
                return {
                    "name": f"{py_path.name}:{name}",
                    "initial": states[0],
                    "states": states,
                    "terminal_states": terminals,
                    "transitions": transitions,
                    "forbidden_paths": [],
                }
    raise ValueError(f"No state transition dict found in {py_path}")


def verify_fsm_dict(spec: dict[str, Any]) -> FSMReport:
    """Model-check an FSM specification dict for reachability, deadlocks, and forbidden paths."""
    start = time.perf_counter()
    name = str(spec.get("name", "unnamed_fsm"))
    initial = str(spec.get("initial", ""))
    transitions = list(spec.get("transitions", []))
    terminal_states = set(spec.get("terminal_states", []))
    forbidden_paths = list(spec.get("forbidden_paths", []))

    all_states: set[str] = set(spec.get("states", []))
    if initial:
        all_states.add(initial)
    all_states |= terminal_states

    adj: dict[str, list[tuple[str, str]]] = {s: [] for s in all_states}
    rev_adj: dict[str, list[str]] = {s: [] for s in all_states}
    findings: list[FSMFinding] = []

    for tr in transitions:
        src = str(tr.get("from", ""))
        dst = str(tr.get("to", ""))
        evt = str(tr.get("event", ""))
        all_states.add(src)
        all_states.add(dst)
        adj.setdefault(src, []).append((dst, evt))
        adj.setdefault(dst, [])
        rev_adj.setdefault(dst, []).append(src)
        rev_adj.setdefault(src, [])

    # 1. Reachability from initial state
    reachable: set[str] = set()
    if initial:
        q: deque[str] = deque([initial])
        reachable.add(initial)
        while q:
            cur = q.popleft()
            for nxt, _ in adj.get(cur, []):
                if nxt not in reachable:
                    reachable.add(nxt)
                    q.append(nxt)

    unreachable = sorted(all_states - reachable)
    for st in unreachable:
        findings.append(
            FSMFinding(
                severity="MEDIUM",
                kind="UNREACHABLE_STATE",
                state=st,
                detail=f"State '{st}' is unreachable from initial state '{initial}' (zombie state).",
            )
        )

    # 2. Deadlock / livelock check: reachable non-terminal states that cannot reach any terminal state
    can_terminate: set[str] = set(terminal_states)
    if terminal_states:
        rq: deque[str] = deque(terminal_states)
        while rq:
            cur = rq.popleft()
            for prev in rev_adj.get(cur, []):
                if prev not in can_terminate:
                    can_terminate.add(prev)
                    rq.append(prev)

    deadlocks: list[str] = []
    for st in sorted(reachable):
        if st in terminal_states:
            continue
        if len(adj.get(st, [])) == 0:
            deadlocks.append(st)
            findings.append(
                FSMFinding(
                    severity="HIGH",
                    kind="DEADLOCK_STATE",
                    state=st,
                    detail=f"Non-terminal state '{st}' has zero outgoing transitions (deadlock).",
                )
            )
        elif terminal_states and st not in can_terminate:
            deadlocks.append(st)
            findings.append(
                FSMFinding(
                    severity="HIGH",
                    kind="DEADLOCK_STATE",
                    state=st,
                    detail=f"Non-terminal state '{st}' is trapped in a cycle and can never reach any terminal state.",
                )
            )

    # 3. Forbidden transition paths (safety invariant model checking)
    fault_edges: set[tuple[str, str]] = set()
    for fp in forbidden_paths:
        src = str(fp.get("from", ""))
        dst = str(fp.get("to", ""))
        desc = str(fp.get("description", f"{src} must never reach {dst}"))
        if src not in reachable:
            continue
        path = _shortest_path(adj, src, dst)
        if path is not None:
            # Also prepend path from initial -> src so developer sees full reproduction trace
            prefix = _shortest_path(adj, initial, src) if initial and initial != src else [src]
            full_trace = (prefix or [src]) + path[1:]
            findings.append(
                FSMFinding(
                    severity="HIGH",
                    kind="FORBIDDEN_TRANSITION_PATH",
                    state=f"{src}->{dst}",
                    detail=f"Safety invariant violated ({desc}): reachable via {' => '.join(full_trace)}",
                    counterexample_path=full_trace,
                )
            )
            # Mark direct edge if present
            for nxt, _ in adj.get(src, []):
                if nxt == dst:
                    fault_edges.add((src, dst))

    # 4. Generate Mermaid stateDiagram-v2
    m_lines = ["stateDiagram-v2"]
    if initial:
        m_lines.append(f"    [*] --> {initial}")
    for tr in transitions:
        src = str(tr.get("from", ""))
        dst = str(tr.get("to", ""))
        evt = str(tr.get("event", ""))
        label = f" : {evt}" if evt else ""
        if (src, dst) in fault_edges:
            label += " [FORBIDDEN]"
        m_lines.append(f"    {src} --> {dst}{label}")
    for ts in sorted(terminal_states):
        m_lines.append(f"    {ts} --> [*]")

    high_count = sum(1 for f in findings if f.severity == "HIGH")
    return FSMReport(
        name=name,
        initial=initial,
        states_count=len(all_states),
        transitions_count=len(transitions),
        passed=high_count == 0,
        unreachable_states=unreachable,
        deadlock_states=deadlocks,
        findings=findings,
        mermaid="\n".join(m_lines),
        elapsed_seconds=round(time.perf_counter() - start, 4),
    )


def verify_fsm(path: str | Path) -> FSMReport:
    """Verify an FSM from either a `.json` spec file or a Python file with a transition dict."""
    p = Path(path).resolve()
    if p.suffix.lower() == ".py":
        spec = _extract_fsm_from_python(p)
    else:
        spec = json.loads(p.read_text(encoding="utf-8"))
    return verify_fsm_dict(spec)
