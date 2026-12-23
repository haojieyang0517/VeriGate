"""#5 Local Interactive Web UI Console (`vericheck ui`).

Zero-dependency local HTTP server (`http.server.ThreadingHTTPServer`) exposing a clean
4-tab browser console for interactive formal verification, project auditing,
refactoring equivalence checking, and numerical/symbolic math checks.
"""

from __future__ import annotations

import json
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .audit_all import run_full_audit
from .cegis import build_repair_packet
from .equiv import check_equivalence
from .numerical import check_numerical_stability
from .specify import compile_vibe_spec
from .specs.algorithms import list_specs
from .sympy_checker import check_identity
from .verifier import verify_file
from .vibe_diff import analyze_source_pair
from .web_audit import scan_web_invariants

_UI_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>VeriGate 本地形式化验证控制台</title>
<style>
:root { --bg:#0f172a; --card:#1e293b; --panel:#0b1220; --text:#e2e8f0; --muted:#94a3b8;
        --border:#334155; --accent:#38bdf8; --pass:#22c55e; --fail:#ef4444; --warn:#f59e0b; }
* { box-sizing:border-box; }
body { margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
       background:var(--bg); color:var(--text); }
.wrap { max-width:1180px; margin:0 auto; padding:24px; }
header { display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; }
h1 { margin:0; font-size:22px; }
.tag { font-size:12px; color:var(--accent); background:rgba(56,189,248,.12); padding:4px 10px; border-radius:999px; }
.tabs { display:flex; gap:8px; margin-bottom:18px; border-bottom:1px solid var(--border); padding-bottom:10px; }
.tab { background:transparent; color:var(--muted); border:1px solid transparent; padding:8px 16px;
       border-radius:8px; cursor:pointer; font-size:14px; font-weight:600; }
.tab.active { background:var(--card); color:var(--accent); border-color:var(--border); }
.pane { display:none; }
.pane.active { display:block; }
.card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px; margin-bottom:16px; }
label { display:block; font-size:12px; color:var(--muted); margin-bottom:6px; text-transform:uppercase; }
input[type=text], select, textarea {
  width:100%; background:var(--panel); color:var(--text); border:1px solid var(--border);
  border-radius:8px; padding:10px; font-family:Consolas,monospace; font-size:13px;
}
textarea { min-height:200px; resize:vertical; }
.row { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
.controls { display:flex; gap:12px; align-items:center; margin-top:12px; flex-wrap:wrap; }
.btn { background:var(--accent); color:#0b1220; border:none; padding:9px 18px; border-radius:8px;
       font-weight:700; cursor:pointer; font-size:13px; }
.btn:disabled { opacity:.5; cursor:wait; }
pre { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:14px;
      overflow:auto; font-size:12.5px; max-height:460px; white-space:pre-wrap; }
.kpi { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:10px; margin-bottom:12px; }
.kpi .box { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:12px; }
.kpi .v { font-size:22px; font-weight:700; margin-top:4px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>VeriGate 本地形式化验证控制台</h1>
      <div style="color:var(--muted);font-size:13px;margin-top:4px">Z3 + CrossHair + Hypothesis + SymPy + mpmath · 纯本地离线零篡改</div>
    </div>
    <span class="tag">Local Studio UI</span>
  </header>

  <div class="tabs">
    <button class="tab active" onclick="showTab('verify', this)">1. 粘贴代码验证</button>
    <button class="tab" onclick="showTab('audit', this)">2. 工程全栈只读体检</button>
    <button class="tab" onclick="showTab('equiv', this)">3. 重构等价性对比</button>
    <button class="tab" onclick="showTab('math', this)">4. 浮点 &amp; 代数实验室</button>
    <button class="tab" onclick="showTab('vibe', this)">5. Vibe-to-Vericode 驾驶舱</button>
  </div>

  <!-- Tab 1: Verify Code -->
  <div id="pane-verify" class="pane active">
    <div class="card">
      <div class="controls" style="margin-top:0;margin-bottom:12px">
        <div style="min-width:240px">
          <label>选择形式化规约</label>
          <select id="v-spec"></select>
        </div>
        <button class="btn" style="margin-top:18px" onclick="runVerify(this)">开始形式化验证</button>
      </div>
      <label>粘贴待测 Python 代码</label>
      <textarea id="v-code">from typing import List

def binary_search(arr: List[int], target: int) -> int:
    left, right = 0, len(arr) - 1
    while left < right:
        mid = (left + right) // 2
        if arr[mid] == target:
            return mid
        if arr[mid] < target:
            left = mid + 1
        else:
            right = mid - 1
    return -1</textarea>
    </div>
    <div id="v-kpi" class="kpi"></div>
    <div id="v-actions" class="controls" style="margin-bottom:10px;display:none">
      <button class="btn" onclick="copyRepairPacket()">一键复制 CEGIS 修复提示词（粘贴回 Cursor / Claude）</button>
      <span id="v-copy-status" style="color:var(--pass);font-size:12px"></span>
    </div>
    <pre id="v-out">点击「开始形式化验证」运行 L0 防作弊 + Hypothesis 快速前置 + Z3 符号验证...</pre>
  </div>

  <!-- Tab 2: Audit Project -->
  <div id="pane-audit" class="pane">
    <div class="card">
      <label>本地 Python 工程目录或文件路径（严格只读，绝不修改目标工程）</label>
      <input id="a-path" type="text" value="F:\SAAS-OTA\ota" />
      <div class="controls">
        <label style="display:flex;align-items:center;gap:6px;margin:0;text-transform:none">
          <input id="a-triage" type="checkbox" checked /> 快速静态全栈模式（1秒级：污点+ReDoS+SymPy+Async+供应链+密钥+死代码）
        </label>
        <label style="display:flex;align-items:center;gap:6px;margin:0;text-transform:none">
          <input id="a-pypi" type="checkbox" /> 在线校验 PyPI（防 AI 幻觉包）
        </label>
        <button class="btn" onclick="runAudit(this)">运行一键全栈只读体检</button>
      </div>
    </div>
    <div id="a-kpi" class="kpi"></div>
    <pre id="a-out">输入任意本地 Python 工程路径后点击体检...</pre>
  </div>

  <!-- Tab 3: Diff-Equiv -->
  <div id="pane-equiv" class="pane">
    <div class="card">
      <div class="controls" style="margin-top:0;margin-bottom:12px">
        <div style="min-width:220px">
          <label>函数名</label>
          <input id="e-func" type="text" value="sort_list" />
        </div>
        <button class="btn" style="margin-top:18px" onclick="runEquiv(this)">检查语义等价性</button>
      </div>
      <div class="row">
        <div>
          <label>原实现 (File A)</label>
          <textarea id="e-a">from typing import List

def sort_list(arr: List[int]) -> List[int]:
    return sorted(arr)</textarea>
        </div>
        <div>
          <label>AI 改写实现 (File B)</label>
          <textarea id="e-b">from typing import List

def sort_list(arr: List[int]) -> List[int]:
    return sorted(list(set(arr)))</textarea>
        </div>
      </div>
    </div>
    <pre id="e-out">粘贴重构前后两份代码，无需手写规约即可自动找出行为分歧反例...</pre>
  </div>

  <!-- Tab 4: Math Lab -->
  <div id="pane-math" class="pane">
    <div class="card">
      <div class="row">
        <div>
          <label>浮点数值稳定性检测（50 位 mpmath 真值对比）</label>
          <input id="m-expr" type="text" value="sqrt(x + 1) - sqrt(x)" />
          <div class="controls"><button class="btn" onclick="runMath('numerical', this)">检测灾难性抵消</button></div>
        </div>
        <div>
          <label>SymPy 代数恒等式证明（lhs == rhs）</label>
          <input id="m-id" type="text" value="(x + 1)**2 - (x - 1)**2 == 4*x" />
          <div class="controls"><button class="btn" onclick="runMath('identity', this)">证明代数恒等式</button></div>
        </div>
      </div>
    </div>
    <pre id="m-out">输入数学表达式并运行检测...</pre>
  </div>

  <!-- Tab 5: Vibe-to-Vericode Cockpit -->
  <div id="pane-vibe" class="pane">
    <div class="card">
      <label>人话描述需求 → 编译为 SHA-256 锁定数学契约（Vibe-to-Spec）</label>
      <input id="vb-prompt" type="text" value="计算订单折扣：原价必须为正数，折扣率在 0 到 1 之间，折后价不能超过原价且非负" />
      <div class="controls">
        <button class="btn" onclick="runSpecify(this)">编译锁定数学契约</button>
      </div>
    </div>
    <pre id="vb-spec-out">输入自然语言需求，一键生成 .verispec.json 哈希锁与 @icontract 契约骨架...</pre>

    <div class="card" style="margin-top:16px">
      <label>Web/SaaS 业务安全不变量体检（裸奔写接口 / IDOR 越权 / 开放 CORS / 负金额）</label>
      <input id="vb-web-path" type="text" value="." />
      <div class="controls">
        <button class="btn" onclick="runWebAudit(this)">运行 Web 安全不变量体检</button>
      </div>
    </div>
    <pre id="vb-web-out">输入 FastAPI / Flask / Django 工程目录进行只读安全不变量体检...</pre>
  </div>
</div>

<script>
function showTab(id, el){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.pane').forEach(p=>p.classList.remove('active'));
  el.classList.add('active');
  document.getElementById('pane-'+id).classList.add('active');
}

async function postJson(url, body){
  const r = await fetch(url, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  return await r.json();
}

async function initSpecs(){
  const r = await fetch('/api/specs');
  const d = await r.json();
  const sel = document.getElementById('v-spec');
  d.specs.forEach(s=>{
    const opt = document.createElement('option');
    opt.value = s.name;
    opt.textContent = `${s.name} — ${s.summary}`;
    sel.appendChild(opt);
  });
  const selfOpt = document.createElement('option');
  selfOpt.value = 'self';
  selfOpt.textContent = 'self — 代码内自带 @icontract 契约';
  sel.appendChild(selfOpt);
}

let _lastRepairPacket = '';

function copyRepairPacket(){
  if(!_lastRepairPacket) return;
  navigator.clipboard.writeText(_lastRepairPacket).then(()=>{
    document.getElementById('v-copy-status').textContent = '已复制到剪贴板！直接粘贴回 AI 编辑器即可闭环修复。';
  });
}

async function runVerify(btn){
  btn.disabled = true;
  document.getElementById('v-out').textContent = '正在运行形式化验证...';
  document.getElementById('v-actions').style.display = 'none';
  document.getElementById('v-copy-status').textContent = '';
  try {
    const res = await postJson('/api/verify', {
      spec_name: document.getElementById('v-spec').value,
      code: document.getElementById('v-code').value
    });
    const col = res.verdict === 'VERIFIED_BOUNDED' ? 'var(--pass)' : 'var(--fail)';
    document.getElementById('v-kpi').innerHTML = `
      <div class="box"><div style="color:var(--muted);font-size:12px">VERDICT</div><div class="v" style="color:${col}">${res.verdict}</div></div>
      <div class="box"><div style="color:var(--muted);font-size:12px">SCORE</div><div class="v">${res.score}/100</div></div>
      <div class="box"><div style="color:var(--muted);font-size:12px">ENGINE STAGE</div><div class="v" style="color:var(--accent)">${res.engine_stage}</div></div>
      <div class="box"><div style="color:var(--muted);font-size:12px">ELAPSED</div><div class="v">${res.elapsed_seconds}s</div></div>`;
    _lastRepairPacket = res.repair_packet || '';
    if(_lastRepairPacket){
      document.getElementById('v-actions').style.display = 'flex';
    }
    document.getElementById('v-out').textContent = JSON.stringify(res, null, 2);
  } finally { btn.disabled = false; }
}

async function runSpecify(btn){
  btn.disabled = true;
  document.getElementById('vb-spec-out').textContent = '正在编译锁定数学契约...';
  try {
    const res = await postJson('/api/specify', { prompt: document.getElementById('vb-prompt').value });
    document.getElementById('vb-spec-out').textContent =
      `Spec Hash (SHA-256 Lock): ${res.spec.spec_hash}\nVacuity Check: ${res.spec.vacuity_ok} (${res.spec.vacuity_notes.join('; ')})\n\n` +
      res.skeleton_code;
  } finally { btn.disabled = false; }
}

async function runWebAudit(btn){
  btn.disabled = true;
  document.getElementById('vb-web-out').textContent = '正在执行 Web 安全不变量只读体检...';
  try {
    const res = await postJson('/api/web-audit', { target_path: document.getElementById('vb-web-path').value });
    document.getElementById('vb-web-out').textContent = JSON.stringify(res, null, 2);
  } finally { btn.disabled = false; }
}

async function runAudit(btn){
  btn.disabled = true;
  document.getElementById('a-out').textContent = '正在执行全栈只读体检...';
  try {
    const res = await postJson('/api/audit', {
      target_path: document.getElementById('a-path').value,
      triage_only: document.getElementById('a-triage').checked,
      check_pypi: document.getElementById('a-pypi').checked
    });
    document.getElementById('a-kpi').innerHTML = `
      <div class="box"><div style="color:var(--muted);font-size:12px">OVERALL SCORE</div><div class="v">${res.overall_score}/100 (${res.grade})</div></div>
      <div class="box"><div style="color:var(--muted);font-size:12px">SECRETS / TAINT</div><div class="v">${res.secrets_findings} / ${res.taint_findings}</div></div>
      <div class="box"><div style="color:var(--muted);font-size:12px">ASYNC / REDOS</div><div class="v">${res.async_findings} / ${res.redos_findings}</div></div>
      <div class="box"><div style="color:var(--muted);font-size:12px">SUPPLY / DEAD-CODE</div><div class="v">${res.supply_chain_findings} / ${res.dead_code_findings}</div></div>`;
    document.getElementById('a-out').textContent = JSON.stringify(res, null, 2);
  } finally { btn.disabled = false; }
}

async function runEquiv(btn){
  btn.disabled = true;
  document.getElementById('e-out').textContent = '正在比对语义等价性...';
  try {
    const res = await postJson('/api/diff-equiv', {
      func_name: document.getElementById('e-func').value,
      code_a: document.getElementById('e-a').value,
      code_b: document.getElementById('e-b').value
    });
    document.getElementById('e-out').textContent = JSON.stringify(res, null, 2);
  } finally { btn.disabled = false; }
}

async function runMath(mode, btn){
  btn.disabled = true;
  document.getElementById('m-out').textContent = '正在符号/高精度计算...';
  try {
    const payload = mode === 'numerical'
      ? {mode, expr: document.getElementById('m-expr').value}
      : {mode, identity: document.getElementById('m-id').value};
    const res = await postJson('/api/math', payload);
    document.getElementById('m-out').textContent = JSON.stringify(res, null, 2);
  } finally { btn.disabled = false; }
}

initSpecs();
</script>
</body></html>
"""


class _VeriCheckHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep terminal output clean

    def _send_json(self, data: dict[str, Any], code: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        return json.loads(body) if body else {}

    def do_GET(self) -> None:
        if self.path == "/" or self.path.startswith("/?"):
            raw = _UI_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif self.path == "/api/specs":
            self._send_json(
                {"specs": [{"name": s.name, "summary": s.summary} for s in list_specs()]}
            )
        else:
            self._send_json({"error": "Not found"}, code=404)

    def do_POST(self) -> None:
        try:
            payload = self._read_json()
            if self.path == "/api/verify":
                code_str = str(payload.get("code", ""))
                with tempfile.TemporaryDirectory(prefix="vericheck_ui_") as td:
                    fp = Path(td) / "snippet.py"
                    fp.write_text(code_str, encoding="utf-8")
                    rep = verify_file(fp, str(payload.get("spec_name", "self")), per_condition_timeout=5.0)
                    out = rep.to_dict()
                    if rep.verdict.value != "VERIFIED_BOUNDED":
                        out["repair_packet"] = build_repair_packet(code_str, rep, round_num=1)
                    self._send_json(out)
            elif self.path == "/api/specify":
                res = compile_vibe_spec(
                    prompt_text=str(payload.get("prompt", "")),
                    func_name=payload.get("func_name"),
                    template=payload.get("template"),
                )
                self._send_json(res)
            elif self.path == "/api/web-audit":
                rep = scan_web_invariants(str(payload.get("target_path", ".")))
                self._send_json(rep.to_dict())
            elif self.path == "/api/vibe-diff":
                rep = analyze_source_pair(
                    old_source=str(payload.get("old_code", "")),
                    new_source=str(payload.get("new_code", "")),
                    filename=str(payload.get("filename", "<ui>")),
                    run_equiv=bool(payload.get("run_equiv", False)),
                )
                self._send_json(rep.to_dict())
            elif self.path == "/api/audit":
                rep = run_full_audit(
                    target_path=str(payload.get("target_path", ".")),
                    triage_only=bool(payload.get("triage_only", True)),
                    check_pypi=bool(payload.get("check_pypi", False)),
                    max_probe_funcs=8,
                )
                self._send_json(rep.to_dict())
            elif self.path == "/api/diff-equiv":
                with tempfile.TemporaryDirectory(prefix="vericheck_ui_eq_") as td:
                    fa = Path(td) / "a.py"
                    fb = Path(td) / "b.py"
                    fa.write_text(str(payload.get("code_a", "")), encoding="utf-8")
                    fb.write_text(str(payload.get("code_b", "")), encoding="utf-8")
                    rep = check_equivalence(fa, fb, str(payload.get("func_name", "")), timeout=4.0)
                    self._send_json(rep.to_dict())
            elif self.path == "/api/math":
                if payload.get("mode") == "numerical":
                    rep = check_numerical_stability(str(payload.get("expr", "x")))
                else:
                    lhs, rhs = str(payload.get("identity", "x == x")).split("==", 1)
                    rep = check_identity(lhs.strip(), rhs.strip())
                self._send_json(rep.to_dict())
            else:
                self._send_json({"error": "Not found"}, code=404)
        except Exception as exc:
            self._send_json({"error": f"{type(exc).__name__}: {exc}"}, code=500)


def run_web_ui(host: str = "127.0.0.1", port: int = 8765) -> int:
    """Start local VeriCheck interactive Web UI server."""
    server = ThreadingHTTPServer((host, port), _VeriCheckHandler)
    print(f"VeriGate Web UI running at http://{host}:{port}  (Press Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nVeriGate Web UI stopped.")
    finally:
        server.server_close()
    return 0
