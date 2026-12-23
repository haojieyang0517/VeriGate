"""#6 Standalone Interactive HTML Dashboard Exporter (`--html-out`).

Generates a zero-dependency single-file HTML dashboard with:
- Dual-level quality score gauge & 5-tier rating badge
- Interactive status filter buttons (ALL / PASS / REFUTED / CHEATING / STATIC)
- FailureCollector category bar chart
- Expandable counterexample details, complexity metrics, and spec/code hashes
"""

from __future__ import annotations

import html
from pathlib import Path

from .analytics import quality_grade, summarize_batch, summarize_project_scan
from .models import Verdict, VerificationReport
from .scanner import ProjectScanReport

_BASE_CSS = """
:root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155;
        --pass:#22c55e; --fail:#ef4444; --warn:#f59e0b; --cheat:#a855f7; --accent:#38bdf8; }
* { box-sizing:border-box; }
body { margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
       background:var(--bg); color:var(--text); padding:24px; line-height:1.5; }
.wrap { max-width:1200px; margin:0 auto; }
h1 { margin:0 0 6px; font-size:24px; }
.sub { color:var(--muted); margin-bottom:20px; font-size:14px; }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin-bottom:20px; }
.card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
.card .lbl { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
.card .val { font-size:28px; font-weight:700; margin-top:4px; }
.filters { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; }
.btn { background:var(--card); color:var(--text); border:1px solid var(--border); padding:6px 14px;
       border-radius:999px; cursor:pointer; font-size:13px; }
.btn.active, .btn:hover { border-color:var(--accent); color:var(--accent); }
table { width:100%; border-collapse:collapse; background:var(--card); border-radius:10px; overflow:hidden; }
th, td { padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; font-size:13px; vertical-align:top; }
th { background:#0b1220; color:var(--muted); font-weight:600; }
.badge { display:inline-block; padding:2px 8px; border-radius:6px; font-weight:600; font-size:11px; }
.b-pass { background:rgba(34,197,94,.16); color:var(--pass); }
.b-fail { background:rgba(239,68,68,.16); color:var(--fail); }
.b-cheat { background:rgba(168,85,247,.18); color:var(--cheat); }
.b-warn { background:rgba(245,158,11,.16); color:var(--warn); }
code { background:#0b1220; padding:2px 5px; border-radius:4px; font-family:Consolas,monospace; font-size:12px; }
.bar-row { display:flex; align-items:center; gap:10px; margin:6px 0; font-size:13px; }
.bar-bg { flex:1; height:10px; background:#0b1220; border-radius:6px; overflow:hidden; }
.bar-fill { height:100%; background:var(--accent); }
details summary { cursor:pointer; color:var(--accent); }
"""


def _badge_cls(status: str) -> str:
    if status in ("VERIFIED_BOUNDED", "SAFE_BOUNDED"):
        return "b-pass"
    if status in ("CHEATING_DETECTED",):
        return "b-cheat"
    if status in ("REFUTED", "BUG_FOUND", "STATIC_REJECTED"):
        return "b-fail"
    return "b-warn"


def render_benchmark_html(reports: list[VerificationReport]) -> str:
    summary = summarize_batch(reports)
    max_cat = max(summary.error_categories.values()) if summary.error_categories else 1
    cat_bars = "".join(
        f"<div class='bar-row'><span style='width:180px'><code>{html.escape(k)}</code></span>"
        f"<div class='bar-bg'><div class='bar-fill' style='width:{int(100*v/max_cat)}%'></div></div>"
        f"<span style='width:32px;text-align:right'>{v}</span></div>"
        for k, v in sorted(summary.error_categories.items())
    ) or "<div style='color:var(--muted)'>No failures detected.</div>"

    rows_html: list[str] = []
    for r in reports:
        fname = html.escape(Path(r.file_path).name)
        verdict_val = r.verdict.value
        m = r.static_check.metrics
        details_parts: list[str] = []
        for f in r.static_check.cheating_flags:
            details_parts.append(f"<div><b>CHEAT:</b> {html.escape(f)}</div>")
        for e in r.static_check.errors:
            details_parts.append(f"<div><b>STATIC:</b> {html.escape(e)}</div>")
        for ce in r.counterexamples:
            details_parts.append(
                f"<div><b>[{ce.level.value}]</b> <code>{html.escape(ce.call_expr)}</code> → "
                f"{html.escape(ce.actual_result or ce.violated_property)}</div>"
            )
        if not details_parts:
            details_parts.append("<div>Passed all checks.</div>")
        detail_html = (
            f"<details><summary>Details (CC={m.cyclomatic_complexity}, hash={r.code_hash[:8]})</summary>"
            + "".join(details_parts)
            + "</details>"
        )
        rows_html.append(
            f"<tr data-status='{verdict_val}'>"
            f"<td><code>{fname}</code></td>"
            f"<td><code>{html.escape(r.spec_name)}</code></td>"
            f"<td><span class='badge {_badge_cls(verdict_val)}'>{verdict_val}</span></td>"
            f"<td><code>{html.escape(r.engine_stage)}</code></td>"
            f"<td><b>{r.score}</b></td>"
            f"<td>{r.elapsed_seconds:.2f}s</td>"
            f"<td>{detail_html}</td>"
            f"</tr>"
        )

    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>VeriGate 形式化质检仪表盘</title>
<style>{_BASE_CSS}</style></head><body><div class="wrap">
<h1>VeriGate 形式化质检仪表盘</h1>
<div class="sub">Dual-Level Quality Score &amp; FailureCollector Report (Z3 + CrossHair + Hypothesis)</div>
<div class="grid">
  <div class="card"><div class="lbl">Dual-Level Score</div><div class="val">{summary.benchmark_score}/100</div><div class="sub">{summary.grade}</div></div>
  <div class="card"><div class="lbl">Verified / Total</div><div class="val" style="color:var(--pass)">{summary.verified_count} / {summary.total_entries}</div></div>
  <div class="card"><div class="lbl">Refuted / Cheating</div><div class="val" style="color:var(--fail)">{summary.refuted_count} / {summary.cheating_count}</div></div>
  <div class="card"><div class="lbl">Fast Catches / Cache</div><div class="val" style="color:var(--accent)">{summary.hypothesis_fast_catches} / {summary.cache_hits}</div><div class="sub">Total: {summary.total_elapsed_seconds:.2f}s</div></div>
</div>
<div class="card" style="margin-bottom:18px"><div class="lbl" style="margin-bottom:8px">FailureCollector Breakdown</div>{cat_bars}</div>
<div class="filters">
  <button class="btn active" onclick="flt('ALL', this)">All ({summary.total_entries})</button>
  <button class="btn" onclick="flt('VERIFIED_BOUNDED', this)">Verified ({summary.verified_count})</button>
  <button class="btn" onclick="flt('REFUTED', this)">Refuted ({summary.refuted_count})</button>
  <button class="btn" onclick="flt('CHEATING_DETECTED', this)">Cheating ({summary.cheating_count})</button>
  <button class="btn" onclick="flt('STATIC_REJECTED', this)">Static Rejected ({summary.static_rejected_count})</button>
</div>
<table><thead><tr><th>File</th><th>Spec</th><th>Verdict</th><th>Stage</th><th>Score</th><th>Time</th><th>Evidence</th></tr></thead>
<tbody>{''.join(rows_html)}</tbody></table>
</div>
<script>
function flt(st, el){{
  document.querySelectorAll('.btn').forEach(b=>b.classList.remove('active'));
  el.classList.add('active');
  document.querySelectorAll('tbody tr').forEach(tr=>{{
    tr.style.display = (st==='ALL' || tr.dataset.status===st) ? '' : 'none';
  }});
}}
</script></body></html>"""


def render_scan_html(report: ProjectScanReport) -> str:
    pq = summarize_project_scan(report)
    probed = [c for c in report.candidates if c.l1_probed]
    rows_html: list[str] = []
    for c in probed:
        findings_html = "".join(
            f"<div><b>[{html.escape(str(f.get('source')))} | {html.escape(str(f.get('kind')))}]</b> "
            f"<code>{html.escape(str(f.get('call_expr')))}</code> — {html.escape(str(f.get('detail')))}</div>"
            for f in c.l1_findings
        ) or "<div>No crashes or domain errors found within budget.</div>"
        rows_html.append(
            f"<tr data-status='{c.l1_status}'>"
            f"<td><code>{html.escape(c.rel_path)}:{c.lineno}</code></td>"
            f"<td><code>{html.escape(c.name)}</code></td>"
            f"<td><code>{html.escape(', '.join(c.risk_tags))}</code></td>"
            f"<td><span class='badge {_badge_cls(c.l1_status)}'>{c.l1_status}</span></td>"
            f"<td>{c.elapsed_seconds:.2f}s</td>"
            f"<td>{findings_html}</td></tr>"
        )

    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>VeriGate 工程只读体检报告</title>
<style>{_BASE_CSS}</style></head><body><div class="wrap">
<h1>VeriGate 工程只读形式化体检仪表盘</h1>
<div class="sub">Target: <code>{html.escape(report.target_path)}</code> (Zero files modified)</div>
<div class="grid">
  <div class="card"><div class="lbl">Project Score</div><div class="val">{pq['project_score']}/100</div><div class="sub">{pq['grade']}</div></div>
  <div class="card"><div class="lbl">Files / Functions</div><div class="val">{report.total_files} / {report.total_functions}</div></div>
  <div class="card"><div class="lbl">Pure Candidates / Probed</div><div class="val" style="color:var(--accent)">{report.pure_logic_functions} / {report.probed_functions}</div></div>
  <div class="card"><div class="lbl">Bugs Found</div><div class="val" style="color:var(--fail)">{report.bugs_found}</div><div class="sub">Elapsed: {report.elapsed_seconds:.2f}s</div></div>
</div>
<table><thead><tr><th>Location</th><th>Function</th><th>Risk Tags</th><th>Status</th><th>Time</th><th>Findings</th></tr></thead>
<tbody>{''.join(rows_html)}</tbody></table>
</div></body></html>"""


def save_html_report(html_content: str, out_path: str | Path) -> None:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(html_content, encoding="utf-8")
