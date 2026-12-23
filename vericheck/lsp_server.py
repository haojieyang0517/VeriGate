"""#5 Zero-Dependency Language Server Protocol (LSP) Server (`verigate lsp`).

Brings real-time red-squiggle diagnostics and hover explanations directly into
VS Code, Cursor, Windsurf, and Neovim as AI agents stream or save code:
- Protocol: standard LSP 3.17 JSON-RPC 2.0 over stdio (`Content-Length` framing).
- Diagnostics: aggregates `secrets` + `pitfalls` + `web-audit` + `race-check` for Python
  files, and `ts-audit` for TypeScript/JavaScript/React files.
- Hover: returns structured VeriGate explanation cards when hovering over flagged lines.
"""

from __future__ import annotations

import json
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__
from .pitfalls import scan_pitfalls
from .race_checker import scan_race_conditions
from .secrets_scanner import scan_secrets
from .ts_audit import TS_EXTENSIONS, scan_ts_project
from .web_audit import scan_web_invariants

_SEV_MAP = {"HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 3}


def _uri_to_path(uri: str) -> Path:
    parsed = urllib.parse.urlparse(uri)
    raw = urllib.parse.unquote(parsed.path)
    # Handle Windows file:///F:/path -> F:/path
    if len(raw) >= 3 and raw[0] == "/" and raw[2] == ":":
        raw = raw[1:]
    return Path(raw)


def _make_diag(line_1based: int, severity: str, code: str, message: str) -> dict[str, Any]:
    ln = max(0, int(line_1based) - 1)
    return {
        "range": {
            "start": {"line": ln, "character": 0},
            "end": {"line": ln, "character": 120},
        },
        "severity": _SEV_MAP.get(severity.upper(), 2),
        "code": code,
        "source": "VeriGate",
        "message": message,
    }


def diagnose_document(file_path: str | Path, text: str | None = None) -> list[dict[str, Any]]:
    """Run fast millisecond-level VeriGate diagnostics on a single Python or TS/JS document."""
    p = Path(file_path)
    suffix = p.suffix.lower()

    if text is not None:
        with tempfile.TemporaryDirectory(prefix="verigate_lsp_") as td:
            tmp = Path(td) / (p.name or "buffer.py")
            tmp.write_text(text, encoding="utf-8")
            return _diagnose_existing_file(tmp, suffix)

    if not p.exists():
        return []
    return _diagnose_existing_file(p, suffix)


def _diagnose_existing_file(fp: Path, suffix: str) -> list[dict[str, Any]]:
    diags: list[dict[str, Any]] = []

    if suffix == ".py":
        for f in scan_secrets(fp).findings:
            diags.append(_make_diag(f.lineno, f.severity, f.kind, f"[Secrets] {f.kind}: {getattr(f, 'detail', f.kind)}"))
        for f in scan_pitfalls(fp).findings:
            diags.append(_make_diag(f.lineno, f.severity, f.kind, f"[Pitfall] {f.detail}"))
        for f in scan_web_invariants(fp).findings:
            diags.append(_make_diag(f.line, f.severity, f.kind, f"[Web Invariant] {f.detail}"))
        for f in scan_race_conditions(fp).findings:
            diags.append(_make_diag(f.line, f.severity, f.kind, f"[Concurrency Race] {f.detail}"))
    elif suffix in TS_EXTENSIONS or fp.name == "package.json" or fp.name.startswith(".env"):
        for f in scan_ts_project(fp).findings:
            diags.append(_make_diag(f.line, f.severity, f.kind, f"[TS Guard] {f.detail}"))

    return diags


class VeriGateLSPServer:
    """Stateful LSP 3.17 message handler (transport-agnostic for easy testing & stdio serving)."""

    def __init__(self) -> None:
        self.documents: dict[str, str] = {}
        self.diagnostics: dict[str, list[dict[str, Any]]] = {}
        self.shutdown_requested = False

    def handle_message(self, msg: dict[str, Any]) -> list[dict[str, Any]]:
        """Process one JSON-RPC message and return 0 or more outgoing responses/notifications."""
        method = msg.get("method", "")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            return [
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "capabilities": {
                            "textDocumentSync": 1,  # Full document sync
                            "hoverProvider": True,
                        },
                        "serverInfo": {"name": "verigate-lsp", "version": __version__},
                    },
                }
            ]

        if method == "initialized":
            return []

        if method == "shutdown":
            self.shutdown_requested = True
            return [{"jsonrpc": "2.0", "id": req_id, "result": None}]

        if method == "exit":
            return []

        if method == "textDocument/didOpen":
            td = params.get("textDocument") or {}
            uri = str(td.get("uri", ""))
            text = str(td.get("text", ""))
            self.documents[uri] = text
            return [self._publish_for(uri, text)]

        if method == "textDocument/didChange":
            td = params.get("textDocument") or {}
            uri = str(td.get("uri", ""))
            changes = params.get("contentChanges") or []
            if changes:
                text = str(changes[-1].get("text", ""))
                self.documents[uri] = text
                return [self._publish_for(uri, text)]
            return []

        if method == "textDocument/didSave":
            td = params.get("textDocument") or {}
            uri = str(td.get("uri", ""))
            text = params.get("text")
            if text is None:
                text = self.documents.get(uri)
            return [self._publish_for(uri, text)]

        if method == "textDocument/didClose":
            td = params.get("textDocument") or {}
            uri = str(td.get("uri", ""))
            self.documents.pop(uri, None)
            self.diagnostics.pop(uri, None)
            return [
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {"uri": uri, "diagnostics": []},
                }
            ]

        if method == "textDocument/hover":
            td = params.get("textDocument") or {}
            uri = str(td.get("uri", ""))
            line = int((params.get("position") or {}).get("line", 0))
            matched = [d for d in self.diagnostics.get(uri, []) if d["range"]["start"]["line"] == line]
            if not matched:
                return [{"jsonrpc": "2.0", "id": req_id, "result": None}]
            md_lines = ["### VeriGate Formal Diagnostic"]
            for d in matched:
                md_lines.append(f"- **`{d['code']}`**: {d['message']}")
            return [
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "contents": {"kind": "markdown", "value": "\n".join(md_lines)},
                    },
                }
            ]

        if req_id is not None:
            return [
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            ]
        return []

    def _publish_for(self, uri: str, text: str | None) -> dict[str, Any]:
        diags = diagnose_document(_uri_to_path(uri), text=text)
        self.diagnostics[uri] = diags
        return {
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {"uri": uri, "diagnostics": diags},
        }


def encode_lsp_message(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    return header + body


def read_lsp_message(stream: BinaryIO) -> dict[str, Any] | None:
    content_length = 0
    while True:
        line = stream.readline()
        if not line:
            return None
        if line in (b"\r\n", b"\n"):
            break
        lower = line.decode("ascii", errors="ignore").lower()
        if lower.startswith("content-length:"):
            content_length = int(lower.split(":", 1)[1].strip())
    if content_length <= 0:
        return None
    body = stream.read(content_length)
    if not body:
        return None
    return json.loads(body.decode("utf-8", errors="replace"))


def run_lsp_server() -> int:
    """Serve VeriGate LSP over stdio using standard Content-Length framing."""
    server = VeriGateLSPServer()
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer

    while True:
        msg = read_lsp_message(stdin_buf)
        if msg is None:
            break
        responses = server.handle_message(msg)
        for resp in responses:
            stdout_buf.write(encode_lsp_message(resp))
            stdout_buf.flush()
        if msg.get("method") == "exit":
            break
    return 0
