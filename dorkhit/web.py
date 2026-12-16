"""Canli web panosu: SQLite'daki taramayi tarayicida otomatik yenilenen HTML olarak sunar."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from rich.console import Console

from .report import build_report_data, render_html
from .storage import Storage


def _resolve_scan(store: Storage, scan_id: int | None) -> int | None:
    if scan_id is not None:
        return scan_id
    scan = store.latest_scan()
    return int(scan["id"]) if scan else None


def make_handler(store: Storage, scan_id: int | None):
    class Handler(BaseHTTPRequestHandler):
        server_version = "DorkHitWeb/1.0"

        def log_message(self, fmt: str, *args: Any) -> None:  # sessiz
            return

        def _send(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store, max-age=0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            sid = _resolve_scan(store, scan_id)
            if sid is None:
                self._send(404, b"<h1>DorkHit: henuz tarama yok.</h1>", "text/html; charset=utf-8")
                return
            try:
                data = build_report_data(store, sid)
            except ValueError as exc:
                self._send(404, f"<h1>{exc}</h1>".encode("utf-8"), "text/html; charset=utf-8")
                return
            if path in ("/", "/index.html"):
                refresh = 4 if data["scan"].get("status") == "running" else 0
                body = render_html(data, live_refresh=refresh).encode("utf-8")
                self._send(200, body, "text/html; charset=utf-8")
            elif path == "/api/results":
                body = json.dumps({"scan_id": sid, "results": data["results"], "stats": data["stats"]},
                                  ensure_ascii=False, default=str).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif path == "/api/stats":
                body = json.dumps({"scan": data["scan"], "stats": data["stats"]}, ensure_ascii=False, default=str).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            else:
                self._send(404, b"Not found", "text/plain; charset=utf-8")

    return Handler


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve_dashboard(store: Storage, scan_id: int | None, host: str = "127.0.0.1", port: int = 8787,
                    console: Console | None = None) -> None:
    console = console or Console()
    sid = _resolve_scan(store, scan_id)
    if sid is None:
        console.print("[red]Gosterilecek tarama yok. Once bir arama/tarama yapin.[/red]")
        return
    try:
        httpd = ReusableThreadingHTTPServer((host, port), make_handler(store, sid))
    except OSError as exc:
        console.print(f"[red]Sunucu baslatilamadi ({host}:{port}): {exc}[/red]")
        return
    actual_port = httpd.server_address[1]
    console.print(f"[green]DorkHit canli pano:[/green] http://{host}:{actual_port}/  (tarama #{sid})")
    console.print("[dim]Durdurmak icin Ctrl+C. Sayfa, tarama surerken 4 saniyede bir yenilenir.[/dim]")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[yellow]Pano kapatiliyor...[/yellow]")
    finally:
        httpd.server_close()
