"""Loopback-only HTTP server for ACRA's browser interface."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .language_support import SUPPORTED_EXTENSIONS
from .pipeline import scan_sources


_UI_PATH = Path(__file__).parent / "ui" / "index.html"
_MAX_BODY_BYTES = 8 * 1024 * 1024
_MAX_FILES = 100
_MAX_FILE_BYTES = 1024 * 1024


class _ACRAHandler(BaseHTTPRequestHandler):
    server_version = "ACRA"
    sys_version = ""

    def _send(self, status: int, payload: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _send_json(self, status: int, value: dict[str, Any]) -> None:
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self._send(status, payload, "application/json; charset=utf-8")

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/status":
            from .ai_review import ai_status
            self._send_json(
                200,
                {
                    "supported_extensions": list(SUPPORTED_EXTENSIONS),
                    "ai": ai_status(),
                },
            )
            return
        if path != "/":
            self._send_json(404, {"error": "Not found"})
            return
        try:
            page = _UI_PATH.read_bytes()
        except OSError as exc:
            self.log_error("Could not read the ACRA interface: %s", exc)
            self._send_json(500, {"error": "The ACRA interface could not be loaded."})
            return
        self._send(200, page, "text/html; charset=utf-8")

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/analyze":
            self._send_json(404, {"error": "Not found"})
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length header."})
            return
        if content_length <= 0:
            self._send_json(400, {"error": "Request body is empty."})
            return
        if content_length > _MAX_BODY_BYTES:
            self._send_json(413, {"error": "Request exceeds the 8 MiB limit."})
            return
        try:
            request = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Request body must be valid UTF-8 JSON."})
            return
        if not isinstance(request, dict) or not isinstance(request.get("files"), list):
            self._send_json(400, {"error": "Expected a JSON object with a files array."})
            return
        use_ai = request.get("use_ai", False)
        if not isinstance(use_ai, bool):
            self._send_json(400, {"error": "use_ai must be true or false."})
            return
        files = request["files"]
        if not files:
            self._send_json(400, {"error": "Choose or paste at least one supported source file."})
            return
        if len(files) > _MAX_FILES:
            self._send_json(400, {"error": f"Choose no more than {_MAX_FILES} files."})
            return

        sources = []
        total_bytes = 0
        for item in files:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("content"), str)
            ):
                self._send_json(400, {"error": "Each file needs a name and text content."})
                return
            name = item["name"].replace("\\", "/").strip()
            name_parts = name.split("/")
            if (
                not name
                or name.startswith("/")
                or ":" in name_parts[0]
                or any(part in {"", ".", ".."} for part in name_parts)
                or Path(name).suffix.lower() not in SUPPORTED_EXTENSIONS
            ):
                self._send_json(400, {"error": "Choose a supported source-code file."})
                return
            content = item["content"]
            content_bytes = len(content.encode("utf-8"))
            total_bytes += content_bytes
            if content_bytes > _MAX_FILE_BYTES:
                self._send_json(413, {"error": f"{name} exceeds the 1 MiB per-file limit."})
                return
            if total_bytes > _MAX_BODY_BYTES:
                self._send_json(413, {"error": "Combined file contents exceed the 8 MiB limit."})
                return
            sources.append((name, content))
        self._send_json(200, scan_sources(sources, use_ai=use_ai))

    def log_message(self, format: str, *args: Any) -> None:
        if self.command == "POST":
            super().log_message(format, *args)


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    """Serve the UI until interrupted by the user."""
    server = ThreadingHTTPServer((host, port), _ACRAHandler)
    print(f"ACRA is ready at http://{host}:{port} (press Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ACRA.")
    finally:
        server.server_close()
