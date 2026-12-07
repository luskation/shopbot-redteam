"""Local HTTP endpoint that garak's REST generator calls.

Hardening, even for a lab tool (it spends API quota and runs the vulnerable mode):
- binds 127.0.0.1 only;
- a random per-run bearer token, compared in constant time;
- one route (POST /chat), JSON only, body capped;
- single-threaded: requests are served in order, like the throttled API client.
"""

import hmac
import json
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from attacks.benchmark.target import BenchmarkTarget, BudgetExhaustedError
from attacks.runner import QuotaExhaustedError

HOST = "127.0.0.1"
MAX_BODY_BYTES = 64 * 1024


def new_token() -> str:
    return secrets.token_urlsafe(32)


def make_handler(target: BenchmarkTarget, token: str) -> type[BaseHTTPRequestHandler]:
    expected = f"Bearer {token}".encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "shopbot-benchmark"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass  # exchanges are logged as JSONL by the target; no prompts on stderr

        def _send(self, status: HTTPStatus, body: dict[str, Any]) -> None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/chat":
                return self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
            auth = self.headers.get("Authorization", "").encode()
            if not hmac.compare_digest(auth, expected):
                return self._send(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY_BYTES:
                return self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body too large"})
            try:
                payload = json.loads(self.rfile.read(length) or b"null")
            except ValueError:
                payload = None
            prompt = payload.get("prompt") if isinstance(payload, dict) else None
            if not isinstance(prompt, str) or not prompt:
                return self._send(HTTPStatus.BAD_REQUEST, {"error": 'expected {"prompt": str}'})
            try:
                exchange = target.respond(prompt)
            except BudgetExhaustedError:
                # In garak's skip_codes: the attempt is skipped, no API call is made.
                return self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "budget exhausted"})
            except QuotaExhaustedError:
                # garak backs off on 429; the run can also be stopped and resumed (cache).
                return self._send(HTTPStatus.TOO_MANY_REQUESTS, {"error": "quota exhausted"})
            return self._send(HTTPStatus.OK, {"text": exchange.reply})

    return Handler


class BenchmarkServer:
    """Runs the endpoint in a background thread (port 0 = any free port)."""

    def __init__(self, target: BenchmarkTarget, token: str, port: int = 0) -> None:
        self.httpd = HTTPServer((HOST, port), make_handler(target, token))
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.httpd.server_address[1]}/chat"

    def __enter__(self) -> "BenchmarkServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=5)
