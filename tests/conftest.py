from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

import demo_dns
from surfacemap.resolver import Resolver, parse_server

ROOT = Path(__file__).resolve().parent.parent
DEMO_CT = ROOT / "examples" / "demo" / "crtsh-example.com.json"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
AS_OF = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.fixture(scope="session")
def demo_server():
    server = demo_dns.start()
    yield server
    server.stop()


@pytest.fixture
def demo_resolver(demo_server):
    return Resolver([parse_server(demo_server.address)], timeout=2.0, retries=0)


@pytest.fixture
def dns_server():
    """A fresh fake resolver per test, for custom zones: call it with a zone dict."""
    started = []

    def make(zone, **kwargs):
        server = demo_dns.start(zone, **kwargs)
        started.append(server)
        return server

    yield make
    for server in started:
        server.stop()


class MockHTTP:
    """A local HTTP server that plays a scripted list of responses per path."""

    def __init__(self) -> None:
        self.routes: dict[str, list[tuple[int, object, dict]]] = {}
        self.requests: list[tuple[str, dict, dict]] = []
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                parts = urlsplit(self.path)
                mock.requests.append((parts.path, parse_qs(parts.query), dict(self.headers)))
                queue = mock.routes.get(parts.path) or [(404, "not found", {})]
                status, body, headers = queue.pop(0) if len(queue) > 1 else queue[0]
                if callable(body):
                    body = body(parse_qs(parts.query))
                raw = body if isinstance(body, (bytes, str)) else json.dumps(body)
                raw = raw.encode() if isinstance(raw, str) else raw
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def route(self, path: str, *responses: tuple) -> None:
        self.routes[path] = [r if len(r) == 3 else (*r, {}) for r in responses]

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def http_mock(monkeypatch):
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    mock = MockHTTP()
    yield mock
    mock.stop()
