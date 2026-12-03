"""A tiny fake recursive resolver for demos and tests.

It answers from an in-memory zone the way a real recursive resolver would:
it follows CNAME chains, returns NXDOMAIN for names that don't exist (keeping
the CNAMEs that led there), honours wildcards and can be told to SERVFAIL.
Nothing leaves localhost.

    python examples/demo_dns.py            # serves DEMO_ZONE on 127.0.0.1:5353 (UDP and TCP)
    surfacemap example.com --no-ct -i examples/demo/crtsh-example.com.json --resolver 127.0.0.1:5353
"""

from __future__ import annotations

import socket
import socketserver
import struct
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from surfacemap import dnswire as dw  # noqa: E402

# Every address is from the documentation ranges (RFC 5737 / RFC 3849) or RFC 1918.
# Zone entries: A / AAAA lists, CNAME target, MX, TXT, or SERVFAIL: True.
DEMO_ZONE: dict[str, dict] = {
    "example.com": {"A": ["203.0.113.10"], "AAAA": ["2001:db8::10"], "MX": [(10, "mail.example.com")]},
    "www.example.com": {"CNAME": "example.com"},
    "api.example.com": {"A": ["203.0.113.20", "203.0.113.21"]},
    "mail.example.com": {"A": ["203.0.113.25"]},
    "shop.example.com": {"CNAME": "example-store.myshopify.com"},
    "example-store.myshopify.com": {"CNAME": "shops.myshopify.com"},
    "shops.myshopify.com": {"A": ["198.51.100.30"]},
    "docs.example.com": {"CNAME": "example-docs.github.io"},
    "example-docs.github.io": {"A": ["198.51.100.31"]},
    "assets.example.com": {"CNAME": "example-assets.s3.amazonaws.com"},
    "example-assets.s3.amazonaws.com": {"CNAME": "s3-1-w.amazonaws.com"},
    "s3-1-w.amazonaws.com": {"A": ["198.51.100.32"]},
    "status.example.com": {"CNAME": "example.statuspage.io"},
    "example.statuspage.io": {"A": ["198.51.100.33"]},
    "cdn.example.com": {"CNAME": "example-media.azureedge.net"},
    "example-media.azureedge.net": {"A": ["198.51.100.34"]},
    # The App Service was deleted; the CNAME was not.
    "old-blog.example.com": {"CNAME": "example-blog.azurewebsites.net"},
    # A 2019 campaign site on a domain that was never renewed.
    "promo2019.example.com": {"CNAME": "www.example-promo-2019.net"},
    "staging.example.com": {"A": ["203.0.113.40"]},
    "legacy-portal.example.com": {"A": ["203.0.113.60"]},
    "vpn.example.com": {"A": ["203.0.113.50"]},
    "jenkins.example.com": {"A": ["10.20.0.15"]},
    "intranet.example.com": {"A": ["192.168.10.5"]},
    "lab.example.com": {"SERVFAIL": True},
    "preview.example.com": {"A": ["203.0.113.70"]},
    "*.preview.example.com": {"A": ["203.0.113.70"]},
}


@dataclass
class FakeResolver:
    zone: dict[str, dict]
    truncate_udp: set[str] = field(default_factory=set)  # names that answer TC over UDP
    drop: set[str] = field(default_factory=set)  # names that never get an answer
    queries: list[tuple[str, str]] = field(default_factory=list)

    def _lookup(self, name: str) -> dict | None:
        if name in self.zone:
            return self.zone[name]
        # empty non-terminal: a child exists, so the name exists with no records
        if any(other.endswith("." + name) and not other.startswith("*.") for other in self.zone):
            return {}
        labels = name.split(".")
        for i in range(1, len(labels)):
            wildcard = "*." + ".".join(labels[i:])
            if wildcard in self.zone:
                return self.zone[wildcard]
            if ".".join(labels[i:]) in self.zone:
                break  # closer existing name blocks wildcards further up
        return None

    def answer(self, query: dw.Message) -> tuple[int, list[dw.Record]]:
        q = query.questions[0]
        name, answers = q.name, []
        for _ in range(10):
            entry = self._lookup(name)
            if entry is None:
                return dw.NXDOMAIN, answers
            if entry.get("SERVFAIL"):
                return dw.SERVFAIL, []
            if "CNAME" in entry and q.qtype != dw.CNAME:
                answers.append(dw.Record(name, dw.CNAME, 300, entry["CNAME"]))
                name = entry["CNAME"]
                continue
            type_name = dw.TYPE_NAMES.get(q.qtype, "")
            for value in entry.get(type_name, []):
                answers.append(dw.Record(name, q.qtype, 300, value))
            return dw.NOERROR, answers
        return dw.SERVFAIL, []

    def handle(self, data: bytes, *, tcp: bool) -> bytes | None:
        try:
            query = dw.parse_message(data)
        except dw.DNSFormatError:
            return None
        if not query.questions:
            return None
        q = query.questions[0]
        self.queries.append((q.name, dw.TYPE_NAMES.get(q.qtype, str(q.qtype))))
        if q.name in self.drop:
            return None
        if not tcp and q.name in self.truncate_udp:
            return dw.build_response(query, truncated=True)
        rcode, answers = self.answer(query)
        return dw.build_response(query, rcode, answers)


class RunningServer:
    def __init__(self, fake: FakeResolver, host: str = "127.0.0.1", port: int = 0) -> None:
        self.fake = fake
        fake_ref = fake

        class UDPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data, sock = self.request
                reply = fake_ref.handle(data, tcp=False)
                if reply:
                    sock.sendto(reply, self.client_address)

        class TCPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                header = self.request.recv(2)
                if len(header) < 2:
                    return
                (length,) = struct.unpack("!H", header)
                data = b""
                while len(data) < length:
                    chunk = self.request.recv(length - len(data))
                    if not chunk:
                        return
                    data += chunk
                reply = fake_ref.handle(data, tcp=True)
                if reply:
                    self.request.sendall(struct.pack("!H", len(reply)) + reply)

        socketserver.ThreadingUDPServer.allow_reuse_address = True
        self.udp = socketserver.ThreadingUDPServer((host, port), UDPHandler)
        self.port = self.udp.server_address[1]
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.tcp = socketserver.ThreadingTCPServer((host, self.port), TCPHandler)
        self.udp.daemon_threads = self.tcp.daemon_threads = True
        self.threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (self.udp, self.tcp)]
        for t in self.threads:
            t.start()

    @property
    def address(self) -> str:
        return f"127.0.0.1:{self.port}"

    def stop(self) -> None:
        for s in (self.udp, self.tcp):
            s.shutdown()
            s.server_close()


def start(zone: dict[str, dict] | None = None, port: int = 0, **kwargs) -> RunningServer:
    return RunningServer(FakeResolver(zone if zone is not None else DEMO_ZONE, **kwargs), port=port)


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5353
    try:
        server = start(port=port)
    except OSError as exc:
        sys.exit(f"can't listen on 127.0.0.1:{port}: {exc}")
    print(f"demo resolver for example.com on {server.address} (UDP and TCP); Ctrl+C to stop", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    socket.setdefaulttimeout(5)
    main()
