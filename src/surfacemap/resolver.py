"""A small stub resolver: asks a recursive resolver over UDP (falling back to
TCP for truncated answers) or DNS-over-HTTPS, and sums up what a name points at.

Only the resolver you choose is contacted, never the hosts being mapped.
"""

from __future__ import annotations

import os
import secrets
import socket
import struct
import sys
import time
import urllib.request
from dataclasses import dataclass, field

from . import dnswire as dw

# Resolution status values
LIVE = "live"  # has at least one address
DANGLING = "dangling"  # a CNAME points at a name that doesn't exist
CNAME_NO_ADDRESS = "cname-no-address"  # CNAME target exists but has no A/AAAA
NXDOMAIN = "nxdomain"  # the name doesn't exist
NO_ADDRESS = "no-address"  # the name exists (e.g. MX or TXT only) but has no A/AAAA
SERVFAIL = "servfail"  # the resolver couldn't get an answer (often a broken delegation)
REFUSED = "refused"
TIMEOUT = "timeout"
ERROR = "error"
NOT_RESOLVED = "not-resolved"  # DNS lookups were turned off

STATUSES = (LIVE, DANGLING, CNAME_NO_ADDRESS, NXDOMAIN, NO_ADDRESS, SERVFAIL, REFUSED, TIMEOUT, ERROR, NOT_RESOLVED)

DEFAULT_PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8")


class ResolverError(Exception):
    """No usable answer: every server timed out or returned garbage."""


@dataclass
class Resolution:
    status: str
    rcode: str | None = None
    cname_chain: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def cname_target(self) -> str | None:
        return self.cname_chain[-1] if self.cname_chain else None

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "rcode": self.rcode,
            "cname_chain": self.cname_chain,
            "addresses": self.addresses,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Resolution:
        return cls(
            status=data.get("status", NOT_RESOLVED),
            rcode=data.get("rcode"),
            cname_chain=list(data.get("cname_chain") or []),
            addresses=list(data.get("addresses") or []),
            error=data.get("error"),
        )


def parse_server(value: str) -> tuple[str, int]:
    """``1.1.1.1``, ``1.1.1.1:5353``, ``[2606:4700::1111]:53`` or ``2606:4700::1111``."""
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else 53
        return host, port
    if value.count(":") == 1:
        host, port = value.split(":")
        return host, int(port)
    return value, 53


def system_resolvers(path: str = "/etc/resolv.conf") -> list[tuple[str, int]]:
    """Name servers from resolv.conf, or well-known public resolvers where there is none (Windows)."""
    servers: list[tuple[str, int]] = []
    if not sys.platform.startswith("win") and os.path.exists(path):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        servers.append((parts[1].split("%")[0], 53))
        except OSError:
            pass
    return servers or [(s, 53) for s in DEFAULT_PUBLIC_RESOLVERS]


class Resolver:
    def __init__(
        self,
        servers: list[tuple[str, int]] | None = None,
        *,
        doh_url: str | None = None,
        timeout: float = 3.0,
        retries: int = 2,
    ) -> None:
        self.servers = servers or system_resolvers()
        self.doh_url = doh_url
        self.timeout = timeout
        self.retries = retries
        self.queries = 0

    # ------------------------------------------------------------ transport

    def query(self, name: str, qtype: int) -> dw.Message:
        """Send one question, rotating through servers on timeouts; raise ResolverError if none answer."""
        last_error = "no servers configured"
        attempts = max(1, self.retries + 1)
        for attempt in range(attempts):
            targets = [None] if self.doh_url else self.servers
            for server in targets:
                msg_id = secrets.randbelow(0x10000)
                packet = dw.build_query(name, qtype, msg_id)
                self.queries += 1
                try:
                    if self.doh_url:
                        reply = self._doh(packet)
                    else:
                        reply = self._udp(packet, server, msg_id)
                        if reply.truncated:
                            reply = self._tcp(packet, server, msg_id)
                except (OSError, dw.DNSFormatError, ResolverError) as exc:
                    last_error = f"{_describe(server, self.doh_url)}: {exc}"
                    continue
                if reply.questions and reply.questions[0].name != name.lower().rstrip("."):
                    last_error = f"{_describe(server, self.doh_url)}: answer for a different question"
                    continue
                return reply
            if attempt + 1 < attempts:
                time.sleep(0.05 * (attempt + 1))
        raise ResolverError(last_error)

    def _udp(self, packet: bytes, server: tuple[str, int], msg_id: int) -> dw.Message:
        family = socket.AF_INET6 if ":" in server[0] else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(server)
            sock.send(packet)
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timed out")
                sock.settimeout(remaining)
                data = sock.recv(65535)
                try:
                    reply = dw.parse_message(data)
                except dw.DNSFormatError:
                    continue  # junk on the socket; keep waiting for ours
                if reply.id == msg_id and reply.is_response:
                    return reply

    def _tcp(self, packet: bytes, server: tuple[str, int], msg_id: int) -> dw.Message:
        with socket.create_connection(server, timeout=self.timeout) as sock:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            length = struct.unpack("!H", _recv_exact(sock, 2))[0]
            reply = dw.parse_message(_recv_exact(sock, length))
        if reply.id != msg_id:
            raise ResolverError("TCP answer has the wrong id")
        return reply

    def _doh(self, packet: bytes) -> dw.Message:
        # RFC 8484: the id SHOULD be 0 so answers are cacheable
        packet = b"\x00\x00" + packet[2:]
        request = urllib.request.Request(
            self.doh_url,  # type: ignore[arg-type]
            data=packet,
            headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310 - user-chosen URL
            return dw.parse_message(response.read())

    # ------------------------------------------------------------ resolution

    def resolve(self, name: str) -> Resolution:
        """Look up A and AAAA for ``name`` and classify the result."""
        results: list[dw.Message] = []
        errors: list[str] = []
        for qtype in (dw.A, dw.AAAA):
            try:
                results.append(self.query(name, qtype))
            except ResolverError as exc:
                errors.append(str(exc))
        if not results:
            return Resolution(TIMEOUT if any("timed out" in e for e in errors) else ERROR, error=errors[0])
        return summarize(name, results)


def summarize(name: str, replies: list[dw.Message]) -> Resolution:
    """Turn the A and AAAA replies for ``name`` into one Resolution."""
    name = name.lower().rstrip(".")
    chain: list[str] = []
    addresses: list[str] = []
    rcodes = [r.rcode for r in replies]
    for reply in replies:
        cnames = {r.name: str(r.data) for r in reply.answers if r.rtype == dw.CNAME}
        current, hops = name, []
        while current in cnames and len(hops) < 16 and cnames[current] not in hops:
            current = cnames[current]
            hops.append(current)
        if len(hops) > len(chain):
            chain = hops
        for r in reply.answers:
            if r.rtype in (dw.A, dw.AAAA) and r.name == current and str(r.data) not in addresses:
                addresses.append(str(r.data))
    primary = replies[0].rcode
    rcode = dw.RCODE_NAMES.get(primary, f"RCODE{primary}")
    if addresses:
        return Resolution(LIVE, "NOERROR", chain, addresses)
    if dw.NXDOMAIN in rcodes and dw.NOERROR not in rcodes:
        return Resolution(DANGLING if chain else NXDOMAIN, "NXDOMAIN", chain)
    if dw.NOERROR in rcodes:
        return Resolution(CNAME_NO_ADDRESS if chain else NO_ADDRESS, "NOERROR", chain)
    if dw.SERVFAIL in rcodes:
        return Resolution(SERVFAIL, "SERVFAIL", chain)
    if dw.REFUSED in rcodes:
        return Resolution(REFUSED, "REFUSED", chain)
    return Resolution(ERROR, rcode, chain, error=f"resolver answered {rcode}")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ResolverError("connection closed mid-answer")
        buf += chunk
    return buf


def _describe(server: tuple[str, int] | None, doh_url: str | None) -> str:
    if doh_url:
        return doh_url
    assert server is not None
    return f"{server[0]}:{server[1]}"
