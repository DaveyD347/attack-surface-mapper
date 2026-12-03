import pytest

from surfacemap import dnswire as dw
from surfacemap import resolver
from surfacemap.resolver import Resolution, Resolver, parse_server, summarize, system_resolvers


def test_live_name(demo_resolver):
    r = demo_resolver.resolve("example.com")
    assert r.status == resolver.LIVE and r.rcode == "NOERROR"
    assert r.addresses == ["203.0.113.10", "2001:db8::10"] and r.cname_chain == []


def test_cname_chain_is_followed(demo_resolver):
    r = demo_resolver.resolve("shop.example.com")
    assert r.status == resolver.LIVE
    assert r.cname_chain == ["example-store.myshopify.com", "shops.myshopify.com"]
    assert r.cname_target == "shops.myshopify.com" and r.addresses == ["198.51.100.30"]


def test_dangling_cname(demo_resolver):
    r = demo_resolver.resolve("old-blog.example.com")
    assert r.status == resolver.DANGLING and r.rcode == "NXDOMAIN"
    assert r.cname_chain == ["example-blog.azurewebsites.net"]


def test_nxdomain(demo_resolver):
    r = demo_resolver.resolve("dev-api.example.com")
    assert r.status == resolver.NXDOMAIN and r.cname_chain == []


def test_servfail(demo_resolver):
    assert demo_resolver.resolve("lab.example.com").status == resolver.SERVFAIL


def test_wildcard(demo_resolver):
    assert demo_resolver.resolve("anything.preview.example.com").addresses == ["203.0.113.70"]


def test_no_address_and_cname_no_address(dns_server):
    server = dns_server(
        {
            "mx-only.example.com": {"MX": [(10, "mail.example.com")]},
            "alias.example.com": {"CNAME": "mx-only.example.com"},
        }
    )
    res = Resolver([parse_server(server.address)], timeout=2, retries=0)
    assert res.resolve("mx-only.example.com").status == resolver.NO_ADDRESS
    r = res.resolve("alias.example.com")
    assert r.status == resolver.CNAME_NO_ADDRESS and r.cname_chain == ["mx-only.example.com"]


def test_truncated_udp_answer_retries_over_tcp(dns_server):
    server = dns_server({"big.example.com": {"A": ["192.0.2.1"]}}, truncate_udp={"big.example.com"})
    res = Resolver([parse_server(server.address)], timeout=2, retries=0)
    assert res.resolve("big.example.com").addresses == ["192.0.2.1"]


def test_timeout_when_nobody_answers(dns_server):
    server = dns_server({"a.example.com": {"A": ["192.0.2.1"]}}, drop={"slow.example.com"})
    res = Resolver([parse_server(server.address)], timeout=0.2, retries=1)
    r = res.resolve("slow.example.com")
    assert r.status == resolver.TIMEOUT and "timed out" in r.error
    assert res.queries == 4  # A and AAAA, two attempts each


def test_falls_back_to_the_next_server(dns_server):
    dead = dns_server({}, drop={"a.example.com"})
    good = dns_server({"a.example.com": {"A": ["192.0.2.5"]}})
    res = Resolver([parse_server(dead.address), parse_server(good.address)], timeout=0.2, retries=0)
    assert res.resolve("a.example.com").addresses == ["192.0.2.5"]


def test_refused_server_gives_error():
    # nothing listens on this port: UDP gets ICMP port unreachable (ConnectionRefusedError) or times out
    res = Resolver([("127.0.0.1", 9)], timeout=0.2, retries=0)
    r = res.resolve("example.com")
    assert r.status in (resolver.ERROR, resolver.TIMEOUT) and r.error


def _reply(rcode, answers=()):
    query = dw.parse_message(dw.build_query("x.example.com", dw.A, 1))
    return dw.parse_message(dw.build_response(query, rcode, list(answers)))


def test_summarize_prefers_any_address():
    a = _reply(dw.NOERROR)
    aaaa = _reply(dw.NOERROR, [dw.Record("x.example.com", dw.AAAA, 1, "2001:db8::1")])
    assert summarize("x.example.com", [a, aaaa]).addresses == ["2001:db8::1"]


@pytest.mark.parametrize(
    ("rcodes", "status"),
    [
        ([dw.SERVFAIL, dw.SERVFAIL], resolver.SERVFAIL),
        ([dw.REFUSED], resolver.REFUSED),
        ([dw.NOTIMP], resolver.ERROR),
        ([dw.NXDOMAIN, dw.NXDOMAIN], resolver.NXDOMAIN),
        ([dw.NXDOMAIN, dw.NOERROR], resolver.NO_ADDRESS),
    ],
)
def test_summarize_status(rcodes, status):
    assert summarize("x.example.com", [_reply(r) for r in rcodes]).status == status


def test_summarize_ignores_cname_loops():
    loop = [
        dw.Record("x.example.com", dw.CNAME, 1, "y.example.com"),
        dw.Record("y.example.com", dw.CNAME, 1, "x.example.com"),
    ]
    r = summarize("x.example.com", [_reply(dw.SERVFAIL, loop)])
    assert len(r.cname_chain) <= 2


def test_resolution_dict_roundtrip():
    r = Resolution(resolver.DANGLING, "NXDOMAIN", ["a.example.net"], [], None)
    assert Resolution.from_dict(r.to_dict()) == r


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1.1.1.1", ("1.1.1.1", 53)),
        ("127.0.0.1:5353", ("127.0.0.1", 5353)),
        ("[2606:4700::1111]:853", ("2606:4700::1111", 853)),
        ("[::1]", ("::1", 53)),
        ("2606:4700::1111", ("2606:4700::1111", 53)),
    ],
)
def test_parse_server(value, expected):
    assert parse_server(value) == expected


def test_system_resolvers(tmp_path, monkeypatch):
    conf = tmp_path / "resolv.conf"
    conf.write_text("# comment\nnameserver 10.0.0.2\nnameserver fe80::1%eth0\nsearch example.com\n", encoding="utf-8")
    monkeypatch.setattr(resolver.sys, "platform", "linux")
    assert system_resolvers(str(conf)) == [("10.0.0.2", 53), ("fe80::1", 53)]
    assert system_resolvers(str(tmp_path / "missing")) == [("1.1.1.1", 53), ("8.8.8.8", 53)]


def test_doh(http_mock, demo_server):
    """DNS-over-HTTPS: the mock forwards the wire-format body to the fake resolver."""
    import demo_dns

    fake = demo_dns.FakeResolver(demo_dns.DEMO_ZONE)
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen["type"] = self.headers["Content-Type"]
            seen["id"] = body[:2]
            reply = fake.handle(body, tcp=True)
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        res = Resolver(doh_url=f"http://127.0.0.1:{server.server_address[1]}/dns-query", timeout=2, retries=0)
        r = res.resolve("www.example.com")
    finally:
        server.shutdown()
        server.server_close()
    assert r.status == resolver.LIVE and r.cname_chain == ["example.com"]
    assert seen == {"type": "application/dns-message", "id": b"\x00\x00"}
