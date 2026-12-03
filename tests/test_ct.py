import json
from datetime import UTC, datetime

import pytest

from surfacemap import ct

CRTSH_ROWS = [
    {
        "id": 101,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "common_name": "example.com",
        "name_value": "example.com\nwww.example.com",
        "not_before": "2026-10-20T00:00:00",
        "not_after": "2027-01-18T23:59:59",
    },
    {
        "id": 101,  # crt.sh repeats a certificate once per matching name
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "common_name": "example.com",
        "name_value": "example.com\nwww.example.com",
        "not_before": "2026-10-20T00:00:00",
        "not_after": "2027-01-18T23:59:59",
    },
    {
        "id": 102,
        "issuer_name": "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1",
        "common_name": "hostmaster@example.com",
        "name_value": "api.example.com",
        "not_before": "2026-01-01 00:00:00",
        "not_after": None,
    },
    "junk",
]

CERTSPOTTER_ROWS = [
    {
        "id": "5001",
        "dns_names": ["vpn.example.com", "vpn.example.com"],
        "not_before": "2026-09-10T00:00:00Z",
        "not_after": "2026-12-09T00:00:00Z",
        "issuer": {"friendly_name": "Let's Encrypt", "name": "C=US, O=Let's Encrypt, CN=R10"},
    },
    {"id": "5002", "dns_names": ["*.preview.example.com"], "not_before": None, "not_after": None, "issuer": None},
]


def test_parse_time():
    assert ct.parse_time("2027-01-18T23:59:59") == datetime(2027, 1, 18, 23, 59, 59, tzinfo=UTC)
    assert ct.parse_time("2026-12-09T00:00:00Z") == datetime(2026, 12, 9, tzinfo=UTC)
    assert ct.parse_time("2026-01-01 00:00:00").year == 2026
    assert ct.parse_time("garbage") is None
    assert ct.parse_time(None) is None


def test_parse_crtsh():
    records = ct.parse_crtsh(CRTSH_ROWS)
    assert len(records) == 2
    first, second = records
    assert first.names == ("example.com", "www.example.com")
    assert first.issuer == "Let's Encrypt R11" and first.source == "crt.sh"
    assert first.ref == "https://crt.sh/?id=101"
    assert set(second.names) == {"api.example.com", "hostmaster@example.com"}
    assert second.not_after is None and second.issuer == "DigiCert Inc DigiCert Global G2 TLS RSA SHA256 2020 CA1"


def test_parse_crtsh_rejects_non_lists():
    with pytest.raises(ct.SourceError):
        ct.parse_crtsh({"error": "x"})


def test_short_issuer():
    assert ct._short_issuer("C=US, O=Example CA") == "Example CA"
    assert ct._short_issuer("CN=Only CN") == "Only CN"
    assert ct._short_issuer("C=US, O=Let's Encrypt, CN=Let's Encrypt") == "Let's Encrypt"
    assert ct._short_issuer("weird") == "weird"


def test_parse_certspotter():
    records = ct.parse_certspotter(CERTSPOTTER_ROWS)
    assert records[0].names == ("vpn.example.com",) and records[0].issuer == "Let's Encrypt"
    assert records[0].not_after == datetime(2026, 12, 9, tzinfo=UTC)
    assert records[1].names == ("*.preview.example.com",) and records[1].issuer == ""
    with pytest.raises(ct.SourceError):
        ct.parse_certspotter("nope")


def test_load_file_crtsh(tmp_path):
    path = tmp_path / "ct.json"
    path.write_text(json.dumps(CRTSH_ROWS[:3]), encoding="utf-8")
    records = ct.load_file(path)
    assert len(records) == 2 and all(r.source == "file:ct.json" for r in records)


def test_load_file_certspotter_wrapped(tmp_path):
    path = tmp_path / "cs.json"
    path.write_text(json.dumps({"issuances": CERTSPOTTER_ROWS}), encoding="utf-8")
    assert ct.load_file(path)[0].names == ("vpn.example.com",)


def test_load_file_name_list(tmp_path):
    path = tmp_path / "subs.txt"
    path.write_text(
        "﻿# from another tool\nwww.example.com\napi.example.com 192.0.2.1\nmail.example.com,MX\n\n", encoding="utf-8"
    )
    (record,) = ct.load_file(path)
    assert record.names == ("www.example.com", "api.example.com", "mail.example.com")
    assert record.not_after is None


def test_load_file_empty_and_invalid(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing\n", encoding="utf-8")
    assert ct.load_file(empty) == []
    bad = tmp_path / "bad.json"
    bad.write_text("[{]", encoding="utf-8")
    with pytest.raises(ct.SourceError, match="invalid JSON"):
        ct.load_file(bad)


def _fast():
    return ct.HttpOptions(timeout=5, retries=2, backoff=0, sleep=lambda s: None)


def test_crtsh_source(http_mock):
    http_mock.route("/", (200, CRTSH_ROWS[:1]))
    records = ct.CrtSh(http_mock.base + "/").fetch("example.com", _fast())
    assert len(records) == 2  # one per query: %.example.com and example.com
    queries = [q["q"][0] for _, q, _ in http_mock.requests]
    assert queries == ["%.example.com", "example.com"]
    assert all(q["output"] == ["json"] for _, q, _ in http_mock.requests)
    assert http_mock.requests[0][2]["User-Agent"].startswith("surfacemap/")


def test_retries_server_errors_then_succeeds(http_mock):
    slept = []
    options = ct.HttpOptions(timeout=5, retries=3, backoff=1, sleep=slept.append)
    http_mock.route("/", (502, "bad gateway"), (429, "slow down", {"Retry-After": "7"}), (200, []))
    assert ct.http_get_json(http_mock.base + "/", options) == []
    assert slept == [1, 7, 2]  # backoff, Retry-After, backoff


def test_gives_up_after_retries(http_mock):
    http_mock.route("/", (503, "down"))
    with pytest.raises(ct.SourceError, match=r"failed after 3 attempts \(HTTP 503\)"):
        ct.http_get_json(http_mock.base + "/", _fast())


def test_client_errors_are_not_retried(http_mock):
    http_mock.route("/", (404, "nope"))
    with pytest.raises(ct.SourceError, match="HTTP 404"):
        ct.http_get_json(http_mock.base + "/", _fast())
    assert len(http_mock.requests) == 1


def test_non_json_body(http_mock):
    http_mock.route("/", (200, "<html>busy</html>"))
    with pytest.raises(ct.SourceError, match="isn't JSON"):
        ct.http_get_json(http_mock.base + "/", _fast())


def test_connection_failure():
    with pytest.raises(ct.SourceError, match="failed after"):
        ct.http_get_json("http://127.0.0.1:9/", _fast())


def test_certspotter_paginates_and_sends_key(http_mock):
    pages = {None: CERTSPOTTER_ROWS[:1], "5001": CERTSPOTTER_ROWS[1:], "5002": []}
    http_mock.route("/v1/issuances", (200, lambda q: pages[q.get("after", [None])[0]]))
    source = ct.CertSpotter(http_mock.base + "/v1/issuances", api_key="k123")
    records = source.fetch("example.com", _fast())
    assert [r.ref for r in records] == ["5001", "5002"]
    path, query, headers = http_mock.requests[0]
    assert query["domain"] == ["example.com"] and query["include_subdomains"] == ["true"]
    assert query["expand"] == ["dns_names", "issuer"]
    assert headers["Authorization"] == "Bearer k123"
    assert len(http_mock.requests) == 3


def test_certspotter_key_from_environment(monkeypatch):
    monkeypatch.setenv("CERTSPOTTER_API_KEY", "envkey")
    assert ct.CertSpotter().api_key == "envkey"
    monkeypatch.delenv("CERTSPOTTER_API_KEY")
    assert ct.CertSpotter().api_key is None
