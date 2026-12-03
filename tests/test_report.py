import csv
import io
import json

import pytest

from conftest import AS_OF, DEMO_CT
from surfacemap import report
from surfacemap.engine import ScanOptions, scan


@pytest.fixture(scope="module")
def result(demo_server):
    from surfacemap.resolver import Resolver, parse_server

    res = Resolver([parse_server(demo_server.address)], timeout=2, retries=0)
    baseline = {"hosts": [{"name": "example.com"}, {"name": "www.example.com"}, {"name": "ftp.example.com"}]}
    return scan(
        "example.com",
        ScanOptions(sources=[], files=[str(DEMO_CT)], resolver=res, as_of=AS_OF, baseline=baseline, baseline_name="b"),
    )


def test_json(result):
    data = json.loads(report.render_json(result))
    assert data["tool"] == "surfacemap" and data["schema"] == 1 and data["domain"] == "example.com"
    assert data["summary"]["names"] == 21 and data["summary"]["dangling"] == 2
    assert data["summary"]["findings"]["critical"] == 1
    assert data["removed_since_baseline"] == ["ftp.example.com"]
    blog = next(h for h in data["hosts"] if h["name"] == "old-blog.example.com")
    assert blog["status"] == "dangling" and blog["cname_chain"] == ["example-blog.azurewebsites.net"]
    assert blog["findings"][0]["rule_id"] == "ASM-001" and blog["certificates"]["latest_expiry"] == "2025-08-14"
    assert blog["service"] == "Azure App Service" and blog["new"] is True


def test_csv(result):
    rows = list(csv.DictReader(io.StringIO(report.render_csv(result))))
    assert len(rows) == 21
    jenkins = next(r for r in rows if r["name"] == "jenkins.example.com")
    assert jenkins["addresses"] == "10.20.0.15" and jenkins["rules"] == "ASM-007 ASM-009 ASM-012"
    assert jenkins["max_severity"] == "low"


def test_markdown(result):
    md = report.render_markdown(result)
    assert md.startswith("# Attack surface: `example.com`")
    assert "| 🟥 critical | ASM-001 | `old-blog.example.com` |" in md
    assert "## Gone since the baseline" in md and "`ftp.example.com`" in md
    assert "`*.preview.example.com` answers `203.0.113.70`" in md
    assert "No traffic was sent to the hosts themselves." in md
    assert "| New | Removed |" in md


def test_markdown_escapes_pipes():
    assert report._md("a|b\nc") == "a\\|b c"


def test_text(result):
    text = report.render_text(result)
    assert "\033[" not in text
    assert "CRITICAL  ASM-001  old-blog.example.com" in text
    assert "GONE SINCE BASELINE (1)" in text
    assert "pr-1388.preview.example.com  live (wildcard)" in text
    assert "Other names on the same certificates (3)" in text


def test_text_colour_and_verbose(result):
    text = report.render_text(result, color=True, verbose=True)
    assert "\033[1;37;41mCRITICAL" in text
    assert "WHAT TO DO" in text and "Delete the DNS record now" in text


def test_text_truncates_long_inventories(result):
    assert "… 16 more" in report.render_text(result, max_hosts=5)


def test_export_targets(result):
    data = report.to_dict(result)
    urls = report.export_targets(data).splitlines()
    assert urls[0].startswith("# 13 live host(s) for example.com")
    assert "https://example.com/" in urls and "https://staging.example.com/" in urls
    assert "https://jenkins.example.com/" not in urls  # internal address only
    assert "https://pr-1388.preview.example.com/" not in urls  # wildcard answer
    assert "https://old-blog.example.com/" not in urls  # dangling
    with_wildcard = report.export_targets(data, include_wildcard=True)
    assert "https://pr-1388.preview.example.com/" in with_wildcard
    assert "\napi.example.com\n" in report.export_targets(data, fmt="names")
