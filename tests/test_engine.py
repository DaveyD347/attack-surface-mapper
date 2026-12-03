from datetime import UTC, datetime

import pytest

from conftest import AS_OF, DEMO_CT
from surfacemap import ct, resolver
from surfacemap.engine import ScanError, ScanOptions, build_hosts, scan
from surfacemap.resolver import Resolver, parse_server


def demo_options(demo_resolver, **kw):
    return ScanOptions(sources=[], files=[str(DEMO_CT)], resolver=demo_resolver, as_of=AS_OF, **kw)


@pytest.fixture
def demo(demo_resolver):
    return scan("example.com", demo_options(demo_resolver))


def by_name(result):
    return {h.name: h for h in result.hosts}


def rules_for(result, name):
    return sorted(f.rule_id for f in by_name(result)[name].findings)


def test_demo_inventory(demo):
    hosts = by_name(demo)
    assert len(hosts) == 21
    assert demo.certificates == 63
    assert demo.count(resolver.LIVE) == 16
    assert {h.name for h in demo.hosts if h.status == resolver.DANGLING} == {
        "old-blog.example.com",
        "promo2019.example.com",
    }
    assert {h.name for h in demo.hosts if h.status == resolver.NXDOMAIN} == {"beta.example.com", "dev-api.example.com"}
    assert hosts["lab.example.com"].status == resolver.SERVFAIL
    assert hosts["shop.example.com"].service == "Shopify"
    assert "target" in hosts["example.com"].sources


def test_demo_findings(demo):
    assert rules_for(demo, "old-blog.example.com") == ["ASM-001"]
    assert rules_for(demo, "promo2019.example.com") == ["ASM-002"]
    assert rules_for(demo, "staging.example.com") == ["ASM-005", "ASM-008"]
    assert rules_for(demo, "legacy-portal.example.com") == ["ASM-005", "ASM-008"]
    assert rules_for(demo, "jenkins.example.com") == ["ASM-007", "ASM-009"]
    assert rules_for(demo, "vpn.example.com") == ["ASM-006", "ASM-009"]
    assert rules_for(demo, "docs.example.com") == ["ASM-003"]
    assert rules_for(demo, "assets.example.com") == ["ASM-003"]
    assert rules_for(demo, "pr-1388.preview.example.com") == ["ASM-011"]
    assert rules_for(demo, "preview.example.com") == ["ASM-013"]
    assert rules_for(demo, "example.com") == []
    assert [f.severity.value for f in demo.findings][:2] == ["critical", "high"]


def test_wildcard_detection(demo):
    assert demo.wildcard_zones == {"preview.example.com": ["203.0.113.70"]}
    assert demo.wildcard_certs == ["*.preview.example.com"]
    hosts = by_name(demo)
    assert hosts["pr-1388.preview.example.com"].wildcard_dns
    assert not hosts["preview.example.com"].wildcard_dns
    # the wildcard certificate keeps pr-1388 from looking stale even though its own cert expired
    assert hosts["pr-1388.preview.example.com"].certs.latest_expiry.year == 2027


def test_ct_noise_is_cleaned_and_related_names_kept(demo):
    hosts = by_name(demo)
    assert "hostmaster@example.com" not in hosts
    assert hosts["api.example.com"].certs.count == 6  # 5 renewals plus the upper-cased, trailing-dot one
    assert demo.related_names == ["example.net", "www.example.net", "example.org"]


def test_exclude(demo_resolver):
    result = scan("example.com", demo_options(demo_resolver, exclude=["*.preview.example.com", "lab.example.com"]))
    names = set(by_name(result))
    assert "preview.example.com" not in names and "pr-1388.preview.example.com" not in names
    assert "lab.example.com" not in names
    assert result.wildcard_certs == []


def test_baseline(demo_resolver):
    baseline = {"hosts": [{"name": "example.com"}, {"name": "www.example.com"}, {"name": "gone.example.com"}]}
    result = scan("example.com", demo_options(demo_resolver, baseline=baseline, baseline_name="old.json"))
    hosts = by_name(result)
    assert not hosts["www.example.com"].new and hosts["api.example.com"].new
    assert "ASM-012" in rules_for(result, "api.example.com")
    assert "ASM-012" not in rules_for(result, "www.example.com")
    assert result.removed == ["gone.example.com"] and result.baseline == "old.json"


def test_no_dns():
    result = scan("example.com", ScanOptions(sources=[], files=[str(DEMO_CT)], resolve=False, as_of=AS_OF))
    assert {h.status for h in result.hosts} == {resolver.NOT_RESOLVED}
    assert result.resolvers == [] and result.dns_queries == 0
    assert {f.rule_id for f in result.findings} == {"ASM-013"}


def test_skip_checks(demo_resolver):
    result = scan("example.com", demo_options(demo_resolver, skip_checks={"ASM-008", "ASM-009"}))
    assert not {"ASM-008", "ASM-009"} & {f.rule_id for f in result.findings}


def test_domain_is_normalised(demo_resolver):
    assert scan("https://EXAMPLE.com/", demo_options(demo_resolver)).domain == "example.com"
    with pytest.raises(ValueError):
        scan("not a domain", demo_options(demo_resolver))


class FakeSource:
    def __init__(self, name, records=None, error=None):
        self.name, self.records, self.error = name, records or [], error

    def fetch(self, domain, options):
        if self.error:
            raise ct.SourceError(self.error)
        return self.records


def test_sources_and_partial_failure(demo_resolver):
    record = ct.CertRecord(("api.example.com",), datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
    messages = []
    options = ScanOptions(
        sources=["crtsh", "certspotter"],
        source_overrides={"crtsh": FakeSource("crt.sh", [record]), "certspotter": FakeSource("certspotter", error="x")},
        resolver=demo_resolver,
        as_of=AS_OF,
        progress=messages.append,
    )
    result = scan("example.com", options)
    assert result.sources == ["crt.sh"] and result.source_errors == {"certspotter": "x"}
    assert set(by_name(result)) == {"example.com", "api.example.com"}
    assert any("certspotter failed" in m for m in messages)


def test_all_sources_failing_raises():
    options = ScanOptions(sources=["crtsh"], source_overrides={"crtsh": FakeSource("crt.sh", error="HTTP 502")})
    with pytest.raises(ScanError, match="HTTP 502"):
        scan("example.com", options)


def test_build_hosts_wildcard_only_names():
    nb, na = datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC)
    records = [ct.CertRecord(("*.example.com",), nb, na), ct.CertRecord(("www.example.com",), None, None, "", "file")]
    hosts, wildcard_certs, related = build_hosts("example.com", records, [])
    assert wildcard_certs == ["*.example.com"] and related == []
    www = hosts["www.example.com"]
    assert www.certs.count == 1 and www.certs.wildcard_only and www.certs.latest_expiry == na
    assert hosts["example.com"].certs.count == 0


def test_empty_dns_answers_do_not_crash(dns_server):
    server = dns_server({})
    res = Resolver([parse_server(server.address)], timeout=1, retries=0)
    result = scan("example.com", ScanOptions(sources=[], files=[str(DEMO_CT)], resolver=res, as_of=AS_OF))
    assert all(h.status == resolver.NXDOMAIN for h in result.hosts)
    assert result.wildcard_zones == {}
