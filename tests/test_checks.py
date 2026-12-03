"""Every check gets cases that must fire and cases that must stay quiet."""

from datetime import UTC, datetime, timedelta

import pytest

from surfacemap import resolver
from surfacemap.checks import Context, all_checks, get_check, internal_addresses, name_tokens, run_checks
from surfacemap.model import CertSummary, Host, Severity
from surfacemap.resolver import Resolution

AS_OF = datetime(2026, 12, 1, tzinfo=UTC)


def host(name="x.example.com", status=resolver.LIVE, chain=(), addresses=("203.0.113.1",), expiry=None, **kw):
    h = Host(name, resolution=Resolution(status, None, list(chain), list(addresses) if status == "live" else []))
    if expiry is not None:
        h.certs = CertSummary()
        h.certs.add(AS_OF - timedelta(days=400), AS_OF + timedelta(days=expiry), "CA", wildcard=False)
    for key, value in kw.items():
        setattr(h, key, value)
    return h


def ctx(**kw):
    return Context(domain="example.com", as_of=AS_OF, **kw)


CASES = {
    "ASM-001": (
        [host(status=resolver.DANGLING, chain=["gone.azurewebsites.net"])],
        [
            host(status=resolver.DANGLING, chain=["x.example.net"]),
            host(chain=["live.azurewebsites.net"]),
            host(status=resolver.DANGLING, chain=["x.github.io"]),
        ],
    ),
    "ASM-002": (
        [
            host(status=resolver.DANGLING, chain=["www.lapsed-domain.net"]),
            host(status=resolver.DANGLING, chain=["x.herokuapp.com"]),
        ],
        [host(status=resolver.DANGLING, chain=["gone.azurewebsites.net"]), host(status=resolver.NXDOMAIN)],
    ),
    "ASM-003": (
        [host(chain=["site.github.io"]), host(status=resolver.CNAME_NO_ADDRESS, chain=["b.s3.amazonaws.com"])],
        [host(chain=["x.azurewebsites.net"]), host(chain=["x.cloudfront.net"]), host()],
    ),
    "ASM-004": ([host(status=resolver.SERVFAIL)], [host(status=resolver.TIMEOUT), host()]),
    "ASM-005": (
        [host(expiry=-31)],
        [
            host(expiry=-30),
            host(expiry=10),
            host(status=resolver.NXDOMAIN, expiry=-100),
            host(expiry=-100, wildcard_dns=True),
            host(),
        ],
    ),
    "ASM-006": (
        [host(expiry=0), host(expiry=14)],
        [host(expiry=15), host(expiry=-1), host(status=resolver.NXDOMAIN, expiry=3), host()],
    ),
    "ASM-007": (
        [
            host(addresses=["10.1.2.3"]),
            host(addresses=["203.0.113.9", "172.16.0.1"]),
            host(addresses=["fd00::1"]),
            host(addresses=["127.0.0.1"]),
            host(addresses=["100.64.1.1"]),
        ],
        [host(addresses=["192.0.2.1", "2001:db8::1"]), host(addresses=["8.8.8.8"]), host(addresses=["bogus"])],
    ),
    "ASM-008": (
        [host("staging.example.com"), host("old-dev2.eu.example.com"), host("api.uat.example.com")],
        [
            host("staging.example.com", status=resolver.NXDOMAIN),
            host("staging.example.com", wildcard_dns=True),
            host("developer.example.com"),
            host("api.example.com"),
        ],
    ),
    "ASM-009": (
        [host("jenkins.example.com"), host("vpn-eu.example.com"), host("admin.shop.example.com")],
        [host("jenkins.example.com", status=resolver.NXDOMAIN), host("administration-guide.example.com")],
    ),
    "ASM-010": (
        [host(status=resolver.NXDOMAIN, expiry=-10)],
        [host(status=resolver.NXDOMAIN), host(status=resolver.DANGLING, expiry=-10), host(expiry=-10)],
    ),
    "ASM-011": ([host("a.preview.example.com", wildcard_dns=True)], [host()]),
    "ASM-012": ([host(new=True)], [host(new=False)]),
    "ASM-013": ([host("preview.example.com")], [host("other.example.com")]),
}

CONTEXT = {
    "ASM-012": lambda: ctx(has_baseline=True),
    "ASM-013": lambda: ctx(wildcard_certs=["*.preview.example.com"]),
}


def _ids(h, context):
    return {f.rule_id for f in run_checks(h, context)}


def test_every_check_has_cases():
    assert set(CASES) == {c.id for c in all_checks()}


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_fires(rule_id):
    context = CONTEXT.get(rule_id, ctx)()
    for h in CASES[rule_id][0]:
        assert rule_id in _ids(h, context), h


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_stays_quiet(rule_id):
    context = CONTEXT.get(rule_id, ctx)()
    for h in CASES[rule_id][1]:
        assert rule_id not in _ids(h, context), h


def test_new_host_needs_a_baseline():
    assert "ASM-012" not in _ids(host(new=True), ctx())


def test_stale_days_is_configurable():
    assert "ASM-005" in _ids(host(expiry=-10), ctx(stale_days=5))


def test_skip():
    findings = run_checks(host("staging.example.com"), ctx(), skip={"ASM-008"})
    assert not findings


def test_details_are_specific():
    (f,) = run_checks(host(status=resolver.DANGLING, chain=["a.example.net", "gone.azurewebsites.net"]), ctx())
    assert f.rule_id == "ASM-001" and "gone.azurewebsites.net (Azure App Service)" in f.detail
    assert f.severity is Severity.CRITICAL and f.host == "x.example.com"
    (f,) = run_checks(host(status=resolver.DANGLING, chain=["www.lapsed-domain.net"]), ctx())
    assert "lapsed-domain.net is not registered" in f.detail


def test_registry_metadata():
    for c in all_checks():
        assert c.title and c.description and c.remediation and "  " not in c.description
    assert get_check(" asm-001 ").id == "ASM-001"
    assert get_check("NOPE") is None


def test_helpers():
    assert internal_addresses(["10.0.0.1", "192.0.2.1", "::1", "x"]) == ["10.0.0.1", "::1"]
    assert name_tokens("old-dev2.eu.example.com", "example.com") == {"old", "dev", "eu"}
    assert name_tokens("example.com", "example.com") == set()
