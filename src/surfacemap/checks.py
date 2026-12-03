"""Checks that turn a mapped host into findings.

Each check is a small generator registered with ``@check``. It gets the host
and the scan context, and yields one detail string per problem it sees.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import fingerprints, resolver
from .model import Finding, Host, Severity


@dataclass
class Context:
    domain: str
    as_of: datetime
    stale_days: int = 30
    expiry_days: int = 14
    has_baseline: bool = False
    wildcard_certs: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    func: Callable[[Host, Context], Iterator[str]]


_CHECKS: dict[str, Check] = {}


def check(id: str, title: str, severity: Severity, description: str, remediation: str):
    def register(func: Callable[[Host, Context], Iterator[str]]):
        _CHECKS[id] = Check(id, title, severity, _dedent(description), _dedent(remediation), func)
        return func

    return register


def _dedent(text: str) -> str:
    return " ".join(line.strip() for line in text.strip().splitlines())


def all_checks() -> list[Check]:
    return [_CHECKS[k] for k in sorted(_CHECKS)]


def get_check(check_id: str) -> Check | None:
    return _CHECKS.get(check_id.strip().upper())


def run_checks(host: Host, ctx: Context, skip: set[str] | None = None) -> list[Finding]:
    findings = []
    for c in all_checks():
        if skip and c.id in skip:
            continue
        for detail in c.func(host, ctx):
            findings.append(Finding(c.id, c.severity, host.name, c.title, detail))
    return findings


# ---------------------------------------------------------------- helpers

NON_PRODUCTION = {
    "dev", "develop", "development", "staging", "stage", "stg", "test", "testing", "tst", "qa", "uat",
    "sandbox", "sbx", "preprod", "nonprod", "demo", "old", "legacy", "backup", "bak", "tmp", "temp",
    "beta", "alpha", "poc", "lab", "archive", "deprecated", "debug", "canary",
}  # fmt: skip

SENSITIVE = {
    "admin", "administrator", "vpn", "sso", "jenkins", "gitlab", "git", "jira", "confluence", "grafana",
    "kibana", "elastic", "elasticsearch", "prometheus", "phpmyadmin", "pma", "cpanel", "whm", "webmail",
    "rdp", "citrix", "remote", "internal", "intranet", "db", "mysql", "postgres", "mongo", "redis", "ftp",
    "sftp", "ssh", "k8s", "kube", "kubernetes", "argocd", "vault", "sonarqube", "nexus", "artifactory",
    "teamcity", "bamboo", "airflow", "jupyter", "splunk", "owa", "exchange", "adfs", "rancher", "portainer",
}  # fmt: skip

# Addresses that should never be in public DNS. Documentation ranges (192.0.2.0/24 and friends)
# are left out on purpose: ipaddress calls them private, but they don't leak anything.
_INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "0.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128", "::/128",
    )
]  # fmt: skip


def internal_addresses(addresses: list[str]) -> list[str]:
    out = []
    for value in addresses:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        if any(ip in net for net in _INTERNAL_NETS if net.version == ip.version):
            out.append(value)
    return out


def name_tokens(name: str, domain: str) -> set[str]:
    """Words in the labels below ``domain``: ``old-dev2.eu`` -> {old, dev, eu}."""
    prefix = name[: -len(domain)].rstrip(".") if name.endswith(domain) else name
    tokens = set()
    for word in re.split(r"[.\-_]", prefix):
        word = word.rstrip("0123456789")
        if word:
            tokens.add(word)
    return tokens


def _days(delta: timedelta) -> int:
    return int(delta.total_seconds() // 86400)


def _date(value: datetime) -> str:
    return value.strftime("%Y-%m-%d")


# ---------------------------------------------------------------- checks


@check(
    "ASM-001",
    "Dangling CNAME to a service with documented takeovers",
    Severity.CRITICAL,
    """The host is a CNAME to a resource on a cloud or SaaS service, and that resource no longer
    exists. On this service anyone can usually create a resource with the same name and then serve
    content, set cookies and get certificates for your host name.""",
    """Delete the DNS record now, or re-create the resource in your own account. Then look for other
    records that point at deprovisioned resources, and remove DNS records in the same change that
    removes the resource.""",
)
def dangling_takeover(host: Host, ctx: Context):
    if host.status != resolver.DANGLING:
        return
    service, hop = fingerprints.match_chain(host.resolution.cname_chain)
    if service and service.takeover == fingerprints.VULNERABLE and service.dns_detectable:
        note = f" {service.note}" if service.note else ""
        yield f"CNAME to {hop} ({service.name}), which does not exist.{note}"


@check(
    "ASM-002",
    "Dangling CNAME",
    Severity.HIGH,
    """The host is a CNAME to a name that does not exist (NXDOMAIN). If the target's domain has
    lapsed, anyone who registers it controls this host. If it is on a third-party service, the
    resource may be claimable.""",
    """Remove the record if the target was retired. Otherwise point it at the current name, and check
    that the target domain is still registered to you.""",
)
def dangling(host: Host, ctx: Context):
    if host.status != resolver.DANGLING or not host.resolution.cname_chain:
        return
    service = fingerprints.identify_chain(host.resolution.cname_chain)
    if service and service.takeover == fingerprints.VULNERABLE and service.dns_detectable:
        return  # ASM-001
    chain = host.resolution.cname_chain
    path = " -> ".join(chain)
    if service:
        yield f"CNAME {path} ends at a {service.name} name that does not exist."
    else:
        target_domain = ".".join(chain[-1].split(".")[-2:])
        yield (
            f"CNAME {path} does not exist. If {target_domain} is not registered to you, "
            "whoever registers it controls this host."
        )


@check(
    "ASM-003",
    "CNAME to a takeover-prone service that DNS can't verify",
    Severity.LOW,
    """The host points at a service where abandoned resources have been taken over, and the service
    answers DNS whether or not your resource still exists. DNS alone can't tell whether it is
    still yours.""",
    """Confirm the resource still exists in your account (for example the bucket, repository or site).
    If it doesn't, remove the DNS record.""",
)
def unverifiable_service(host: Host, ctx: Context):
    if host.status not in (resolver.LIVE, resolver.CNAME_NO_ADDRESS):
        return
    service, hop = fingerprints.match_chain(host.resolution.cname_chain)
    if service and service.takeover == fingerprints.VULNERABLE and not service.dns_detectable:
        note = f" {service.note}" if service.note else ""
        yield f"CNAME to {hop} ({service.name}).{note}"


@check(
    "ASM-004",
    "DNS lookups fail (SERVFAIL)",
    Severity.MEDIUM,
    """The resolver couldn't get an answer for the name. The usual cause is a broken delegation: an
    NS record pointing at name servers that no longer serve the zone. If those name servers are on
    a DNS provider that lets anyone create the zone, the subdomain can be taken over.""",
    """Check the NS records for this name and its parents. Remove delegations to name servers you no
    longer use, or recreate the zone on them.""",
)
def servfail(host: Host, ctx: Context):
    if host.status == resolver.SERVFAIL:
        yield "The resolver returned SERVFAIL for this name."


@check(
    "ASM-005",
    "Live host with no current certificate",
    Severity.MEDIUM,
    """The name still resolves, but the newest certificate logged for it expired a while ago and no
    wildcard certificate covers it. Either the site now serves an expired certificate or plain HTTP,
    or it was forgotten when certificate renewal moved on. Forgotten hosts are rarely patched.""",
    """Find the owner. Decommission the host and remove its DNS records, or bring it back under
    certificate automation and patching.""",
)
def stale_certificate(host: Host, ctx: Context):
    if host.status != resolver.LIVE or host.wildcard_dns or not host.certs.latest_expiry:
        return
    expired_for = ctx.as_of - host.certs.latest_expiry
    if _days(expired_for) > ctx.stale_days:
        yield (
            f"Newest certificate expired {_date(host.certs.latest_expiry)} ({_days(expired_for)} days ago), "
            f"but the name still resolves to {', '.join(host.resolution.addresses[:3])}."
        )


@check(
    "ASM-006",
    "Certificate expires soon and no renewal is logged",
    Severity.LOW,
    """The newest certificate for this live host expires soon and CT has no newer one. Renewals are
    logged as soon as they are issued, so automated renewal may be failing.""",
    """Check the host's certificate automation (ACME client, load balancer or CDN settings) and renew
    the certificate.""",
)
def expiring_soon(host: Host, ctx: Context):
    if host.status != resolver.LIVE or not host.certs.latest_expiry:
        return
    remaining = host.certs.latest_expiry - ctx.as_of
    if timedelta(0) <= remaining <= timedelta(days=ctx.expiry_days):
        yield f"Newest certificate expires {_date(host.certs.latest_expiry)} ({_days(remaining)} days left)."


@check(
    "ASM-007",
    "Internal IP address in public DNS",
    Severity.LOW,
    """Public DNS returns a private, loopback or link-local address for this name. It reveals internal
    addressing to anyone, and an internal address on a public name can help attacks such as DNS
    rebinding against internal services.""",
    """Serve internal names from internal (split-horizon) DNS only, and remove them from the public
    zone.""",
)
def internal_ip(host: Host, ctx: Context):
    found = internal_addresses(host.resolution.addresses)
    if found:
        yield f"Resolves to {', '.join(found)}."


@check(
    "ASM-008",
    "Non-production host is publicly resolvable",
    Severity.LOW,
    """The name suggests a development, test, staging or legacy system. These often run old code, debug
    settings, default credentials or copies of production data, with less monitoring.""",
    """Put non-production environments behind VPN, SSO or an IP allow-list, and decommission legacy
    hosts that are no longer needed.""",
)
def non_production(host: Host, ctx: Context):
    if host.status != resolver.LIVE or host.wildcard_dns:
        return
    words = sorted(name_tokens(host.name, ctx.domain) & NON_PRODUCTION)
    if words:
        yield f"Name contains {', '.join(repr(w) for w in words)}."


@check(
    "ASM-009",
    "Administrative or internal service is publicly resolvable",
    Severity.LOW,
    """The name suggests an admin panel, CI server, remote access gateway, database or other internal
    tool. These are high-value targets for credential stuffing and known exploits.""",
    """Check that the service needs to be reachable from the internet. If it does, require SSO with MFA
    and keep it patched; if not, restrict it to VPN or an allow-list.""",
)
def sensitive_service(host: Host, ctx: Context):
    if host.status != resolver.LIVE or host.wildcard_dns:
        return
    words = sorted(name_tokens(host.name, ctx.domain) & SENSITIVE)
    if words:
        yield f"Name contains {', '.join(repr(w) for w in words)}."


@check(
    "ASM-010",
    "Name on a certificate no longer exists in DNS",
    Severity.INFO,
    """The name appears in Certificate Transparency but no longer resolves. It's probably retired. Old
    names are worth a look: certificates and keys may still be valid and deployed elsewhere, and the
    name may be reused later by mistake.""",
    """Nothing to fix if the host was retired on purpose. Revoke any unexpired certificates for it and
    remove it from monitoring and inventories.""",
)
def retired(host: Host, ctx: Context):
    if host.status == resolver.NXDOMAIN and host.certs.count:
        when = f"; newest certificate expired {_date(host.certs.latest_expiry)}" if host.certs.latest_expiry else ""
        yield f"NXDOMAIN{when}."


@check(
    "ASM-011",
    "Answer comes from a wildcard DNS record",
    Severity.INFO,
    """A random name in the same zone resolves to the same answer, so a wildcard record is answering.
    The name may not be a separate host at all, and the wildcard sends every typo-squatted or
    forgotten name under it to the same server.""",
    """Make sure the server behind the wildcard rejects host names it doesn't serve. Replace the
    wildcard with explicit records if you can.""",
)
def wildcard_dns(host: Host, ctx: Context):
    if host.wildcard_dns:
        target = host.resolution.cname_target or ", ".join(host.resolution.addresses[:2])
        yield f"Matches the wildcard answer for *.{host.name.split('.', 1)[1]} ({target})."


@check(
    "ASM-012",
    "New host since the baseline",
    Severity.LOW,
    """The name was not in the baseline scan. New hosts are how shadow IT and test systems appear;
    review them before attackers do.""",
    """Confirm who owns the host and that it went through your normal review. Then make this scan the new
    baseline.""",
)
def new_host(host: Host, ctx: Context):
    if ctx.has_baseline and host.new:
        yield f"First seen in this scan; status {host.status}."


@check(
    "ASM-013",
    "Wildcard certificate in use",
    Severity.INFO,
    """A *. certificate covers every name one level under this host. Its private key is usually copied
    to many servers, so one compromised server can impersonate all of them, and CT stops showing
    which names are in use.""",
    """Prefer per-host certificates from automation. Where a wildcard is needed, keep its key on as few
    systems as possible (for example only the load balancer).""",
)
def wildcard_certificate(host: Host, ctx: Context):
    if f"*.{host.name}" in ctx.wildcard_certs:
        yield f"Certificates for *.{host.name} are logged in CT."
