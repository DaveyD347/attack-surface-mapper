"""Put it together: collect names from CT, resolve them, run the checks."""

from __future__ import annotations

import secrets
import string
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime

from . import ct, fingerprints, names, resolver
from .checks import Context, run_checks
from .model import CertSummary, Host, ScanResult

MAX_RELATED = 200


class ScanError(Exception):
    """Nothing to map: every source failed and no files were given."""


@dataclass
class ScanOptions:
    sources: list[str] = field(default_factory=lambda: ["crtsh", "certspotter"])
    files: list[str] = field(default_factory=list)
    resolve: bool = True
    resolver: resolver.Resolver | None = None
    concurrency: int = 20
    exclude: list[str] = field(default_factory=list)
    stale_days: int = 30
    expiry_days: int = 14
    skip_checks: set[str] = field(default_factory=set)
    baseline: dict | None = None
    baseline_name: str | None = None
    as_of: datetime | None = None
    http: ct.HttpOptions = field(default_factory=ct.HttpOptions)
    source_overrides: dict[str, object] = field(default_factory=dict)  # tests point sources at local servers
    progress: Callable[[str], None] | None = None


def _say(options: ScanOptions, message: str) -> None:
    if options.progress:
        options.progress(message)


def collect(domain: str, options: ScanOptions) -> tuple[list[ct.CertRecord], list[str], dict[str, str]]:
    records: list[ct.CertRecord] = []
    used: list[str] = []
    errors: dict[str, str] = {}
    for key in options.sources:
        source = options.source_overrides.get(key) or ct.SOURCES[key]()
        _say(options, f"querying {source.name} for {domain}")  # type: ignore[attr-defined]
        try:
            found = source.fetch(domain, options.http)  # type: ignore[attr-defined]
        except ct.SourceError as exc:
            errors[source.name] = str(exc)  # type: ignore[attr-defined]
            _say(options, f"  {source.name} failed: {exc}")  # type: ignore[attr-defined]
            continue
        _say(options, f"  {len(found)} certificate(s)")
        records.extend(found)
        used.append(source.name)  # type: ignore[attr-defined]
    for path in options.files:
        found = ct.load_file(path)
        records.extend(found)
        used.append(f"file:{path}")
    return records, used, errors


def build_hosts(
    domain: str, records: list[ct.CertRecord], exclude: list[str]
) -> tuple[dict[str, Host], list[str], list[str]]:
    hosts: dict[str, Host] = {domain: Host(domain, {"target"})}
    wildcard_scopes: dict[str, CertSummary] = {}
    related: set[str] = set()
    for record in records:
        for raw in record.names:
            name = names.normalize(raw)
            if not name:
                continue
            wildcard = name.startswith("*.")
            base = name[2:] if wildcard else name
            if not names.in_scope(base, domain):
                related.add(name)
                continue
            if names.matches_any(base, exclude) or (wildcard and names.matches_any(name, exclude)):
                continue
            host = hosts.setdefault(base, Host(base))
            host.sources.add(record.source)
            if wildcard:
                wildcard_scopes.setdefault(base, CertSummary()).add(
                    record.not_before, record.not_after, record.issuer, wildcard=True
                )
            else:
                host.certs.add(record.not_before, record.not_after, record.issuer, wildcard=False)
    for host in hosts.values():
        scope = wildcard_scopes.get(names.parent(host.name))
        if scope:
            host.certs.merge(scope)
    wildcard_certs = sorted((f"*.{z}" for z, s in wildcard_scopes.items() if s.count), key=names.sort_key)
    return hosts, wildcard_certs, sorted(related, key=names.sort_key)[:MAX_RELATED]


def _random_label() -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "smap-" + "".join(secrets.choice(alphabet) for _ in range(12))


def resolve_hosts(domain: str, hosts: dict[str, Host], options: ScanOptions) -> dict[str, list[str]]:
    """Resolve every host, then mark the ones a wildcard record is answering for."""
    res = options.resolver or resolver.Resolver()
    options.resolver = res
    zones = sorted({names.parent(h) for h in hosts if h != domain and names.in_scope(names.parent(h), domain)})
    probes = {zone: [f"{_random_label()}.{zone}", f"{_random_label()}.{zone}"] for zone in zones}
    lookups = list(hosts) + [p for pair in probes.values() for p in pair]
    _say(options, f"resolving {len(hosts)} name(s) and {len(zones) * 2} wildcard probe(s)")
    with ThreadPoolExecutor(max_workers=max(1, options.concurrency)) as pool:
        answers = dict(zip(lookups, pool.map(res.resolve, lookups), strict=True))
    wildcard_zones: dict[str, list[str]] = {}
    for zone, pair in probes.items():
        first, second = answers[pair[0]], answers[pair[1]]
        if first.status == resolver.LIVE and second.status == resolver.LIVE:
            answer = set(first.addresses) | set(second.addresses)
            if first.cname_target:
                answer.add(first.cname_target)
            wildcard_zones[zone] = sorted(answer)
    for name, host in hosts.items():
        host.resolution = answers[name]
        service = fingerprints.identify_chain(host.resolution.cname_chain)
        host.service = service.name if service else None
        wild = wildcard_zones.get(names.parent(name))
        if wild and host.status == resolver.LIVE:
            mine = set(host.resolution.addresses)
            if host.resolution.cname_target:
                mine.add(host.resolution.cname_target)
            host.wildcard_dns = bool(mine & set(wild))
    return wildcard_zones


def baseline_names(report: dict) -> set[str]:
    return {h["name"] for h in report.get("hosts", []) if isinstance(h, dict) and "name" in h}


def scan(domain: str, options: ScanOptions | None = None) -> ScanResult:
    options = options or ScanOptions()
    domain = names.normalize_domain(domain)
    as_of = options.as_of or datetime.now(UTC)
    records, used, errors = collect(domain, options)
    if not records and errors and not options.files:
        raise ScanError("; ".join(f"{k}: {v}" for k, v in errors.items()))
    hosts, wildcard_certs, related = build_hosts(domain, records, options.exclude)

    wildcard_zones: dict[str, list[str]] = {}
    resolvers: list[str] = []
    if options.resolve:
        wildcard_zones = resolve_hosts(domain, hosts, options)
        res = options.resolver
        assert res is not None
        resolvers = [res.doh_url] if res.doh_url else [f"{h}:{p}" for h, p in res.servers]

    removed: list[str] = []
    if options.baseline is not None:
        before = baseline_names(options.baseline)
        for host in hosts.values():
            host.new = host.name not in before
        removed = sorted(before - set(hosts), key=names.sort_key)

    ctx = Context(
        domain=domain,
        as_of=as_of,
        stale_days=options.stale_days,
        expiry_days=options.expiry_days,
        has_baseline=options.baseline is not None,
        wildcard_certs=wildcard_certs,
    )
    ordered = sorted(hosts.values(), key=lambda h: names.sort_key(h.name))
    for host in ordered:
        host.findings = run_checks(host, ctx, options.skip_checks)

    return ScanResult(
        domain=domain,
        generated_at=datetime.now(UTC),
        as_of=as_of,
        hosts=ordered,
        sources=used,
        source_errors=errors,
        resolvers=resolvers,
        wildcard_zones=wildcard_zones,
        wildcard_certs=wildcard_certs,
        related_names=related,
        certificates=sum(1 for r in records if r.not_before or r.not_after),
        dns_queries=options.resolver.queries if options.resolve and options.resolver else 0,
        baseline=options.baseline_name,
        removed=removed,
    )
