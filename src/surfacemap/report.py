"""Report renderers: coloured text, JSON, Markdown, CSV, and URL lists for other tools."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime

from . import __version__, resolver
from .checks import internal_addresses
from .model import Host, ScanResult, Severity

SCHEMA_VERSION = 1


def _date(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d") if value else ""


def _answer(host: Host) -> str:
    r = host.resolution
    parts = []
    if r.cname_chain:
        parts.append("-> " + r.cname_chain[0])
    if r.addresses:
        parts.append(", ".join(r.addresses[:2]) + (f" +{len(r.addresses) - 2}" if len(r.addresses) > 2 else ""))
    return " ".join(parts)


def _cert_cell(host: Host) -> str:
    c = host.certs
    if not c.count:
        return ""
    via = " (wildcard)" if c.wildcard_only else ""
    return f"{_date(c.latest_expiry)}{via}"


def summary(result: ScanResult) -> dict:
    severities = Counter(f.severity.value for f in result.findings)
    return {
        "names": len(result.hosts),
        "live": result.count(resolver.LIVE),
        "dangling": result.count(resolver.DANGLING),
        "retired": result.count(resolver.NXDOMAIN),
        "servfail": result.count(resolver.SERVFAIL),
        "other": sum(
            1
            for h in result.hosts
            if h.status not in (resolver.LIVE, resolver.DANGLING, resolver.NXDOMAIN, resolver.SERVFAIL)
        ),
        "wildcard_zones": len(result.wildcard_zones),
        "new": sum(1 for h in result.hosts if h.new) if result.baseline else 0,
        "removed": len(result.removed),
        "findings": {s.value: severities.get(s.value, 0) for s in Severity},
    }


# ---------------------------------------------------------------- JSON


def to_dict(result: ScanResult) -> dict:
    return {
        "tool": "surfacemap",
        "version": __version__,
        "schema": SCHEMA_VERSION,
        "domain": result.domain,
        "generated_at": result.generated_at.isoformat(timespec="seconds"),
        "as_of": result.as_of.isoformat(timespec="seconds"),
        "summary": summary(result),
        "sources": result.sources,
        "source_errors": result.source_errors,
        "certificates": result.certificates,
        "resolvers": result.resolvers,
        "dns_queries": result.dns_queries,
        "wildcard_zones": result.wildcard_zones,
        "wildcard_certificates": result.wildcard_certs,
        "related_names": result.related_names,
        "baseline": result.baseline,
        "removed_since_baseline": result.removed,
        "hosts": [
            {
                "name": h.name,
                **h.resolution.to_dict(),
                "service": h.service,
                "wildcard_dns": h.wildcard_dns,
                "new": h.new,
                "sources": sorted(h.sources),
                "certificates": {
                    "count": h.certs.count,
                    "first_seen": _date(h.certs.first_seen) or None,
                    "latest_expiry": _date(h.certs.latest_expiry) or None,
                    "issuers": sorted(h.certs.issuers),
                    "wildcard_only": h.certs.wildcard_only if h.certs.count else False,
                },
                "findings": [f.to_dict() for f in h.findings],
            }
            for h in result.hosts
        ],
    }


def render_json(result: ScanResult) -> str:
    return json.dumps(to_dict(result), indent=2) + "\n"


# ---------------------------------------------------------------- CSV


def render_csv(result: ScanResult) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(
        [
            "name",
            "status",
            "addresses",
            "cname_target",
            "service",
            "wildcard_dns",
            "certificates",
            "first_seen",
            "latest_expiry",
            "issuers",
            "max_severity",
            "rules",
            "new",
        ]
    )
    for h in result.hosts:
        sev = h.max_severity
        writer.writerow(
            [
                h.name,
                h.status,
                " ".join(h.resolution.addresses),
                h.resolution.cname_target or "",
                h.service or "",
                "yes" if h.wildcard_dns else "",
                h.certs.count,
                _date(h.certs.first_seen),
                _date(h.certs.latest_expiry),
                "; ".join(sorted(h.certs.issuers)),
                sev.value if sev else "",
                " ".join(sorted({f.rule_id for f in h.findings})),
                "yes" if h.new else "",
            ]
        )
    return out.getvalue()


# ---------------------------------------------------------------- export for other tools


def export_targets(report: dict, *, fmt: str = "urls", include_wildcard: bool = False) -> str:
    """Live, publicly routed hosts from a JSON report, one per line.

    ``urls`` gives ``https://host/`` lines that ``headergrade --input`` reads
    (https://github.com/DaveyD347/security-header-grader); ``names`` gives bare host names.
    """
    lines = []
    for h in report.get("hosts", []):
        if h.get("status") != resolver.LIVE:
            continue
        if h.get("wildcard_dns") and not include_wildcard:
            continue
        addresses = h.get("addresses") or []
        if addresses and len(internal_addresses(addresses)) == len(addresses):
            continue  # only reachable from inside
        lines.append(f"https://{h['name']}/" if fmt == "urls" else h["name"])
    header = f"# {len(lines)} live host(s) for {report.get('domain', '?')} from surfacemap, {report.get('as_of', '')}"
    return "\n".join([header, *lines]) + "\n"


# ---------------------------------------------------------------- Markdown


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


SEVERITY_ICON = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}


def render_markdown(result: ScanResult, *, max_hosts: int = 500) -> str:
    s = summary(result)
    lines = [
        f"# Attack surface: `{result.domain}`",
        "",
        f"Mapped {_date(result.as_of)} by surfacemap {__version__} from "
        f"{result.certificates} CT entries ({', '.join(result.sources) or 'no sources'}).",
        "",
        "| Names | Live | Dangling | Retired | SERVFAIL | Wildcard zones |"
        + (" New | Removed |" if result.baseline else ""),
        "|---:|---:|---:|---:|---:|---:|" + ("---:|---:|" if result.baseline else ""),
        f"| {s['names']} | {s['live']} | {s['dangling']} | {s['retired']} | {s['servfail']} | {s['wildcard_zones']} |"
        + (f" {s['new']} | {s['removed']} |" if result.baseline else ""),
        "",
    ]
    for name, err in result.source_errors.items():
        lines += [f"> **Warning:** {name} failed: {_md(err)}", ""]
    findings = result.findings
    counts = ", ".join(f"{n} {sev}" for sev, n in s["findings"].items() if n)
    lines += [f"## Findings ({len(findings)}{': ' + counts if counts else ''})", ""]
    if findings:
        lines += ["| Severity | Rule | Host | Finding |", "|---|---|---|---|"]
        for f in findings:
            lines.append(
                f"| {SEVERITY_ICON[f.severity]} {f.severity.value} | {f.rule_id} | `{f.host}` | "
                f"**{_md(f.title)}**<br>{_md(f.detail)} |"
            )
    else:
        lines.append("No findings.")
    lines += [
        "",
        "## Hosts",
        "",
        "| Host | Status | Points to | Service | Newest cert expiry |",
        "|---|---|---|---|---|",
    ]
    for h in result.hosts[:max_hosts]:
        flags = (" *(wildcard DNS)*" if h.wildcard_dns else "") + (" **new**" if h.new else "")
        lines.append(
            f"| `{h.name}`{flags} | {h.status} | {_md(_answer(h)) or ''} | {h.service or ''} | {_cert_cell(h)} |"
        )
    if len(result.hosts) > max_hosts:
        lines.append(f"\n_{len(result.hosts) - max_hosts} more host(s) in the JSON report._")
    if result.wildcard_zones:
        lines += ["", "## Wildcard DNS", ""]
        lines += [f"- `*.{z}` answers {', '.join(f'`{a}`' for a in v)}" for z, v in result.wildcard_zones.items()]
    if result.removed:
        lines += ["", "## Gone since the baseline", ""] + [f"- `{n}`" for n in result.removed]
    if result.related_names:
        shown = ", ".join(f"`{n}`" for n in result.related_names[:30])
        more = f" and {len(result.related_names) - 30} more" if len(result.related_names) > 30 else ""
        lines += ["", "## Other names on the same certificates", "", shown + more]
    lines += [
        "",
        "---",
        "Passive mapping only: Certificate Transparency search plus DNS lookups through a recursive resolver. "
        "No traffic was sent to the hosts themselves.",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- text


class _Style:
    COLORS = {
        Severity.CRITICAL: "1;37;41",
        Severity.HIGH: "1;31",
        Severity.MEDIUM: "1;33",
        Severity.LOW: "36",
        Severity.INFO: "2",
    }
    STATUS = {
        resolver.LIVE: "32",
        resolver.DANGLING: "1;31",
        resolver.SERVFAIL: "33",
        resolver.NXDOMAIN: "2",
    }

    def __init__(self, color: bool) -> None:
        self.color = color

    def __call__(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color and code else text

    def sev(self, severity: Severity, text: str) -> str:
        return self(self.COLORS[severity], text)


def render_text(result: ScanResult, *, color: bool = False, verbose: bool = False, max_hosts: int = 200) -> str:
    st = _Style(color)
    s = summary(result)
    out = [
        st("1", f"surfacemap {__version__}  {result.domain}") + st("2", f"  as of {_date(result.as_of)}"),
        st("2", f"CT: {result.certificates} entries from {', '.join(result.sources) or 'no sources'}")
        + (
            st("2", f"   DNS: {result.dns_queries} queries via {', '.join(result.resolvers)}")
            if result.resolvers
            else ""
        ),
    ]
    for name, err in result.source_errors.items():
        out.append(st("33", f"warning: {name} failed: {err}"))
    stats = [
        (s["names"], "names", "1"),
        (s["live"], "live", "32"),
        (s["dangling"], "dangling", "1;31" if s["dangling"] else "2"),
        (s["retired"], "retired", "2"),
        (s["servfail"], "servfail", "33" if s["servfail"] else "2"),
        (s["wildcard_zones"], "wildcard zone" + ("" if s["wildcard_zones"] == 1 else "s"), "2"),
    ]
    if result.baseline:
        stats += [(s["new"], "new", "1;36" if s["new"] else "2"), (s["removed"], "removed", "2")]
    out += ["", "  " + "   ".join(st(code, f"{n} {label}") for n, label, code in stats), ""]

    findings = result.findings
    out.append(st("1", f"FINDINGS ({len(findings)})"))
    if not findings:
        out.append("  none")
    for f in findings:
        out.append(f"  {st.sev(f.severity, f'{f.severity.value.upper():<8}')}  {f.rule_id}  {st('1', f.host)}")
        out.append(f"  {'':8}  {f.title}")
        out.append(st("2", f"  {'':8}  {f.detail}"))
    if verbose and findings:
        from .checks import get_check

        out += ["", st("1", "WHAT TO DO")]
        for rule_id in sorted({f.rule_id for f in findings}):
            c = get_check(rule_id)
            if c:
                out += [f"  {rule_id}  {c.title}", st("2", f"           {c.remediation}")]

    out += ["", st("1", "HOSTS")]
    width = min(max((len(h.name) for h in result.hosts), default=10) + 2, 44)
    out.append(st("2", f"  {'NAME':<{width}}{'STATUS':<18}{'POINTS TO':<46}CERT EXPIRY"))
    for h in result.hosts[:max_hosts]:
        sev = h.max_severity
        marker_color = "1;31" if sev is Severity.CRITICAL else _Style.COLORS.get(sev, "") if sev else ""
        marker = st(marker_color, "●") if sev and sev.rank >= Severity.LOW.rank else " "
        name = h.name if len(h.name) < width else h.name[: width - 2] + "…"
        status = h.status + (" (wildcard)" if h.wildcard_dns else "") + (" new" if h.new else "")
        answer = _answer(h)
        answer = answer if len(answer) <= 44 else answer[:43] + "…"
        out.append(
            f"{marker} {name:<{width}}{st(_Style.STATUS.get(h.status, ''), f'{status:<18}')}{answer:<46}{_cert_cell(h)}"
        )
    if len(result.hosts) > max_hosts:
        out.append(st("2", f"  … {len(result.hosts) - max_hosts} more (see --format json or csv)"))
    if result.removed:
        out += ["", st("1", f"GONE SINCE BASELINE ({len(result.removed)})")] + [f"  {n}" for n in result.removed]
    if result.related_names:
        shown = ", ".join(result.related_names[:8]) + (" …" if len(result.related_names) > 8 else "")
        out += ["", st("2", f"Other names on the same certificates ({len(result.related_names)}): {shown}")]
    return "\n".join(out) + "\n"


RENDERERS = {"json": render_json, "markdown": render_markdown, "csv": render_csv}
