"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import __version__, ct, resolver
from .checks import all_checks, get_check
from .engine import ScanError, ScanOptions, scan
from .model import Severity
from .report import RENDERERS, export_targets, render_text, to_dict

EXIT_OK, EXIT_FAILED, EXIT_ERROR = 0, 1, 2
_SUBCOMMANDS = {"scan", "export", "rules", "explain"}


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _date(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a date such as 2026-12-01") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _positive(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="surfacemap",
        description="Map a domain's subdomains and attack surface passively, from Certificate Transparency and DNS.",
    )
    parser.add_argument("--version", action="version", version=f"surfacemap {__version__}")
    sub = parser.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="map a domain (default command)")
    s.add_argument("domain", help="the domain to map, e.g. example.com")
    src = s.add_argument_group("discovery")
    src.add_argument(
        "--source",
        action="append",
        choices=sorted(ct.SOURCES),
        help="CT search service to query (repeatable; default: all of them)",
    )
    src.add_argument("--no-ct", action="store_true", help="don't query CT services; use only --input files")
    src.add_argument(
        "-i",
        "--input",
        action="append",
        default=[],
        metavar="FILE",
        help="saved crt.sh or Cert Spotter JSON, or a list of names (one per line) from another tool",
    )
    src.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help="skip names, e.g. '*.cdn.example.com'"
    )
    src.add_argument("--ct-timeout", type=float, default=60.0, help="seconds per CT request (default: 60)")
    dns = s.add_argument_group("DNS")
    dns.add_argument("--no-dns", action="store_true", help="list names from CT only; don't resolve them")
    dns.add_argument(
        "--resolver",
        action="append",
        metavar="IP[:PORT]",
        help="recursive resolver to ask (repeatable; default: the system's, else 1.1.1.1 and 8.8.8.8)",
    )
    dns.add_argument("--doh", metavar="URL", help="use DNS-over-HTTPS, e.g. https://cloudflare-dns.com/dns-query")
    dns.add_argument("--timeout", type=float, default=3.0, help="seconds per DNS query (default: 3)")
    dns.add_argument("--concurrency", type=_positive, default=20, help="parallel lookups (default: 20)")
    chk = s.add_argument_group("checks")
    chk.add_argument("--stale-days", type=int, default=30, help="ASM-005 fires this long after the last cert expired")
    chk.add_argument("--expiry-days", type=int, default=14, help="ASM-006 fires this close to expiry")
    chk.add_argument("--skip", action="append", default=[], metavar="RULE", help="skip checks, e.g. --skip ASM-008")
    chk.add_argument("--baseline", metavar="JSON", help="earlier JSON report: flag new hosts and list removed ones")
    chk.add_argument("--as-of", type=_date, metavar="DATE", help="evaluate certificate dates as of DATE")
    out = s.add_argument_group("output")
    out.add_argument("-f", "--format", choices=["text", "json", "markdown", "csv"], default="text")
    out.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")
    out.add_argument("--json-file", metavar="FILE", help="also save the JSON report (use it as the next --baseline)")
    out.add_argument("--export-urls", metavar="FILE", help="write https:// URLs of live hosts, for headergrade --input")
    out.add_argument("--fail-on", type=_severity, metavar="SEVERITY", help="exit 1 if a finding is this severe")
    out.add_argument("-v", "--verbose", action="store_true", help="add what to do about each kind of finding")
    out.add_argument("-q", "--quiet", action="store_true", help="no progress messages on stderr")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")

    e = sub.add_parser("export", help="turn a saved JSON report into a target list for other tools")
    e.add_argument("report", help="JSON report from `surfacemap scan --format json` or --json-file")
    e.add_argument("--format", choices=["urls", "names"], default="urls", dest="export_format")
    e.add_argument("--include-wildcard", action="store_true", help="include hosts answered by wildcard DNS")
    e.add_argument("-o", "--output", metavar="FILE")

    r = sub.add_parser("rules", help="list the checks")
    r.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    x = sub.add_parser("explain", help="describe one check")
    x.add_argument("rule_id")
    return parser


def _write(text: str, path: str | None) -> None:
    if path and path != "-":
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or os.environ.get("NO_COLOR") or args.output:
        return False
    return sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))


def cmd_scan(args: argparse.Namespace) -> int:
    baseline = None
    if args.baseline:
        try:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"surfacemap: can't read baseline {args.baseline}: {exc}", file=sys.stderr)
            return EXIT_ERROR
    try:
        servers = [resolver.parse_server(v) for v in args.resolver] if args.resolver else None
    except ValueError:
        print("surfacemap: --resolver expects IP or IP:PORT", file=sys.stderr)
        return EXIT_ERROR
    if args.no_ct and not args.input:
        print("surfacemap: --no-ct needs at least one --input file", file=sys.stderr)
        return EXIT_ERROR

    def progress(message: str) -> None:
        print(f"[surfacemap] {message}", file=sys.stderr)

    options = ScanOptions(
        sources=[] if args.no_ct else (args.source or list(ct.SOURCES)),
        files=args.input,
        resolve=not args.no_dns,
        resolver=None if args.no_dns else resolver.Resolver(servers, doh_url=args.doh, timeout=args.timeout),
        concurrency=args.concurrency,
        exclude=args.exclude,
        stale_days=args.stale_days,
        expiry_days=args.expiry_days,
        skip_checks={v.strip().upper() for item in args.skip for v in item.split(",") if v.strip()},
        baseline=baseline,
        baseline_name=Path(args.baseline).name if args.baseline else None,
        as_of=args.as_of,
        http=ct.HttpOptions(timeout=args.ct_timeout),
        progress=None if args.quiet else progress,
    )
    try:
        result = scan(args.domain, options)
    except ValueError as exc:
        print(f"surfacemap: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (ScanError, ct.SourceError, OSError) as exc:
        print(f"surfacemap: no names to map: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.format == "text":
        report = render_text(result, color=_use_color(args), verbose=args.verbose)
    else:
        report = RENDERERS[args.format](result)
    _write(report, args.output)
    if args.json_file:
        Path(args.json_file).write_text(json.dumps(to_dict(result), indent=2) + "\n", encoding="utf-8")
    if args.export_urls:
        Path(args.export_urls).write_text(export_targets(to_dict(result)), encoding="utf-8")
    if args.fail_on and any(f.severity.rank >= args.fail_on.rank for f in result.findings):
        return EXIT_FAILED
    return EXIT_OK


def cmd_export(args: argparse.Namespace) -> int:
    try:
        data = json.loads(Path(args.report).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"surfacemap: can't read {args.report}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not isinstance(data, dict) or data.get("tool") != "surfacemap":
        print(f"surfacemap: {args.report} is not a surfacemap JSON report", file=sys.stderr)
        return EXIT_ERROR
    _write(export_targets(data, fmt=args.export_format, include_wildcard=args.include_wildcard), args.output)
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    checks = all_checks()
    if args.format == "json":
        rows = [
            {
                "id": c.id,
                "severity": c.severity.value,
                "title": c.title,
                "description": c.description,
                "fix": c.remediation,
            }
            for c in checks
        ]
        _write(json.dumps(rows, indent=2) + "\n", None)
    elif args.format == "markdown":
        lines = ["| ID | Severity | Check |", "|---|---|---|"]
        lines += [f"| {c.id} | {c.severity.value} | {c.title} |" for c in checks]
        _write("\n".join(lines) + "\n", None)
    else:
        _write("".join(f"{c.id}  {c.severity.value:<8}  {c.title}\n" for c in checks), None)
    return EXIT_OK


def cmd_explain(args: argparse.Namespace) -> int:
    c = get_check(args.rule_id)
    if not c:
        print(f"surfacemap: no check {args.rule_id!r}; see `surfacemap rules`", file=sys.stderr)
        return EXIT_ERROR
    _write(f"{c.id}  {c.title}\nSeverity: {c.severity.value}\n\n{c.description}\n\nFix: {c.remediation}\n", None)
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in _SUBCOMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "scan")
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_ERROR
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    return {"scan": cmd_scan, "export": cmd_export, "rules": cmd_rules, "explain": cmd_explain}[args.command](args)
