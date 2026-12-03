# attack-surface-mapper

[![CI](https://github.com/DaveyD347/attack-surface-mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/DaveyD347/attack-surface-mapper/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

**`surfacemap`** finds the hosts an organisation forgot about. It pulls every name ever put on a certificate for a domain from **Certificate Transparency** logs, resolves each one through DNS, and flags the ones that matter: **dangling CNAMEs that can be taken over**, live hosts whose certificates lapsed long ago, internal addresses in public DNS, staging and admin systems on the internet, and what changed since last time.

It is **passive**. It talks to CT search services and to your DNS resolver, never to the hosts it maps, so it is safe to run against your own domains on a schedule.

![surfacemap output](docs/screenshot.png)

- **Two CT sources**, [crt.sh](https://crt.sh/) and [Cert Spotter](https://sslmate.com/ct_search_api/), with retries and back-off, plus saved results or name lists from other tools (`-i`)
- **Its own DNS client.** A small RFC 1035 encoder/decoder with UDP, TCP fallback for truncated answers, EDNS0 and DNS-over-HTTPS, so it can tell *NXDOMAIN after a CNAME* (dangling) from *NXDOMAIN* (retired) from *SERVFAIL* (broken delegation), which `socket.getaddrinfo` can't
- **Subdomain takeover leads** from a table of [39 cloud and SaaS services](docs/rules.md#known-services) (Azure, AWS, GitHub Pages, Heroku, Shopify, ...), which says whether takeovers are documented and whether DNS alone can show an abandoned resource
- **Wildcard-aware.** Probes each zone with random names so hosts that only resolve through `*.zone` aren't mistaken for real ones, and folds wildcard certificates into each host's certificate history
- **[13 checks](docs/rules.md)** with severities, explanations and fixes (`surfacemap explain ASM-001`)
- **Monitoring built in:** `--json-file` saves a baseline, `--baseline` flags new hosts and lists removed ones, `--fail-on` sets the exit code
- **Feeds the [security header grader](https://github.com/DaveyD347/security-header-grader):** `--export-urls` writes the live, publicly routed hosts as a URL list that `headergrade --input` reads
- **Text, JSON, Markdown and CSV** reports. **Zero runtime dependencies**, pure Python standard library

## Quick start

```bash
pip install git+https://github.com/DaveyD347/attack-surface-mapper
surfacemap example.com
```

Then grade the TLS and security headers of everything it found that's live:

```bash
pip install git+https://github.com/DaveyD347/security-header-grader
surfacemap example.com --export-urls live.txt
headergrade --input live.txt --format markdown --output headers.md
```

### Try it offline

The repository includes a made-up CT history for `example.com` and a fake resolver that answers for it on localhost, so you can see every finding without querying anything real:

```bash
git clone https://github.com/DaveyD347/attack-surface-mapper
cd attack-surface-mapper && pip install .
python examples/demo_dns.py &
surfacemap example.com --no-ct -i examples/demo/crtsh-example.com.json --resolver 127.0.0.1:5353 --as-of 2026-12-01
```

## What it finds

| ID | Severity | Check |
|---|---|---|
| ASM-001 | critical | Dangling CNAME to a service with documented takeovers |
| ASM-002 | high | Dangling CNAME |
| ASM-003 | low | CNAME to a takeover-prone service that DNS can't verify |
| ASM-004 | medium | DNS lookups fail (SERVFAIL) |
| ASM-005 | medium | Live host with no current certificate |
| ASM-006 | low | Certificate expires soon and no renewal is logged |
| ASM-007 | low | Internal IP address in public DNS |
| ASM-008 | low | Non-production host is publicly resolvable |
| ASM-009 | low | Administrative or internal service is publicly resolvable |
| ASM-010 | info | Name on a certificate no longer exists in DNS |
| ASM-011 | info | Answer comes from a wildcard DNS record |
| ASM-012 | low | New host since the baseline |
| ASM-013 | info | Wildcard certificate in use |

Details and fixes for each are in [docs/rules.md](docs/rules.md).

### Why dangling CNAMEs matter

A team puts `old-blog.example.com CNAME example-blog.azurewebsites.net` in DNS, later deletes the Azure app, and forgets the record. Azure app names are first come, first served, so anyone can create `example-blog` in their own subscription and serve whatever they like on `old-blog.example.com`, including phishing pages, cookies scoped to `.example.com` and valid certificates. A recursive resolver shows the problem as an NXDOMAIN answer that still carries the CNAME, which is exactly what `surfacemap` looks for (ASM-001 and ASM-002).

Some services (GitHub Pages, S3, Heroku, ...) answer DNS for every name, so an abandoned resource there only shows up over HTTP. `surfacemap` doesn't send HTTP requests, so it reports those as ASM-003: *confirm the resource is still yours*.

## Monitoring for changes

Save each run and compare the next one against it. New hosts get ASM-012, and hosts that disappeared are listed:

```bash
surfacemap example.com --baseline last.json --json-file this.json --fail-on high
mv this.json last.json
```

A weekly GitHub Actions job that keeps the baseline in the Actions cache between runs:

```yaml
name: Attack surface
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  map:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - uses: actions/cache/restore@v4
        with:
          path: baseline.json
          key: surfacemap-${{ github.run_id }}
          restore-keys: surfacemap-
      - run: pip install git+https://github.com/DaveyD347/attack-surface-mapper
      - run: |
          args=""; [ -f baseline.json ] && args="--baseline baseline.json"
          surfacemap example.com $args --json-file new.json -f markdown -q --fail-on high >> "$GITHUB_STEP_SUMMARY"
      - if: always()
        run: mv new.json baseline.json
      - if: always()
        uses: actions/cache/save@v4
        with:
          path: baseline.json
          key: surfacemap-${{ github.run_id }}
```

Exit codes: `0` done, `1` a finding met `--fail-on`, `2` bad arguments or no names could be collected.

## Options

| Option | |
|---|---|
| `--source crtsh\|certspotter` | CT services to query (repeatable; default both). Set `CERTSPOTTER_API_KEY` for higher Cert Spotter limits |
| `-i, --input FILE` | saved crt.sh or Cert Spotter JSON, or a plain list of names from another tool (repeatable) |
| `--no-ct` | use only `--input` files |
| `--exclude GLOB` | skip names, e.g. `--exclude '*.cdn.example.com'` |
| `--resolver IP[:PORT]` | recursive resolver (repeatable). Default: `/etc/resolv.conf`, else 1.1.1.1 and 8.8.8.8 |
| `--doh URL` | DNS-over-HTTPS instead, e.g. `https://cloudflare-dns.com/dns-query` |
| `--no-dns` | list names from CT without resolving them |
| `--timeout`, `--concurrency` | per-query timeout (3 s) and parallel lookups (20) |
| `--stale-days N`, `--expiry-days N` | thresholds for ASM-005 (30) and ASM-006 (14) |
| `--skip RULE` | e.g. `--skip ASM-008,ASM-009` |
| `--baseline FILE`, `--json-file FILE` | compare with / save a JSON report |
| `-f, --format` | `text` (default), `json`, `markdown`, `csv` |
| `-o, --output FILE` | write the report to a file |
| `--export-urls FILE` | `https://host/` for each live, public, non-wildcard host |
| `--fail-on SEVERITY` | exit 1 if any finding is at least this severe |
| `-v` | add what to do about each kind of finding |

`surfacemap export report.json [--format names] [--include-wildcard]` builds the target list from a saved report later.

## How it works

```
 crt.sh ─────┐                                          ┌─► checks (13) ─► text / JSON /
 Cert Spotter├─► ct.py ─► names.py ─► hosts ─► resolver ┤                  Markdown / CSV
 -i files ───┘   (parse,   (normalise,         (A+AAAA, ├─► baseline diff
                  dedupe)   scope, IDN,         CNAME    └─► --export-urls ─► headergrade
                            wildcards)          chains,
                                                wildcard probes)
```

1. **Collect.** `ct.py` queries `%.example.com` and `example.com` on crt.sh and pages through Cert Spotter, retrying 429 and 5xx responses with back-off. Saved JSON from either service, or a name list, works the same way.
2. **Normalise and scope.** `names.py` lower-cases, strips trailing dots, converts IDNs to punycode and drops the e-mail addresses and free text that turn up in certificate CNs. Names outside the target domain are kept aside as *other names on the same certificates*, which often reveals sister brands. Wildcard entries (`*.preview.example.com`) are recorded separately and their certificates are credited to every name they cover.
3. **Resolve.** `resolver.py` sends A and AAAA queries built by `dnswire.py` to your resolver, follows the CNAME chain in the answer and classifies the result: live, dangling, retired (NXDOMAIN), no address, SERVFAIL, refused or timeout. Two random names per zone detect wildcard DNS.
4. **Check.** Each check in `checks.py` is a small generator that yields details for a host; `fingerprints.py` identifies the service at the end of a CNAME chain.

## Sample output

Reports from the offline demo (as of 2026-12-01, compared against a baseline without two of the hosts):

- [`docs/sample-output.txt`](docs/sample-output.txt): the text report
- [`docs/sample-report.md`](docs/sample-report.md): Markdown, as it appears in a job summary
- [`docs/sample-report.json`](docs/sample-report.json): JSON, also usable as a `--baseline`
- [`docs/sample-hosts.csv`](docs/sample-hosts.csv): the host inventory as CSV
- [`docs/sample-urls.txt`](docs/sample-urls.txt): the `--export-urls` list for headergrade

All demo addresses are from the documentation ranges (RFC 5737 / RFC 3849) or RFC 1918.

## Development

```bash
pip install -e ".[dev]"
pytest              # 190+ tests: DNS wire format, resolver against a live fake server, CT sources against a mock HTTP server, every check, reports, CLI
ruff check . && ruff format --check .
python scripts/make_demo_data.py   # regenerate the demo CT history
python scripts/gen_rules_doc.py    # regenerate docs/rules.md after changing a check
python scripts/gen_samples.py      # regenerate docs/sample-*
```

The tests run a real UDP/TCP DNS server (`examples/demo_dns.py`) and a local HTTP server, so the whole pipeline is tested without network access.

## Limitations

- **CT only sees names that got a publicly trusted certificate.** Hosts that are HTTP-only, use a private CA or sit behind a wildcard certificate without ever having had their own won't appear, unless you feed them in with `-i`.
- crt.sh is a free service that is often slow or overloaded for large domains. `surfacemap` retries and carries on with the other source if one fails, and says so in the report.
- Takeover status comes from public research and changes as providers change their rules; verify before you act, and only on resources you own.
- Name-based checks (ASM-008, ASM-009) are heuristics on the host name, not on what the host runs.
- No HTTP requests, port scans or brute-force name guessing, by design.

Only map domains you own or are authorised to assess. Lookups are passive, but the results describe someone's infrastructure.

## License

[MIT](LICENSE)
