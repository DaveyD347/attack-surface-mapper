"""Certificate Transparency sources.

Every publicly trusted TLS certificate is logged in CT, so CT search services
list nearly every host name an organisation has ever put on a certificate,
including the ones it forgot about. These are read-only queries to the search
services; the organisation's own hosts are never contacted.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from . import __version__

USER_AGENT = f"surfacemap/{__version__} (+https://github.com/DaveyD347/attack-surface-mapper)"


class SourceError(Exception):
    """A CT source couldn't be queried or returned something unusable."""


@dataclass(frozen=True)
class CertRecord:
    """One logged certificate (or precertificate) and the names on it."""

    names: tuple[str, ...]
    not_before: datetime | None
    not_after: datetime | None
    issuer: str = ""
    source: str = ""
    ref: str = ""  # an id or URL that finds the certificate again


@dataclass
class HttpOptions:
    timeout: float = 60.0
    retries: int = 3
    backoff: float = 2.0
    user_agent: str = USER_AGENT
    sleep: object = field(default=time.sleep, repr=False)  # swapped out in tests


def parse_time(value: object) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip().replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def http_get_json(url: str, options: HttpOptions, headers: dict[str, str] | None = None) -> object:
    """GET a JSON document, retrying on rate limits, server errors and timeouts."""
    request_headers = {"User-Agent": options.user_agent, "Accept": "application/json"}
    request_headers.update(headers or {})
    last = "no attempt made"
    for attempt in range(options.retries + 1):
        if attempt:
            options.sleep(options.backoff * (2 ** (attempt - 1)))  # type: ignore[operator]
        request = urllib.request.Request(url, headers=request_headers)
        try:
            with urllib.request.urlopen(request, timeout=options.timeout) as response:  # noqa: S310
                body = response.read()
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}"
            if exc.code == 429 or exc.code >= 500:
                retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
                if retry_after.isdigit() and attempt < options.retries:
                    options.sleep(min(int(retry_after), 60))  # type: ignore[operator]
                continue
            raise SourceError(f"{_host(url)} answered {last}") from exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last = str(getattr(exc, "reason", exc))
            continue
        try:
            return json.loads(body.decode("utf-8") or "null")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SourceError(f"{_host(url)} returned something that isn't JSON") from exc
    raise SourceError(f"{_host(url)} failed after {options.retries + 1} attempts ({last})")


def _host(url: str) -> str:
    return urllib.parse.urlsplit(url).netloc or url


# ---------------------------------------------------------------- crt.sh


def parse_crtsh(rows: object) -> list[CertRecord]:
    """crt.sh ``output=json``: one row per certificate, names newline-separated in name_value."""
    if not isinstance(rows, list):
        raise SourceError("crt.sh data is not a JSON list")
    records = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        ref = str(row.get("id", ""))
        names = set(str(row.get("name_value", "")).split("\n"))
        if row.get("common_name"):
            names.add(str(row["common_name"]))
        names.discard("")
        key = ref or "|".join(sorted(names)) + str(row.get("not_after"))
        if key in seen:
            continue
        seen.add(key)
        records.append(
            CertRecord(
                names=tuple(sorted(names)),
                not_before=parse_time(row.get("not_before")),
                not_after=parse_time(row.get("not_after")),
                issuer=_short_issuer(str(row.get("issuer_name", ""))),
                source="crt.sh",
                ref=f"https://crt.sh/?id={ref}" if ref else "",
            )
        )
    return records


def _short_issuer(dn: str) -> str:
    """``C=US, O=Let's Encrypt, CN=R11`` -> ``Let's Encrypt R11``."""
    parts = {}
    for piece in dn.split(","):
        key, sep, value = piece.strip().partition("=")
        if sep:
            parts[key.strip().upper()] = value.strip().strip('"')
    org, cn = parts.get("O", ""), parts.get("CN", "")
    if org and cn and cn not in org:
        return f"{org} {cn}"
    return org or cn or dn


class CrtSh:
    name = "crt.sh"

    def __init__(self, base_url: str = "https://crt.sh/") -> None:
        self.base_url = base_url

    def fetch(self, domain: str, options: HttpOptions) -> list[CertRecord]:
        # %.domain finds every subdomain; the apex is fetched separately because the pattern skips it
        records: list[CertRecord] = []
        for query in (f"%.{domain}", domain):
            url = self.base_url + "?" + urllib.parse.urlencode({"q": query, "output": "json"})
            records.extend(parse_crtsh(http_get_json(url, options)))
        return records


# ---------------------------------------------------------------- Cert Spotter


def parse_certspotter(rows: object) -> list[CertRecord]:
    """SSLMate Cert Spotter ``/v1/issuances`` with ``expand=dns_names&expand=issuer``."""
    if not isinstance(rows, list):
        raise SourceError("Cert Spotter data is not a JSON list")
    records = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        issuer = row.get("issuer") or {}
        records.append(
            CertRecord(
                names=tuple(sorted(set(row.get("dns_names") or []))),
                not_before=parse_time(row.get("not_before")),
                not_after=parse_time(row.get("not_after")),
                issuer=(issuer.get("friendly_name") or issuer.get("name") or "") if isinstance(issuer, dict) else "",
                source="certspotter",
                ref=str(row.get("id", "")),
            )
        )
    return records


class CertSpotter:
    name = "certspotter"
    max_pages = 50

    def __init__(self, base_url: str = "https://api.certspotter.com/v1/issuances", api_key: str | None = None) -> None:
        self.base_url = base_url
        self.api_key = api_key if api_key is not None else os.environ.get("CERTSPOTTER_API_KEY")

    def fetch(self, domain: str, options: HttpOptions) -> list[CertRecord]:
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        records: list[CertRecord] = []
        after = None
        for _ in range(self.max_pages):
            params = [
                ("domain", domain),
                ("include_subdomains", "true"),
                ("expand", "dns_names"),
                ("expand", "issuer"),
            ]
            if after:
                params.append(("after", after))
            rows = http_get_json(self.base_url + "?" + urllib.parse.urlencode(params), options, headers)
            page = parse_certspotter(rows)
            if not page:
                break
            records.extend(page)
            after = page[-1].ref
        return records


SOURCES = {"crtsh": CrtSh, "certspotter": CertSpotter}


# ---------------------------------------------------------------- files


def load_file(path: str | Path) -> list[CertRecord]:
    """Read saved CT results: crt.sh JSON, Cert Spotter JSON, or a plain list of names.

    Plain lists (one name per line, ``#`` comments) are what most other
    subdomain tools write, so their output can be fed in as well.
    """
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    stripped = text.lstrip()
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SourceError(f"{path}: invalid JSON ({exc.msg} at line {exc.lineno})") from exc
        if isinstance(data, dict):
            data = data.get("results") or data.get("issuances") or []
        if data and isinstance(data[0], dict) and "dns_names" in data[0]:
            records = parse_certspotter(data)
        else:
            records = parse_crtsh(data)
        return [CertRecord(r.names, r.not_before, r.not_after, r.issuer, f"file:{path.name}", r.ref) for r in records]
    names = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.append(line.split()[0].split(",")[0])
    return [CertRecord(tuple(names), None, None, "", f"file:{path.name}", "")] if names else []
