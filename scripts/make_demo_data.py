"""Write examples/demo/crtsh-example.com.json: a made-up CT history for example.com
in crt.sh's JSON format, to go with the zone in examples/demo_dns.py.

    python scripts/make_demo_data.py

The demo is evaluated as of DEMO_DATE, so its findings stay the same over time.
"""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "examples" / "demo" / "crtsh-example.com.json"
DEMO_DATE = "2026-12-01"

LE = ["C=US, O=Let's Encrypt, CN=R10", "C=US, O=Let's Encrypt, CN=R11", "C=US, O=Let's Encrypt, CN=E5"]
DIGICERT = "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1"
SECTIGO = "C=GB, ST=Greater Manchester, L=Salford, O=Sectigo Limited, CN=Sectigo RSA Domain Validation Secure Server CA"

# (names, last expiry, how many 90-day renewals before it, issuer)
HISTORY: list[tuple[list[str], str, int, str]] = [
    (["example.com", "www.example.com"], "2027-01-18", 5, "le"),
    (["api.example.com"], "2027-02-10", 4, "le"),
    (["mail.example.com"], "2027-02-01", 3, "le"),
    (["shop.example.com"], "2027-01-30", 2, "le"),
    (["docs.example.com"], "2027-01-05", 3, "le"),
    (["assets.example.com"], "2027-02-20", 2, "le"),
    (["status.example.com"], "2027-01-20", 2, "le"),
    (["cdn.example.com"], "2027-02-15", 1, DIGICERT),
    (["old-blog.example.com"], "2025-08-14", 4, "le"),
    (["promo2019.example.com"], "2020-03-01", 0, SECTIGO),
    (["staging.example.com"], "2026-05-20", 3, "le"),
    (["legacy-portal.example.com"], "2025-10-02", 0, SECTIGO),
    (["vpn.example.com"], "2026-12-09", 3, "le"),
    (["jenkins.example.com"], "2027-01-12", 2, "le"),
    (["intranet.example.com"], "2026-11-10", 1, "le"),
    (["dev-api.example.com"], "2025-03-01", 2, "le"),
    (["beta.example.com"], "2024-06-01", 1, "le"),
    (["lab.example.com"], "2026-02-01", 1, "le"),
    (["pr-1388.preview.example.com"], "2025-09-30", 0, "le"),
    (["*.preview.example.com"], "2027-03-01", 2, "le"),
]

# Certificates that also name other domains: those names are reported as related, not mapped.
EXTRA = [
    (["example.com", "www.example.com", "example.net", "www.example.net", "example.org"], "2026-08-30", DIGICERT),
]


def rows() -> list[dict]:
    out: list[dict] = []
    next_id = 9_000_000_000
    for names, last_expiry, renewals, issuer in HISTORY:
        expiry = date.fromisoformat(last_expiry)
        for n in range(renewals, -1, -1):
            not_after = expiry - timedelta(days=60 * n)
            lifetime = 90 if issuer == "le" else 365
            not_before = not_after - timedelta(days=lifetime - 1)
            next_id += 1
            out.append(_row(next_id, names, not_before, not_after, LE[next_id % 3] if issuer == "le" else issuer))
    for names, last_expiry, issuer in EXTRA:
        not_after = date.fromisoformat(last_expiry)
        next_id += 1
        out.append(_row(next_id, names, not_after - timedelta(days=364), not_after, issuer))
    # CT also carries noise: e-mail addresses in the CN and names with odd case or a trailing dot
    next_id += 1
    row = _row(next_id, ["API.Example.com."], date(2026, 3, 1), date(2026, 5, 30), LE[0])
    row["common_name"] = "hostmaster@example.com"
    out.append(row)
    return out


def _row(cert_id: int, names: list[str], not_before: date, not_after: date, issuer: str) -> dict:
    return {
        "issuer_ca_id": 295810 + len(issuer) % 7,
        "issuer_name": issuer,
        "common_name": names[0],
        "name_value": "\n".join(names),
        "id": cert_id,
        "entry_timestamp": f"{not_before.isoformat()}T01:02:03.456",
        "not_before": f"{not_before.isoformat()}T00:00:00",
        "not_after": f"{not_after.isoformat()}T23:59:59",
        "serial_number": f"{cert_id:032x}",
        "result_count": len(names),
    }


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    data = rows()
    OUT.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(data)} certificates to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
