# Attack surface: `example.com`

Mapped 2026-12-01 by surfacemap 1.0.0 from 63 CT entries (file:examples/demo/crtsh-example.com.json).

| Names | Live | Dangling | Retired | SERVFAIL | Wildcard zones | New | Removed |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 21 | 16 | 2 | 2 | 1 | 1 | 2 | 0 |

## Findings (21: 1 critical, 1 high, 3 medium, 12 low, 4 info)

| Severity | Rule | Host | Finding |
|---|---|---|---|
| 🟥 critical | ASM-001 | `old-blog.example.com` | **Dangling CNAME to a service with documented takeovers**<br>CNAME to example-blog.azurewebsites.net (Azure App Service), which does not exist. Create an App Service with the same name in any subscription. |
| 🟧 high | ASM-002 | `promo2019.example.com` | **Dangling CNAME**<br>CNAME www.example-promo-2019.net does not exist. If example-promo-2019.net is not registered to you, whoever registers it controls this host. |
| 🟨 medium | ASM-004 | `lab.example.com` | **DNS lookups fail (SERVFAIL)**<br>The resolver returned SERVFAIL for this name. |
| 🟨 medium | ASM-005 | `legacy-portal.example.com` | **Live host with no current certificate**<br>Newest certificate expired 2025-10-02 (424 days ago), but the name still resolves to 203.0.113.60. |
| 🟨 medium | ASM-005 | `staging.example.com` | **Live host with no current certificate**<br>Newest certificate expired 2026-05-20 (194 days ago), but the name still resolves to 203.0.113.40. |
| 🟦 low | ASM-003 | `assets.example.com` | **CNAME to a takeover-prone service that DNS can't verify**<br>CNAME to example-assets.s3.amazonaws.com (AWS S3). S3 answers DNS for any bucket name; a missing bucket shows as NoSuchBucket over HTTP. |
| 🟦 low | ASM-003 | `docs.example.com` | **CNAME to a takeover-prone service that DNS can't verify**<br>CNAME to example-docs.github.io (GitHub Pages). Shows as a GitHub 404 over HTTP. |
| 🟦 low | ASM-006 | `vpn.example.com` | **Certificate expires soon and no renewal is logged**<br>Newest certificate expires 2026-12-09 (8 days left). |
| 🟦 low | ASM-007 | `intranet.example.com` | **Internal IP address in public DNS**<br>Resolves to 192.168.10.5. |
| 🟦 low | ASM-007 | `jenkins.example.com` | **Internal IP address in public DNS**<br>Resolves to 10.20.0.15. |
| 🟦 low | ASM-008 | `legacy-portal.example.com` | **Non-production host is publicly resolvable**<br>Name contains 'legacy'. |
| 🟦 low | ASM-008 | `staging.example.com` | **Non-production host is publicly resolvable**<br>Name contains 'staging'. |
| 🟦 low | ASM-009 | `intranet.example.com` | **Administrative or internal service is publicly resolvable**<br>Name contains 'intranet'. |
| 🟦 low | ASM-009 | `jenkins.example.com` | **Administrative or internal service is publicly resolvable**<br>Name contains 'jenkins'. |
| 🟦 low | ASM-009 | `vpn.example.com` | **Administrative or internal service is publicly resolvable**<br>Name contains 'vpn'. |
| 🟦 low | ASM-012 | `assets.example.com` | **New host since the baseline**<br>First seen in this scan; status live. |
| 🟦 low | ASM-012 | `jenkins.example.com` | **New host since the baseline**<br>First seen in this scan; status live. |
| ⬜ info | ASM-010 | `beta.example.com` | **Name on a certificate no longer exists in DNS**<br>NXDOMAIN; newest certificate expired 2024-06-01. |
| ⬜ info | ASM-010 | `dev-api.example.com` | **Name on a certificate no longer exists in DNS**<br>NXDOMAIN; newest certificate expired 2025-03-01. |
| ⬜ info | ASM-011 | `pr-1388.preview.example.com` | **Answer comes from a wildcard DNS record**<br>Matches the wildcard answer for *.preview.example.com (203.0.113.70). |
| ⬜ info | ASM-013 | `preview.example.com` | **Wildcard certificate in use**<br>Certificates for *.preview.example.com are logged in CT. |

## Hosts

| Host | Status | Points to | Service | Newest cert expiry |
|---|---|---|---|---|
| `example.com` | live | 203.0.113.10, 2001:db8::10 |  | 2027-01-18 |
| `api.example.com` | live | 203.0.113.20, 203.0.113.21 |  | 2027-02-10 |
| `assets.example.com` **new** | live | -> example-assets.s3.amazonaws.com 198.51.100.32 | AWS S3 | 2027-02-20 |
| `beta.example.com` | nxdomain |  |  | 2024-06-01 |
| `cdn.example.com` | live | -> example-media.azureedge.net 198.51.100.34 | Azure CDN | 2027-02-15 |
| `dev-api.example.com` | nxdomain |  |  | 2025-03-01 |
| `docs.example.com` | live | -> example-docs.github.io 198.51.100.31 | GitHub Pages | 2027-01-05 |
| `intranet.example.com` | live | 192.168.10.5 |  | 2026-11-10 |
| `jenkins.example.com` **new** | live | 10.20.0.15 |  | 2027-01-12 |
| `lab.example.com` | servfail |  |  | 2026-02-01 |
| `legacy-portal.example.com` | live | 203.0.113.60 |  | 2025-10-02 |
| `mail.example.com` | live | 203.0.113.25 |  | 2027-02-01 |
| `old-blog.example.com` | dangling | -> example-blog.azurewebsites.net | Azure App Service | 2025-08-14 |
| `preview.example.com` | live | 203.0.113.70 |  |  |
| `pr-1388.preview.example.com` *(wildcard DNS)* | live | 203.0.113.70 |  | 2027-03-01 |
| `promo2019.example.com` | dangling | -> www.example-promo-2019.net |  | 2020-03-01 |
| `shop.example.com` | live | -> example-store.myshopify.com 198.51.100.30 | Shopify | 2027-01-30 |
| `staging.example.com` | live | 203.0.113.40 |  | 2026-05-20 |
| `status.example.com` | live | -> example.statuspage.io 198.51.100.33 | Statuspage | 2027-01-20 |
| `vpn.example.com` | live | 203.0.113.50 |  | 2026-12-09 |
| `www.example.com` | live | -> example.com 203.0.113.10, 2001:db8::10 |  | 2027-01-18 |

## Wildcard DNS

- `*.preview.example.com` answers `203.0.113.70`

## Other names on the same certificates

`example.net`, `www.example.net`, `example.org`

---
Passive mapping only: Certificate Transparency search plus DNS lookups through a recursive resolver. No traffic was sent to the hosts themselves.
