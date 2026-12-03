"""Third-party services that hosts commonly CNAME to, and what a dangling
record pointing at each one means.

``takeover`` says whether claiming an abandoned resource on the service has
been publicly demonstrated (see the community-maintained
https://github.com/EdOverflow/can-i-take-over-xyz list); services change their
rules, so treat it as a lead to verify, not a verdict.

``dns_detectable`` says whether an abandoned resource shows up in DNS as a
CNAME to a name that no longer exists. For services that keep answering DNS
for every name (GitHub Pages, S3 websites, Heroku, ...), an abandoned
resource only shows up over HTTP, which this tool deliberately doesn't do.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

VULNERABLE = "vulnerable"
EDGE_CASE = "edge-case"
NOT_VULNERABLE = "not-vulnerable"


@dataclass(frozen=True)
class Service:
    name: str
    patterns: tuple[str, ...]  # regular expressions matched against the CNAME target
    takeover: str
    dns_detectable: bool
    note: str = ""


SERVICES: tuple[Service, ...] = (
    # Microsoft Azure: released resource names become claimable and stop resolving
    Service(
        "Azure App Service",
        (r"\.azurewebsites\.net$",),
        VULNERABLE,
        True,
        "Create an App Service with the same name in any subscription.",
    ),
    Service("Azure Cloud Services", (r"\.cloudapp\.net$", r"\.cloudapp\.azure\.com$"), VULNERABLE, True),
    Service("Azure Traffic Manager", (r"\.trafficmanager\.net$",), VULNERABLE, True),
    Service("Azure Blob Storage", (r"\.blob\.core\.windows\.net$",), VULNERABLE, True),
    Service("Azure CDN", (r"\.azureedge\.net$",), VULNERABLE, True),
    Service("Azure Front Door", (r"\.azurefd\.net$",), VULNERABLE, True),
    Service("Azure API Management", (r"\.azure-api\.net$",), VULNERABLE, True),
    Service("Azure Container Instances", (r"\.azurecontainer\.io$",), VULNERABLE, True),
    Service("Azure Static Web Apps", (r"\.azurestaticapps\.net$",), EDGE_CASE, True),
    # Amazon Web Services
    Service("AWS Elastic Beanstalk", (r"\.elasticbeanstalk\.com$",), VULNERABLE, True),
    Service(
        "AWS S3",
        (r"\.s3([.-][a-z0-9-]+)*\.amazonaws\.com$", r"\.s3-website[.-][a-z0-9-]+\.amazonaws\.com$"),
        VULNERABLE,
        False,
        "S3 answers DNS for any bucket name; a missing bucket shows as NoSuchBucket over HTTP.",
    ),
    Service("AWS CloudFront", (r"\.cloudfront\.net$",), NOT_VULNERABLE, False),
    Service("AWS Elastic Load Balancing", (r"\.elb\.amazonaws\.com$",), NOT_VULNERABLE, True),
    # Google Cloud
    Service("Google Cloud Storage", (r"(^|\.)c\.storage\.googleapis\.com$",), NOT_VULNERABLE, False),
    Service("Google App Engine", (r"\.appspot\.com$",), NOT_VULNERABLE, False),
    Service("Firebase Hosting", (r"\.web\.app$", r"\.firebaseapp\.com$"), NOT_VULNERABLE, False),
    # Platforms and SaaS
    Service("GitHub Pages", (r"\.github\.io$",), VULNERABLE, False, "Shows as a GitHub 404 over HTTP."),
    Service("Heroku", (r"\.herokuapp\.com$", r"\.herokudns\.com$"), EDGE_CASE, False),
    Service("Netlify", (r"\.netlify\.app$", r"\.netlify\.com$"), EDGE_CASE, False),
    Service("Vercel", (r"\.vercel\.app$", r"\.vercel-dns\.com$"), NOT_VULNERABLE, False),
    Service("Fly.io", (r"\.fly\.dev$",), EDGE_CASE, True),
    Service("Render", (r"\.onrender\.com$",), EDGE_CASE, True),
    Service("Shopify", (r"\.myshopify\.com$",), EDGE_CASE, False),
    Service("Bitbucket", (r"\.bitbucket\.io$",), VULNERABLE, False),
    Service("Pantheon", (r"\.pantheonsite\.io$",), VULNERABLE, False),
    Service("Surge.sh", (r"\.surge\.sh$",), VULNERABLE, False),
    Service("Ghost", (r"\.ghost\.io$",), VULNERABLE, False),
    Service("WordPress.com", (r"\.wordpress\.com$",), VULNERABLE, False),
    Service("Webflow", (r"\.webflow\.io$", r"(^|\.)proxy-ssl\.webflow\.com$"), EDGE_CASE, False),
    Service("Tumblr", (r"(^|\.)domains\.tumblr\.com$",), EDGE_CASE, False),
    Service("ReadMe", (r"\.readme\.io$",), VULNERABLE, False),
    Service("Help Scout", (r"\.helpscoutdocs\.com$",), VULNERABLE, False),
    Service("Helpjuice", (r"\.helpjuice\.com$",), VULNERABLE, False),
    Service("Zendesk", (r"\.zendesk\.com$",), NOT_VULNERABLE, False),
    Service("Unbounce", (r"(^|\.)unbouncepages\.com$",), EDGE_CASE, False),
    Service("Statuspage", (r"\.statuspage\.io$", r"\.stspg-customer\.com$"), NOT_VULNERABLE, False),
    Service("Fastly", (r"\.fastly\.net$",), EDGE_CASE, False),
    Service("Cloudflare", (r"\.cdn\.cloudflare\.net$",), NOT_VULNERABLE, False),
    Service("Akamai", (r"\.edgekey\.net$", r"\.edgesuite\.net$", r"\.akamaiedge\.net$"), NOT_VULNERABLE, False),
)


def identify(target: str | None) -> Service | None:
    """The service a CNAME target belongs to, if it is one we know."""
    if not target:
        return None
    target = target.lower().rstrip(".")
    for service, regexes in _COMPILED:
        if any(r.search(target) for r in regexes):
            return service
    return None


def match_chain(chain: list[str]) -> tuple[Service, str] | tuple[None, None]:
    """The first known service along a CNAME chain, and the hop that matched it."""
    for hop in chain:
        service = identify(hop)
        if service:
            return service, hop
    return None, None


def identify_chain(chain: list[str]) -> Service | None:
    """The first known service along a CNAME chain (the one the owner configured, usually)."""
    return match_chain(chain)[0]


_COMPILED = [(s, tuple(re.compile(p) for p in s.patterns)) for s in SERVICES]
