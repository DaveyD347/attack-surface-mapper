"""Host name normalisation and scoping."""

from __future__ import annotations

import fnmatch
import re

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def normalize(name: str) -> str | None:
    """Lower-case, strip the trailing dot and convert IDNs to punycode.

    Returns None for anything that isn't a plausible DNS host name, such as
    email addresses or free text that CT logs sometimes carry in the CN.
    A leading ``*.`` is kept so callers can tell wildcard entries apart.
    """
    name = name.strip().rstrip(".").lower()
    if not name or " " in name or "@" in name or "/" in name or ":" in name:
        return None
    wildcard = name.startswith("*.")
    if wildcard:
        name = name[2:]
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if len(name) > 253 or "." not in name:
        return None
    if not all(_LABEL.match(label) for label in name.split(".")):
        return None
    return f"*.{name}" if wildcard else name


def normalize_domain(domain: str) -> str:
    """Normalise the user's target domain, raising ValueError if it isn't one."""
    domain = domain.strip()
    for prefix in ("https://", "http://"):
        if domain.lower().startswith(prefix):
            domain = domain[len(prefix) :].split("/", 1)[0]
    if domain.startswith("*."):
        domain = domain[2:]
    result = normalize(domain)
    if result is None or result.startswith("*."):
        raise ValueError(f"not a domain name: {domain!r}")
    return result


def in_scope(name: str, domain: str) -> bool:
    """True if ``name`` is ``domain`` or one of its subdomains."""
    return name == domain or name.endswith("." + domain)


def parent(name: str) -> str:
    return name.split(".", 1)[1] if "." in name else ""


def parents_within(name: str, domain: str) -> list[str]:
    """Every ancestor of ``name`` down to and including ``domain``, nearest first."""
    out = []
    current = name
    while current != domain and in_scope(current, domain):
        current = parent(current)
        out.append(current)
    return out


def matches_any(name: str, patterns: list[str]) -> bool:
    """Shell-style match, where ``*.dev.example.com`` also matches ``dev.example.com`` itself."""
    for pattern in patterns:
        pattern = pattern.strip().lower().rstrip(".")
        if not pattern:
            continue
        if fnmatch.fnmatchcase(name, pattern):
            return True
        if pattern.startswith("*.") and name == pattern[2:]:
            return True
    return False


def sort_key(name: str) -> tuple[str, ...]:
    """Sort names the way a zone file reads: by label from the right."""
    return tuple(reversed(name.split(".")))
