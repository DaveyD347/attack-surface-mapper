import pytest

from surfacemap import names


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("WWW.Example.COM.", "www.example.com"),
        ("  api.example.com\n", "api.example.com"),
        ("*.Preview.example.com", "*.preview.example.com"),
        ("_dmarc.example.com", "_dmarc.example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("hostmaster@example.com", None),
        ("Example Inc", None),
        ("localhost", None),
        ("-bad.example.com", None),
        ("bad-.example.com", None),
        ("a..example.com", None),
        ("https://example.com/", None),
        ("10.0.0.1:443", None),
        ("", None),
        ("x" * 64 + ".example.com", None),
    ],
)
def test_normalize(raw, expected):
    assert names.normalize(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("Example.com", "example.com"), ("https://example.com/path", "example.com"), ("*.example.com", "example.com")],
)
def test_normalize_domain(raw, expected):
    assert names.normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "example", "not a domain", "a@b.com"])
def test_normalize_domain_rejects(raw):
    with pytest.raises(ValueError):
        names.normalize_domain(raw)


def test_in_scope():
    assert names.in_scope("example.com", "example.com")
    assert names.in_scope("a.b.example.com", "example.com")
    assert not names.in_scope("badexample.com", "example.com")
    assert not names.in_scope("example.com.evil.net", "example.com")


def test_parents_within():
    assert names.parents_within("a.b.example.com", "example.com") == ["b.example.com", "example.com"]
    assert names.parents_within("example.com", "example.com") == []


def test_matches_any():
    assert names.matches_any("x.cdn.example.com", ["*.cdn.example.com"])
    assert names.matches_any("cdn.example.com", ["*.cdn.example.com"])
    assert names.matches_any("pr-1.preview.example.com", ["pr-*.preview.example.com"])
    assert not names.matches_any("api.example.com", ["*.cdn.example.com", ""])


def test_sort_key_groups_by_zone():
    ordered = sorted(["b.example.com", "a.x.example.com", "example.com", "z.example.com"], key=names.sort_key)
    assert ordered == ["example.com", "b.example.com", "a.x.example.com", "z.example.com"]
