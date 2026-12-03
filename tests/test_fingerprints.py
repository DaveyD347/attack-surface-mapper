import pytest

from surfacemap import fingerprints as fp


@pytest.mark.parametrize(
    ("target", "service"),
    [
        ("example-blog.azurewebsites.net", "Azure App Service"),
        ("EXAMPLE.cloudapp.azure.com.", "Azure Cloud Services"),
        ("example.trafficmanager.net", "Azure Traffic Manager"),
        ("acct.blob.core.windows.net", "Azure Blob Storage"),
        ("bucket.s3.amazonaws.com", "AWS S3"),
        ("bucket.s3-website-us-east-1.amazonaws.com", "AWS S3"),
        ("bucket.s3-website.eu-west-1.amazonaws.com", "AWS S3"),
        ("bucket.s3.dualstack.us-east-1.amazonaws.com", "AWS S3"),
        ("my-lb-123.us-east-1.elb.amazonaws.com", "AWS Elastic Load Balancing"),
        ("app.us-east-1.elasticbeanstalk.com", "AWS Elastic Beanstalk"),
        ("d111111abcdef8.cloudfront.net", "AWS CloudFront"),
        ("example.github.io", "GitHub Pages"),
        ("example.herokuapp.com", "Heroku"),
        ("shops.myshopify.com", "Shopify"),
        ("proxy-ssl.webflow.com", "Webflow"),
        ("domains.tumblr.com", "Tumblr"),
        ("c.storage.googleapis.com", "Google Cloud Storage"),
    ],
)
def test_identify(target, service):
    assert fp.identify(target).name == service


@pytest.mark.parametrize(
    "target", [None, "", "example.com", "github.io.evil.net", "notazurewebsites.net", "xtumblr.com"]
)
def test_identify_unknown(target):
    assert fp.identify(target) is None


def test_match_chain_returns_the_matching_hop():
    service, hop = fp.match_chain(["cdn.example.net", "example.azureedge.net", "edge.akamaiedge.net"])
    assert service.name == "Azure CDN" and hop == "example.azureedge.net"
    assert fp.match_chain(["a.example.net"]) == (None, None)
    assert fp.identify_chain([]) is None


def test_service_table_is_consistent():
    names = [s.name for s in fp.SERVICES]
    assert len(names) == len(set(names))
    for s in fp.SERVICES:
        assert s.takeover in (fp.VULNERABLE, fp.EDGE_CASE, fp.NOT_VULNERABLE)
        assert s.patterns and all(p.endswith("$") for p in s.patterns)
