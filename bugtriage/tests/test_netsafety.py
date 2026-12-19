import pytest

from app.scanner import netsafety as N


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://localhost/", "http://[::1]/", "http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/",
    "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/", "http://192.168.1.1/", "http://172.16.0.9/", "http://[::ffff:127.0.0.1]/",
    "http://0.0.0.0/", "http://[fe80::1]/", "http://100.64.0.1/"])
def test_private_and_alternative_encodings_are_blocked(url):
    with pytest.raises(N.UnsafeTarget):
        N.validate_target(url)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com", "gopher://x", "javascript:alert(1)", "http://user:pw@example.com/",
                                 "http://", "", "http://exa mple.com", "http://example.com\\@127.0.0.1/", "http://a:99999/"])
def test_bad_schemes_credentials_and_malformed_urls_are_rejected(url):
    with pytest.raises(N.UnsafeTarget):
        N.validate_target(url)


def test_public_address_allowed_and_dns_result_is_what_counts(monkeypatch):
    monkeypatch.setattr(N, "resolve_ips", lambda h: {"93.184.216.34"})
    assert N.validate_target("https://example.com/path?x=1")[1] == "example.com"
    monkeypatch.setattr(N, "resolve_ips", lambda h: {"93.184.216.34", "10.0.0.1"})   # one private answer is enough to refuse
    with pytest.raises(N.UnsafeTarget):
        N.validate_target("https://rebind.example.com/")
    monkeypatch.setattr(N, "resolve_ips", lambda h: set())
    with pytest.raises(N.UnsafeTarget, match="resolved"):
        N.validate_target("https://does-not-exist.invalid/")


def test_allowlist_and_private_override(monkeypatch):
    monkeypatch.setattr(N, "resolve_ips", lambda h: {"93.184.216.34"})
    with pytest.raises(N.UnsafeTarget, match="allowlist"):
        N.validate_target("https://example.com/", allowed_hosts=["other.com"])
    assert N.validate_target("http://127.0.0.1:5002/", allow_private=True)[1] == "127.0.0.1"


def test_host_guard_rechecks_every_host(monkeypatch):
    g = N.HostGuard(False)
    monkeypatch.setattr(N, "resolve_ips", lambda h: {"169.254.169.254"} if h == "evil.test" else {"93.184.216.34"})
    assert g.ok("cdn.example.com") and not g.ok("evil.test") and "evil.test" in g.blocked


def test_url_normalisation_and_crawl_rules():
    assert N.normalize_url("HTTP://Example.com:80/a//b?utm_source=x&b=2&a=1#frag") == "http://example.com/a/b?a=1&b=2"
    assert N.shape_key("http://x/p?a=1") == N.shape_key("http://x/p?a=2") != N.shape_key("http://x/p?b=2")
    root = "https://x.com"
    assert N.crawlable("https://x.com/about", root)[0]
    assert not N.crawlable("https://other.com/", root)[0]
    for bad in ("https://x.com/logout", "https://x.com/delete-account", "https://x.com/cart/checkout/complete", "https://x.com/a.pdf"):
        assert not N.crawlable(bad, root)[0], bad
    scrubbed = N.scrub_url("https://x.com/p?token=abc&q=1")
    assert "abc" not in scrubbed and "q=1" in scrubbed
