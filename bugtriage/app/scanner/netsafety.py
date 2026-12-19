"""Target validation and SSRF protection for the website scanner.

Every hostname is resolved and EVERY resolved address must be public. Checking resolved addresses (not the
text of the URL) is what defeats decimal / hex / octal IPv4 forms, IPv6 forms, IPv4-mapped IPv6 and DNS names
that point at private ranges. The same check runs again for every request the browser makes, including redirects.
"""
import ipaddress
import re
import socket
import time
from urllib.parse import parse_qsl, urldefrag, urlencode, urlparse, urlunparse


class UnsafeTarget(ValueError):
    """Raised with a message that is safe to show to the user."""


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
TRACKING_PARAMS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid", "mc_cid", "mc_eid"}
SENSITIVE_PARAMS = re.compile(r"(?i)(token|key|secret|passw|auth|session|sig|signature|code|jwt)")
SKIP_EXT = (".pdf", ".zip", ".gz", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".json", ".xml",
            ".mp4", ".mp3", ".webm", ".woff", ".woff2", ".ttf", ".eot", ".csv", ".doc", ".docx", ".xls", ".xlsx", ".exe", ".dmg")
RISKY_PATH = re.compile(r"(?i)(log[-_]?out|sign[-_]?out|delete|remove|unsubscribe|deactivate|cancel[-_]?(account|order)|"
                        r"checkout/(complete|confirm)|/purchase|/pay(ment)?\b|/buy\b|reset[-_]?password)")


def resolve_ips(host):
    try:
        return {ai[4][0].split("%")[0] for ai in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except (socket.gaierror, UnicodeError, OSError):
        return set()


def ip_is_public(ip):
    addr = ipaddress.ip_address(ip)
    if addr.version == 6:
        if addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        elif addr.sixtofour:
            addr = addr.sixtofour
        elif addr.teredo:
            return False
        elif addr in _NAT64:
            addr = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr.is_global and not addr.is_multicast and not addr.is_reserved and not addr.is_link_local and not addr.is_loopback


def validate_target(url, allow_private=False, allowed_hosts=None):
    """Return the cleaned URL, or raise UnsafeTarget with a user-facing reason."""
    url = (url or "").strip()
    if not url or len(url) > 2000 or re.search(r"[\s\x00-\x1f\\]", url):
        raise UnsafeTarget("Enter a valid web address (http:// or https://).")
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise UnsafeTarget("Only http:// and https:// addresses can be scanned.")
    if p.username or p.password:
        raise UnsafeTarget("Addresses containing a username or password are not allowed.")
    try:
        host = (p.hostname or "").rstrip(".").lower()
        port = p.port
    except ValueError:
        raise UnsafeTarget("The address has an invalid port.")
    if not host:
        raise UnsafeTarget("The address has no host name.")
    if port is not None and not 1 <= port <= 65535:
        raise UnsafeTarget("The address has an invalid port.")
    if allowed_hosts and host not in allowed_hosts:
        raise UnsafeTarget("This host is not on the scanner's allowlist.")
    ips = resolve_ips(host)
    if not ips:
        raise UnsafeTarget("The host name could not be resolved. Check the address and your connection.")
    if not allow_private and not all(ip_is_public(i) for i in ips):
        raise UnsafeTarget("This address points to a private, loopback, link-local or otherwise non-public network location, "
                           "so it cannot be scanned.")
    return urlunparse((p.scheme, p.netloc.lower(), p.path or "/", "", p.query, "")), host


class HostGuard:
    """Per-request destination check with a short cache (the browser resolves DNS itself, so we re-check every request)."""

    def __init__(self, allow_private=False, ttl=60):
        self.allow_private, self.ttl, self._cache, self.blocked = allow_private, ttl, {}, set()

    def ok(self, host):
        host = (host or "").rstrip(".").lower()
        hit = self._cache.get(host)
        if hit and time.monotonic() - hit[1] < self.ttl:
            return hit[0]
        ips = resolve_ips(host)
        good = bool(ips) and (self.allow_private or all(ip_is_public(i) for i in ips))
        self._cache[host] = (good, time.monotonic())
        if not good:
            self.blocked.add(host)
        return good


def origin_of(url):
    p = urlparse(url)
    port = p.port
    default = {"http": 80, "https": 443}.get(p.scheme)
    return f"{p.scheme}://{(p.hostname or '').lower()}" + (f":{port}" if port and port != default else "")


def normalize_url(url):
    url, _ = urldefrag(url)
    p = urlparse(url)
    q = sorted((k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k.lower() not in TRACKING_PARAMS)
    path = re.sub(r"/{2,}", "/", p.path or "/")
    return urlunparse((p.scheme.lower(), origin_of(url).split("://", 1)[1], path, "", urlencode(q), ""))


def shape_key(url):
    """Collapses query-string variants: same path + same parameter NAMES count as one shape."""
    p = urlparse(url)
    return (p.scheme, p.netloc, p.path, tuple(sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})))


def scrub_url(url, limit=500):
    """Keep the URL useful for reproduction but mask values of secret-looking query parameters."""
    p = urlparse(url or "")
    q = urlencode([(k, "[redacted]" if SENSITIVE_PARAMS.search(k) else v) for k, v in parse_qsl(p.query, keep_blank_values=True)])
    return urlunparse((p.scheme, p.netloc, p.path, "", q, ""))[:limit]


def crawlable(url, root_origin):
    """(ok, reason) for whether a discovered link should be queued."""
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        return False, "not a web page link"
    if origin_of(url) != root_origin:
        return False, "external link (not followed)"
    if p.path.lower().endswith(SKIP_EXT):
        return False, "non-HTML file"
    if RISKY_PATH.search(p.path):
        return False, "excluded: could change state (log out, delete, pay, ...)"
    return True, ""
