import re
from urllib.parse import urljoin, urlparse

_SECRET = re.compile(r"(?i)\b(authorization|password|passwd|pwd|token|secret|api[_-]?key|cookie|set-cookie|session)\b(\s*[:=]\s*)([^\s,;&'\"]+)")
_BEARER = re.compile(r"(?i)\bbearer\s+[a-z0-9._\-]+")


def redact(text, limit=8000):
    if text is None:
        return None
    text = _BEARER.sub("Bearer [redacted]", str(text))
    text = _SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    return text[:limit]


def valid_base_url(url, allowed_hosts=None):
    p = urlparse(url or "")
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return False
    return not allowed_hosts or p.hostname in allowed_hosts


def same_origin_url(base, path):
    """Resolve path against base and refuse anything that leaves the configured origin."""
    from .scenarios import ConfigError

    full = urljoin(base.rstrip("/") + "/", str(path).lstrip("/") if not re.match(r"^https?://", str(path)) else str(path))
    if urlparse(full).netloc != urlparse(base).netloc:
        raise ConfigError(f"Test path leaves the authorized target: {path}")
    return full
