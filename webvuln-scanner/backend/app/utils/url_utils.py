"""
URL normalization and scope-checking helpers used by the crawler to stay
within the authorized target and avoid duplicate work.
"""
from __future__ import annotations

from urllib.parse import urldefrag, urljoin, urlparse, urlunparse


def normalize_url(url: str) -> str:
    """Remove fragments, normalize trailing slashes / default ports."""
    url, _frag = urldefrag(url)
    parsed = urlparse(url)

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()

    # Strip default ports
    if netloc.endswith(":80") and scheme == "http":
        netloc = netloc[: -len(":80")]
    if netloc.endswith(":443") and scheme == "https":
        netloc = netloc[: -len(":443")]

    path = parsed.path or "/"
    # Collapse duplicate slashes but keep it simple/safe
    while "//" in path:
        path = path.replace("//", "/")

    normalized = urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))
    return normalized


def resolve_link(base_url: str, link: str) -> str | None:
    """Resolve a possibly-relative link against a base URL. Returns None for
    non-http(s) schemes (mailto:, tel:, javascript:, etc.)."""
    if not link:
        return None
    link = link.strip()
    lowered = link.lower()
    if lowered.startswith(("mailto:", "tel:", "javascript:", "data:", "ftp:", "file:")):
        return None
    try:
        joined = urljoin(base_url, link)
        parsed = urlparse(joined)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
            return None
        _ = parsed.port
        return normalize_url(joined)
    except ValueError:
        return None


def same_origin(url: str, target_url: str) -> bool:
    """Match scheme, hostname AND effective port; reject credentialed URLs."""
    def origin(value):
        p = urlparse(value)
        if p.scheme not in ("http", "https") or not p.hostname or p.username is not None:
            raise ValueError("Invalid origin")
        return p.scheme, p.hostname.lower(), p.port or (443 if p.scheme == "https" else 80)
    try:
        return origin(url) == origin(target_url)
    except ValueError:
        return False


def same_scope(url: str, target_hostname: str) -> bool:
    """True if url's hostname matches the target's hostname (case-insensitive).
    This keeps the crawler from wandering off to third-party domains."""
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return False
    return host.lower() == target_hostname.lower()


def get_hostname(url: str) -> str | None:
    try:
        return urlparse(url).hostname
    except ValueError:
        return None
