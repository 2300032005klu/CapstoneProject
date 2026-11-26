"""
Inspects Set-Cookie headers for the Secure / HttpOnly / SameSite
attributes. Sensitive cookie values are always masked before being stored
or shown in evidence/reports.
"""
from __future__ import annotations

from dataclasses import dataclass
from app.schemas.finding import Finding
from http.cookies import SimpleCookie

from app.utils.logging import mask_cookie_value


@dataclass
class CookieFinding:
    title: str
    evidence: str
    cookie_name: str


def _parse_set_cookie_headers(raw_headers) -> list[str]:
    """httpx folds multiple Set-Cookie headers; try to recover individual
    cookie strings by splitting on the pattern of a new 'name=' after a
    prior attribute list. Falls back to treating the whole value as one
    cookie if splitting isn't confidently possible."""
    if hasattr(raw_headers, "get_list"):
        return raw_headers.get_list("set-cookie")
    if isinstance(raw_headers, dict):
        value = raw_headers.get("set-cookie") or raw_headers.get("Set-Cookie")
    else:
        value = raw_headers
    if not value:
        return []
    # Simple heuristic split on "," followed by a token and "=" that isn't
    # inside an Expires date (which also contains commas).
    parts = []
    buf = ""
    segments = value.split(",")
    for seg in segments:
        if buf and "=" in seg and not seg.strip().lower().startswith(("expires", "path", "domain", "samesite", "max-age")):
            parts.append(buf)
            buf = seg
        else:
            buf = f"{buf},{seg}" if buf else seg
    if buf:
        parts.append(buf)
    return [p.strip() for p in parts if p.strip()]


def check_cookies(url: str, headers: dict) -> list[Finding]:
    findings: list[CookieFinding] = []
    raw_cookie_strings = _parse_set_cookie_headers(headers)

    for cookie_str in raw_cookie_strings:
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(cookie_str)
        except Exception:  # noqa: BLE001
            continue

        for name, morsel in jar.items():
            masked_val = mask_cookie_value(morsel.value)
            has_secure = bool(morsel["secure"])
            has_httponly = bool(morsel["httponly"])
            samesite = morsel["samesite"]

            if not has_secure:
                findings.append(
                    CookieFinding(
                        title="Cookie Missing Secure Flag",
                        evidence=f"Cookie '{name}' (value: {masked_val}) set by {url} lacks the Secure attribute.",
                        cookie_name=name,
                    )
                )
            if not has_httponly:
                findings.append(
                    CookieFinding(
                        title="Cookie Missing HttpOnly Flag",
                        evidence=f"Cookie '{name}' (value: {masked_val}) set by {url} lacks the HttpOnly attribute.",
                        cookie_name=name,
                    )
                )
            if not samesite:
                findings.append(
                    CookieFinding(
                        title="Cookie Missing SameSite Attribute",
                        evidence=f"Cookie '{name}' (value: {masked_val}) set by {url} does not specify SameSite.",
                        cookie_name=name,
                    )
                )

    return [Finding.from_detection("cookies", finding, url=url) for finding in findings]
