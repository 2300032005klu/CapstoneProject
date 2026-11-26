"""
Checks presence of important HTTP security response headers.

HTTPS-only headers (currently just HSTS) are only flagged as missing when
the response was actually served over HTTPS, since HSTS is meaningless
over plain HTTP.
"""
from __future__ import annotations

from dataclasses import dataclass
from app.schemas.finding import Finding

REQUIRED_HEADERS: dict[str, str] = {
    "content-security-policy": "Missing Content-Security-Policy",
    "x-content-type-options": "Missing X-Content-Type-Options",
    "x-frame-options": "Missing X-Frame-Options",
    "referrer-policy": "Missing Referrer-Policy",
    "permissions-policy": "Missing Permissions-Policy",
}

HTTPS_ONLY_HEADERS: dict[str, str] = {
    "strict-transport-security": "Missing Strict-Transport-Security",
}


@dataclass
class HeaderFinding:
    title: str
    evidence: str


def check_headers(url: str, headers: dict) -> list[Finding]:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    findings: list[HeaderFinding] = []

    for header, title in REQUIRED_HEADERS.items():
        if header == "x-frame-options" and any(
            part.strip().lower().startswith("frame-ancestors ")
            for part in lower_headers.get("content-security-policy", "").split(";")
        ):
            continue
        if header not in lower_headers:
            findings.append(
                HeaderFinding(
                    title=title,
                    evidence=f"Response from {url} did not include the '{header}' header.",
                )
            )

    if url.lower().startswith("https://"):
        for header, title in HTTPS_ONLY_HEADERS.items():
            if header not in lower_headers:
                findings.append(
                    HeaderFinding(
                        title=title,
                        evidence=f"HTTPS response from {url} did not include the '{header}' header.",
                    )
                )

    return [Finding.from_detection("headers", finding, url=url) for finding in findings]
