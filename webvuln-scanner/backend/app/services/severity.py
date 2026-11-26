"""
Centralized, rule-based severity engine. Every scanner module calls into
this rather than inventing its own severity ad hoc, so ratings stay
consistent across the whole platform.
"""
from __future__ import annotations

from app.models.vulnerability import Confidence, Severity

# type -> default (severity, confidence) baseline. Individual scanners may
# pass evidence-based overrides (e.g. XSS confidence upgraded when the
# marker reflects unescaped in a <script> context).
_BASELINE: dict[str, tuple[Severity, Confidence]] = {
    "Broken Object-Level Authorization": (Severity.HIGH, Confidence.HIGH),
    "SQL Injection": (Severity.HIGH, Confidence.MEDIUM),
    "Reflected XSS": (Severity.HIGH, Confidence.MEDIUM),
    "Missing Content-Security-Policy": (Severity.MEDIUM, Confidence.HIGH),
    "Missing Strict-Transport-Security": (Severity.MEDIUM, Confidence.HIGH),
    "Missing X-Content-Type-Options": (Severity.LOW, Confidence.HIGH),
    "Missing X-Frame-Options": (Severity.MEDIUM, Confidence.HIGH),
    "Missing Referrer-Policy": (Severity.LOW, Confidence.HIGH),
    "Missing Permissions-Policy": (Severity.LOW, Confidence.HIGH),
    "Cookie Missing Secure Flag": (Severity.MEDIUM, Confidence.HIGH),
    "Cookie Missing HttpOnly Flag": (Severity.MEDIUM, Confidence.HIGH),
    "Cookie Missing SameSite Attribute": (Severity.LOW, Confidence.HIGH),
    "SSL Certificate Expired": (Severity.CRITICAL, Confidence.HIGH),
    "SSL Certificate Expiring Soon": (Severity.MEDIUM, Confidence.HIGH),
    "SSL Hostname Mismatch": (Severity.HIGH, Confidence.HIGH),
    "TLS Certificate Verification Failed": (Severity.HIGH, Confidence.HIGH),
    "HTTPS Not Available": (Severity.HIGH, Confidence.HIGH),
    "HTTP to HTTPS Redirect Missing": (Severity.MEDIUM, Confidence.HIGH),
    "Information Disclosure - Server Header": (Severity.LOW, Confidence.HIGH),
    "Information Disclosure - Technology Header": (Severity.LOW, Confidence.HIGH),
    "Information Disclosure - Verbose Error": (Severity.MEDIUM, Confidence.MEDIUM),
    "Information Disclosure - Stack Trace": (Severity.MEDIUM, Confidence.HIGH),
    "Directory Listing Enabled": (Severity.MEDIUM, Confidence.HIGH),
    "Exposed Sensitive Path": (Severity.MEDIUM, Confidence.MEDIUM),
    "Robots.txt Discloses Sensitive Paths": (Severity.INFO, Confidence.HIGH),
}


def get_baseline(vuln_type: str) -> tuple[Severity, Confidence]:
    return _BASELINE.get(vuln_type, (Severity.INFO, Confidence.LOW))


def severity_rank(sev: Severity | str) -> int:
    order = {
        Severity.CRITICAL.value: 5,
        Severity.HIGH.value: 4,
        Severity.MEDIUM.value: 3,
        Severity.LOW.value: 2,
        Severity.INFO.value: 1,
    }
    key = sev.value if isinstance(sev, Severity) else sev
    return order.get(key, 0)
