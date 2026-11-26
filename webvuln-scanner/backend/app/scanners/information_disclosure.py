"""
Detects safe, passive information-disclosure indicators: fingerprinting
headers, verbose error messages, and stack traces in response bodies.
Does not attempt to obtain secrets or trigger errors beyond the normal
probes already sent by other modules.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from app.schemas.finding import Finding

FINGERPRINT_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]

STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)", re.I),
    re.compile(r"at\s+[\w.$]+\(.*\.java:\d+\)"),
    re.compile(r"Microsoft\.\w+Exception"),
    re.compile(r"in <module>|File \"[^\"]+\.py\", line \d+"),
    re.compile(r"org\.springframework\.\w+"),
    re.compile(r"Fatal error:.*on line \d+", re.I),
]

VERBOSE_ERROR_PATTERNS = [
    re.compile(r"\bwarning\b.*\bon line\b", re.I),
    re.compile(r"undefined index", re.I),
    re.compile(r"unhandled exception", re.I),
    re.compile(r"internal server error.*debug", re.I),
]


@dataclass
class InfoFinding:
    title: str
    evidence: str


def check_headers(url: str, headers: dict) -> list[Finding]:
    findings: list[InfoFinding] = []
    lower = {k.lower(): v for k, v in headers.items()}
    for h in FINGERPRINT_HEADERS:
        if h in lower and lower[h]:
            title = "Information Disclosure - Server Header" if h == "server" else "Information Disclosure - Technology Header"
            findings.append(InfoFinding(title, f"Response from {url} included header '{h}: {lower[h]}'."))
    return [Finding.from_detection("info", finding, url=url) for finding in findings]


def check_body(url: str, body: str) -> list[Finding]:
    findings: list[InfoFinding] = []
    if not body:
        return findings

    for pattern in STACK_TRACE_PATTERNS:
        m = pattern.search(body)
        if m:
            snippet = body[max(0, m.start() - 30): m.end() + 30].replace("\n", " ").strip()
            findings.append(InfoFinding("Information Disclosure - Stack Trace", f"Response from {url} contained a stack trace pattern: \"{snippet}\""))
            break  # one is enough evidence per page

    for pattern in VERBOSE_ERROR_PATTERNS:
        m = pattern.search(body)
        if m:
            snippet = body[max(0, m.start() - 30): m.end() + 30].replace("\n", " ").strip()
            findings.append(InfoFinding("Information Disclosure - Verbose Error", f"Response from {url} contained a verbose error message: \"{snippet}\""))
            break

    return [Finding.from_detection("info", finding, url=url) for finding in findings]
