"""
Safe, educational, error-based SQL injection detector.

Approach:
  1. Record a baseline response for the parameter with its original/benign value.
  2. Send a small set of syntax-breaking quotes -- no destructive/extraction payloads.
  3. Compare each probe response against the baseline and against known
     database error-message signatures.
  4. Require a new SQL signature to repeat after a successful benign control.

This intentionally does NOT attempt UNION-based extraction, blind timing
attacks beyond a light sanity check, or any data modification.
"""
from __future__ import annotations

import re
from app.schemas.finding import Finding

from app.utils.http_client import SafeHttpClient

# Controlled, non-destructive probe payloads.
PAYLOADS = [
    "'",
    "\"",
    "')",
    "\")",
    "1'",
    "1\"",
]

# (database, regex) error signatures. Kept intentionally recognizable and
# well-documented rather than exhaustive.
ERROR_SIGNATURES: list[tuple[str, re.Pattern]] = [
    ("MySQL", re.compile(r"you have an error in your sql syntax|mysqli_sql_exception", re.I)),
    ("PostgreSQL", re.compile(r"pg_query\(\)|postgresql.*error|syntax error at or near", re.I)),
    ("SQLite", re.compile(r"sqlite3\.OperationalError|sqlite_error|near \".+\": syntax error", re.I)),
    ("Microsoft SQL Server", re.compile(r"unclosed quotation mark|microsoft ole db provider|sql server.*error|System\.Data\.SqlClient", re.I)),
    ("Oracle", re.compile(r"ora-\d{4,5}|oracle error", re.I)),
    ("Generic", re.compile(r"SQLSTATE\[[0-9A-Z]{5}\]", re.I)),
]


def _find_signature(text: str) -> str | None:
    for db_name, pattern in ERROR_SIGNATURES:
        if pattern.search(text):
            return db_name
    return None


def test_parameter(
    client: SafeHttpClient,
    url: str,
    method: str,
    param_name: str,
    all_params: dict[str, str],
) -> Finding | None:
    """Tests a single parameter across all PAYLOADS. all_params provides
    benign default values for the other parameters on the same form so the
    request stays well-formed."""

    baseline_params = dict(all_params)
    if method == "GET":
        resp, err = client.get(url, params=baseline_params)
    else:
        resp, err = client.post(url, data=baseline_params)
    if err or resp is None or resp.truncated or resp.status_code >= 400:
        return None
    baseline_text = resp.text
    baseline_sig = _find_signature(baseline_text)

    for payload in PAYLOADS:
        test_params = dict(all_params)
        test_params[param_name] = payload

        if method == "GET":
            resp, err = client.get(url, params=test_params)
        else:
            resp, err = client.post(url, data=test_params)

        if err or resp is None or resp.truncated:
            continue

        sig = _find_signature(resp.text)
        if sig and sig != baseline_sig:
            # A transient error or generally broken page is not reproducible input evidence.
            send = (lambda values: client.get(url, params=values)) if method == "GET" else (lambda values: client.post(url, data=values))
            control, control_error = send(baseline_params)
            if (control_error or control is None or control.truncated or control.status_code >= 400
                    or _find_signature(control.text) != baseline_sig):
                return None
            repeated, repeat_error = send(test_params)
            if (repeat_error or repeated is None or repeated.truncated or repeated.status_code != resp.status_code
                    or _find_signature(repeated.text) != sig):
                continue
            snippet = _extract_snippet(resp.text, sig)
            return Finding.create(
                module="sqli", title="SQL Injection",
                url=url,
                parameter=param_name,
                method=method,
                evidence=(
                    f"Submitting a controlled probe value to parameter '{param_name}' produced a "
                    f"{sig} error signature twice, absent from the successful baseline and interleaved benign control. "
                    f"Example evidence: \"{snippet}\""
                ),
            )
    return None


def _extract_snippet(text: str, sig_db: str) -> str:
    for db_name, pattern in ERROR_SIGNATURES:
        if db_name == sig_db:
            m = pattern.search(text)
            if m:
                start = max(0, m.start() - 40)
                end = min(len(text), m.end() + 40)
                return text[start:end].strip().replace("\n", " ")
    return ""
