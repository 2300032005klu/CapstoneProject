"""
Safe reflected-XSS detector.

Uses a harmless, uniquely-identifiable marker string (no <script>,
no cookie-stealing, no persistence) and checks whether it is reflected
back in the response UNESCAPED. This demonstrates the presence of an
output-encoding gap without actually executing any script or causing
harm.
"""
from __future__ import annotations

import random
import string
from bs4 import BeautifulSoup
from app.schemas.finding import Finding

from app.utils.http_client import SafeHttpClient


def _make_marker() -> str:
    rand_id = "".join(random.choices(string.ascii_uppercase + string.digits, k=8))
    return f"XSS_TEST_{rand_id}"


def unsafe_html_context(body: str, marker: str) -> bool:
    """A parsed marker element in ordinary HTML, not an inert/text/attribute context.

    This demonstrates HTML injection, not JavaScript execution. Script-string and
    attribute breakout analysis are deliberately outside this small detector.
    """
    soup = BeautifulSoup(body, "html.parser")
    inert = {"textarea", "title", "script", "style", "template", "noscript", "xmp", "iframe", "noembed", "plaintext"}
    return any(not any(parent.name in inert for parent in element.parents)
               for element in soup.find_all(marker.lower()))


def test_parameter(
    client: SafeHttpClient,
    url: str,
    method: str,
    param_name: str,
    all_params: dict[str, str],
) -> Finding | None:
    marker = _make_marker()
    # A benign HTML-context probe: wraps the marker in characters that would
    # need encoding if reflected unsafely, without constituting a working
    # exploit (no event handlers, no script execution).
    probe = f"<{marker}>\"'"

    test_params = dict(all_params)
    test_params[param_name] = probe

    if method == "GET":
        resp, err = client.get(url, params=test_params)
    else:
        resp, err = client.post(url, data=test_params)

    if (err or resp is None or resp.truncated or resp.status_code != 200
            or resp.content_type.split(";", 1)[0].strip().lower() != "text/html"):
        return None

    body = resp.text

    # Reflected AND unescaped: the raw "<XSS_TEST_xxx>" appears verbatim.
    if f"<{marker}>" in body and unsafe_html_context(body, marker):
        return Finding.create(
            module="xss", title="Reflected XSS",
            url=url,
            parameter=param_name,
            method=method,
            evidence=(
                f"Controlled test marker '{marker}' was reflected in the HTML response without "
                f"expected encoding (raw '<{marker}>' tag delimiters were preserved), indicating "
                "a parsed element outside inert/text-only contexts. This is potential XSS based on "
                "HTML injection; no script execution was attempted or proven."
            ),
        )

    # Reflected as raw marker text only (no angle brackets) -- informational
    # only, not reported as XSS since encoding could not be evaluated confidently.
    return None
