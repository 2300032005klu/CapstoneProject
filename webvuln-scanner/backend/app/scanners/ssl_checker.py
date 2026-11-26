"""TLS observations through the same scoped, bounded HTTP client as all modules."""
from app.schemas.finding import Finding
import datetime as dt
from urllib.parse import urljoin, urlsplit

from app.utils.http_client import SafeHttpClient


def check_target(client: SafeHttpClient, url: str) -> list[Finding]:
    if urlsplit(url).scheme == "http":
        return check_http_to_https_redirect(client, url)
    response, error = client.get(url)
    if error:
        if error == "TLS certificate verification failed.":
            return [Finding.create(module="ssl", url=url, title="TLS Certificate Verification Failed", evidence="The configured target's TLS certificate failed validation; check trust, expiry and hostname coverage.")]
        return []  # A transient connection failure does not establish missing HTTPS.
    cert = response.tls_certificate or {}
    if cert.get("notAfter"):
        expires = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days = (expires - dt.datetime.utcnow()).days
        if days < 30:
            return [Finding.create(module="ssl", url=url, title="SSL Certificate Expiring Soon", evidence=f"Certificate expires on {cert['notAfter']} ({days} days remaining).")]
    return []


def check_http_to_https_redirect(client: SafeHttpClient, http_url: str) -> list[Finding]:
    response, error = client.get(http_url, follow_redirects=False)
    if error or response is None:
        return []
    destination = urlsplit(urljoin(http_url, response.headers.get("location", "")))
    if response.status_code in {301, 302, 303, 307, 308} and destination.scheme == "https" and destination.hostname == urlsplit(http_url).hostname:
        return []  # Observe the redirect without contacting a different origin.
    return [Finding.create(module="ssl", url=http_url, title="HTTP to HTTPS Redirect Missing", evidence="The target's HTTP response did not advertise an HTTPS redirect to the same host.")]
