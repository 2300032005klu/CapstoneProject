"""Bounded lab HTTP transport. Every hop is authorized, scoped and DNS-pinned."""
from __future__ import annotations

import time
import ssl
from dataclasses import dataclass
from threading import Lock
from urllib.parse import urljoin

import httpx

from app.config import settings
from app.utils.url_utils import same_origin
from app.utils.validation import validate_target_url


class ScanStopped(RuntimeError):
    """Control-flow signal: cancellation or a scan-wide limit was reached."""


@dataclass
class SafeResponse:
    url: str
    status_code: int
    headers: httpx.Headers | dict
    text: str
    elapsed_ms: float
    content_type: str = ""
    truncated: bool = False
    tls_certificate: dict | None = None


class RateLimiter:
    def __init__(self, requests_per_second: float):
        self._min_interval = 1.0 / requests_per_second if requests_per_second > 0 else 0
        self._lock = Lock()
        self._last_call = 0.0

    def wait(self):
        with self._lock:
            delay = self._min_interval - (time.monotonic() - self._last_call)
            if delay > 0:
                time.sleep(delay)
            self._last_call = time.monotonic()


class PinnedTransport(httpx.HTTPTransport):
    """Connect to the validated address while retaining Host and TLS SNI."""
    def handle_request(self, request: httpx.Request) -> httpx.Response:
        pinned = httpx.Request(
            request.method,
            request.url.copy_with(host=request.extensions["validated_ip"]),
            headers=request.headers,
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": request.url.host},
        )
        return super().handle_request(pinned)


class RequestBudget:
    """One sequential worker's limits, shared by all its isolated target sessions."""
    def __init__(self, rate, max_requests):
        self.limiter = RateLimiter(rate)
        self.max_requests = max_requests
        self.deadline = time.monotonic() + settings.MAX_SCAN_SECONDS
        self.request_count = 0
        self.error_count = 0


class SafeHttpClient:
    def __init__(self, timeout=None, requests_per_second=None, *, target_url=None,
                 max_requests=None, should_cancel=None, transport=None, budget=None, ca_file=None):
        self.timeout = min(timeout or settings.REQUEST_TIMEOUT_DEFAULT, 30.0)
        rate = settings.REQUESTS_PER_SECOND if requests_per_second is None else requests_per_second
        self.budget = budget or RequestBudget(rate, max_requests or settings.MAX_REQUESTS_PER_SCAN)
        self.limiter = self.budget.limiter
        self.target_url = target_url
        self.max_requests = self.budget.max_requests
        self.should_cancel = should_cancel or (lambda: False)
        self.deadline = self.budget.deadline
        self.cookie_responses = {}
        self.client = httpx.Client(
            timeout=self.timeout, follow_redirects=False, trust_env=False,
            transport=transport or PinnedTransport(verify=ssl.create_default_context(cafile=ca_file) if ca_file else True, retries=0),
            headers={"User-Agent": "EduVulnScanner/1.0 (authorized-security-testing)", "Accept-Encoding": "identity"},
        )

    @property
    def request_count(self):
        return self.budget.request_count

    @property
    def error_count(self):
        return self.budget.error_count

    def checkpoint(self):
        if self.should_cancel():
            raise ScanStopped("Scan cancelled.")
        if time.monotonic() >= self.deadline:
            raise ScanStopped("Scan duration limit reached.")

    def request(self, method, url, data=None, params=None, *, follow_redirects=True):
        response, error = self._request(method, url, data, params, follow_redirects=follow_redirects)
        if error:
            self.budget.error_count += 1
        return response, error

    def _request(self, method, url, data=None, params=None, *, follow_redirects=True):
        method = method.upper()
        if method not in {"GET", "POST"}:
            return None, "Only GET and POST requests are supported."
        for hop in range(settings.MAX_REDIRECTS + 1):
            self.checkpoint()
            if self.request_count >= self.max_requests:
                raise ScanStopped("Scan request limit reached.")
            if self.target_url and not same_origin(url, self.target_url):
                return None, "Request blocked: outside the scan's exact origin."
            validation = validate_target_url(url)
            if not validation.allowed:
                return None, f"Request blocked: {validation.reason}"
            if self.target_url is None:
                self.target_url = url
            self.limiter.wait()
            self.checkpoint()
            start = time.monotonic()
            try:
                # httpx replaces a URL query when params are supplied; retain unrelated keys.
                if params is not None:
                    params = httpx.QueryParams(httpx.URL(url).query).merge(params)
                request = self.client.build_request(method, url, data=data, params=params)
                request.extensions["validated_ip"] = validation.resolved_ips[0]
                self.budget.request_count += 1  # includes all identities, failures and redirect hops
                resp = self.client.send(request, stream=True)
                try:
                    if resp.headers.get("set-cookie"):
                        self.cookie_responses[(str(resp.url), method)] = resp.headers
                    if follow_redirects and resp.status_code in {301, 302, 303, 307, 308} and resp.headers.get("location"):
                        if hop == settings.MAX_REDIRECTS:
                            return None, "Redirect limit reached."
                        url = urljoin(str(resp.url), resp.headers["location"])
                        params = None
                        if resp.status_code == 303 or (method == "POST" and resp.status_code in {301, 302}):
                            method, data = "GET", None
                        continue  # validate the next hop before sending anything
                    raw = bytearray()
                    if resp.headers.get("content-encoding", "identity").lower() != "identity":
                        return None, "Encoded response rejected: target must honor Accept-Encoding: identity for bounded lab scanning."
                    # A Connection: close response may dispose its socket at end-of-body.
                    stream = resp.extensions.get("network_stream")
                    tls = stream.get_extra_info("ssl_object") if stream else None
                    certificate = tls.getpeercert() if tls else None
                    truncated = False
                    for chunk in resp.iter_bytes(chunk_size=8192):
                        self.checkpoint()
                        remaining = settings.MAX_RESPONSE_BYTES - len(raw)
                        raw.extend(chunk[:remaining])
                        if len(raw) >= settings.MAX_RESPONSE_BYTES:
                            truncated = True
                            break
                    try:
                        body = raw.decode(resp.encoding or "utf-8", errors="replace")
                    except LookupError:
                        body = raw.decode("utf-8", errors="replace")
                    return SafeResponse(
                        str(resp.url), resp.status_code, resp.headers, body,
                        (time.monotonic() - start) * 1000,
                        resp.headers.get("content-type", ""), truncated,
                        certificate,
                    ), None
                finally:
                    resp.close()
            except ScanStopped:
                raise
            except httpx.TimeoutException:
                return None, "Request timed out."
            except httpx.ConnectError as exc:
                if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                    return None, "TLS certificate verification failed."
                return None, "Connection refused or DNS failure."
            except (httpx.HTTPError, ValueError, OSError) as exc:
                return None, f"Request error: {type(exc).__name__}"
        return None, "Redirect limit reached."

    def get(self, url, params=None, **kwargs):
        return self.request("GET", url, params=params, **kwargs)

    def post(self, url, data=None):
        return self.request("POST", url, data=data)

    def close(self):
        self.client.close()
