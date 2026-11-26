from unittest.mock import Mock

import httpx
import pytest

from app.config import settings
from app.scanners import directory_exposure, sql_injection, xss, cookie_checker
from app.schemas.finding import Finding
from app.services.crawler import crawl
from app.services.form_detector import extract_forms
from app.utils import validation
from app.utils.http_client import SafeHttpClient, SafeResponse
from app.utils.url_utils import same_origin


@pytest.mark.parametrize("url", [
    "http://localhost:bad/", "http://localhost:65536/", "http://localhost:0/",
    "http://u:p@localhost/", "http://[::1", "http://localhost\\@example.com/",
    "http://localhost/\n", "http://192.168.1.5/",
])
def test_rejects_malformed_or_unapproved_targets(url):
    assert not validation.validate_target_url(url).allowed


@pytest.mark.parametrize("ip", ["8.8.8.8", "169.254.169.254", "224.0.0.1", "0.0.0.0", "::", "::ffff:169.254.169.254"])
def test_explicit_allowlist_cannot_authorize_public_or_metadata(monkeypatch, ip):
    monkeypatch.setattr(settings, "AUTHORIZED_TARGETS", "lab.test")
    monkeypatch.setattr(validation, "_resolve_all", lambda _: [ip])
    assert not validation.validate_target_url("http://lab.test/").allowed


def test_mixed_dns_and_failed_resolution_rejected(monkeypatch):
    monkeypatch.setattr(settings, "AUTHORIZED_TARGETS", "lab.test")
    for ips in [[], ["127.0.0.1", "8.8.8.8"]]:
        monkeypatch.setattr(validation, "_resolve_all", lambda _: ips)
        assert not validation.validate_target_url("http://lab.test/").allowed


def test_crawler_duplicates_do_not_starve_other_links():
    requested = []
    def handler(request):
        requested.append(str(request.url))
        body = '<a href="/a">a</a>' * 10 + '<a href="/b?q=1">b</a><a href="http://localhost:9999/">off</a>'
        return httpx.Response(200, text=body if request.url.path == "/" else "done", headers={"content-type": "text/html"})
    client = SafeHttpClient(requests_per_second=0, transport=httpx.MockTransport(handler))
    result = crawl("http://localhost/", 1, 3, client)
    assert [p.url for p in result.pages] == ["http://localhost/", "http://localhost/a", "http://localhost/b?q=1"]
    assert len(requested) == 3
    client.close()


def test_forms_reject_external_actions_and_deduplicate():
    form = '<form action="/search" method="post"><input name="q"><input name="ignore" disabled></form>'
    forms = extract_forms("http://localhost/", form * 2 + '<form action="http://localhost:8000/"><input name="x"></form>')
    assert len(forms) == 1 and forms[0].method == "POST"
    assert [p.name for p in forms[0].parameters] == ["q"]
    assert not same_origin("https://localhost/", "http://localhost/")


def test_sqli_requires_working_baseline():
    client = Mock()
    client.get.return_value = (None, "offline")
    assert sql_injection.test_parameter(client, "http://localhost/", "GET", "q", {"q": ""}) is None
    assert client.get.call_count == 1


def test_xss_html_only_and_common_contract(monkeypatch):
    monkeypatch.setattr(xss, "_make_marker", lambda: "XSS_TEST_FIXED")
    response = SafeResponse("http://localhost/", 200, {}, '<XSS_TEST_FIXED>', 1, "application/json")
    client = Mock()
    client.get.return_value = (response, None)
    assert xss.test_parameter(client, response.url, "GET", "q", {}) is None
    response.content_type = "text/html"
    finding = xss.test_parameter(client, response.url, "GET", "q", {})
    common = Finding.from_detection("xss", finding, vuln_type="Reflected XSS")
    assert common.scanner_module == "xss" and common.status == "Potential"
    assert common.remediation and common.created_at and common.evidence
    response.text = '&lt;XSS_TEST_FIXED&gt;'
    assert xss.test_parameter(client, response.url, "GET", "q", {}) is None


def test_directory_login_and_soft_404_are_not_exposure():
    client = Mock()
    client.get.return_value = (SafeResponse("http://localhost/login", 200, {}, "Login", 1, "text/html"), None)
    assert directory_exposure.check_common_paths(client, "http://localhost/deep?q=1")[0] == []
    assert client.get.call_args_list[0].args[0] == "http://localhost/robots.txt"


def test_multiple_cookies_keep_independent_attributes():
    headers = httpx.Headers([
        ("set-cookie", "secure=secret; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 01 Jan 2030 00:00:00 GMT"),
        ("set-cookie", "weak=secret; Path=/"),
    ])
    findings = cookie_checker.check_cookies("http://localhost/", headers)
    assert len(findings) == 3
    assert all(f.cookie_name == "weak" for f in findings)
