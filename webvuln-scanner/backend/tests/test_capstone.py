import json
from pathlib import Path
import secrets
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.config import settings
from app.main import app
from app.models.form import Parameter
from app.models.scan import Scan, ScanStatus
from app.models.scan_log import ScanLog
from app.models.vulnerability import Vulnerability
from app.schemas.finding import Finding
from app.schemas.target_profile import TargetProfile, load_target_profile
from app.scanners import access_control, cookie_checker, directory_exposure, information_disclosure, security_headers, sql_injection, ssl_checker, xss
from app.services import scanner
from app.services.evaluation import compare_fixtures
from app.services.form_detector import extract_forms
from app.services.form_replay import FormReplayClient, FormReplayError
from app.services.target_session import TargetSessionError, TargetSessions, verify_identity
from app.utils.http_client import SafeHttpClient, SafeResponse, ScanStopped
from lab.fixtures import create_fixture_app
from tests.test_backend import backend, auth  # reuse existing isolated database/API fixtures

LAB = Path(__file__).resolve().parents[1] / "lab"
ORACLE = json.loads((LAB / "oracle.json").read_text())
ORIGIN = "http://127.0.0.1:5010"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    credentials = {}
    for identity, suffix in [("1", "A"), ("2", "B")]:
        credentials[identity] = {"username": "fixture-" + secrets.token_hex(4), "password": secrets.token_urlsafe(20)}
        monkeypatch.setenv("LAB_USER_" + suffix, credentials[identity]["username"])
        monkeypatch.setenv("LAB_PASSWORD_" + suffix, credentials[identity]["password"])
    fixture_app = create_fixture_app(credentials)
    profiles = json.loads((LAB / "target_profiles.example.json").read_text())
    path = tmp_path / "profiles.json"
    path.write_text(json.dumps(profiles))
    monkeypatch.setattr(settings, "TARGET_PROFILES_FILE", str(path))
    profile = load_target_profile("capstone", ORIGIN)
    clients = []
    def factory(**kwargs):
        kwargs.setdefault("target_url", ORIGIN)
        client = SafeHttpClient(**kwargs, requests_per_second=0, transport=httpx.WSGITransport(fixture_app))
        clients.append(client)
        return client
    primary = factory()
    sessions = TargetSessions(profile, primary, lambda: factory(budget=primary.budget))
    yield fixture_app, profile, sessions, factory, credentials
    for client in clients:
        client.close()


@pytest.mark.parametrize("case", ORACLE, ids=lambda case: case["case_id"])
def test_independent_ground_truth(case, lab):
    _, profile, sessions, _, _ = lab
    if case["module"] == "access":
        check = next(c for c in profile.access_checks if c.case_id == case["case_id"])
        findings = access_control.check_access(sessions, check)
    else:
        client = sessions.get("user_a")
        url = ORIGIN + case["path"]
        response, error = client.get(url)
        assert not error
        form = extract_forms(url, response.text)[0]
        values = {p.name: p.default_value or "" for p in form.parameters}
        detector = xss if case["module"] == "xss" else sql_injection
        finding = detector.test_parameter(FormReplayClient(client, url, form), url, form.method, "q", values)
        findings = [finding] if finding else []
    assert bool(findings) == case["expected_vulnerable"]
    for finding in findings:
        assert isinstance(finding, Finding)
        assert finding.type == case["finding_type"] and finding.remediation and finding.created_at
        assert finding.scanner_module == case["module"]


def test_o2_api_database_reports_and_oracle(backend, lab, monkeypatch):
    api, sessions, _ = backend
    _, _, _, factory, credentials = lab
    monkeypatch.setattr(scanner, "SafeHttpClient", factory)
    headers = auth(api)
    response = api.post("/api/scans", headers=headers, json={"name": "O2", "target_url": ORIGIN + "/",
                        "target_profile": "capstone", "modules": ["xss", "sqli", "access"], "max_depth": 1})
    assert response.status_code == 201, response.text
    scan_id = response.json()["id"]
    api.post(f"/api/scans/{scan_id}/start", headers=headers).raise_for_status()
    scan = api.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert scan["status"] == "COMPLETED", scan
    findings = api.get(f"/api/scans/{scan_id}/vulnerabilities", headers=headers).json()
    outcome = compare_fixtures(ORACLE, findings, scan_completed=True, executed_modules=scan["modules"].split(","))
    assert outcome["counts"] == {"TP": 3, "FP": 0, "TN": 3, "FN": 0, "INCOMPLETE": 0}
    access = next(f for f in findings if f["scanner_module"] == "access")
    assert access["severity"] == "High" and access["confidence"] == "High" and access["status"] == "Observed"
    assert "ownership" in access["remediation"] and access["scan_id"] == scan_id
    html = api.get(f"/api/scans/{scan_id}/report", headers=headers)
    assert html.status_code == 200 and "Broken Object-Level Authorization" in html.text
    assert api.get(f"/api/scans/{scan_id}/report/pdf", headers=headers).content.startswith(b"%PDF")
    with sessions() as db:
        assert db.execute(text("PRAGMA foreign_key_check")).all() == []
        assert all(not p.default_value for p in db.query(Parameter).filter(Parameter.input_type == "hidden"))
        serialized = json.dumps(findings) + html.text + json.dumps(api.get(f"/api/scans/{scan_id}/logs", headers=headers).json())
        for credential in credentials.values():
            assert credential["password"] not in serialized
        assert "LAB_PRIVATE_RESOURCE_2" not in serialized


def test_target_sessions_are_distinct_and_cookie_state_persists(lab):
    _, profile, sessions, _, _ = lab
    a, b = sessions.get("user_a"), sessions.get("user_b")
    assert a.client.cookies != b.client.cookies
    assert a.budget is b.budget
    verify_identity(a, profile, "user_a")
    verify_identity(b, profile, "user_b")
    assert a.get(ORIGIN + "/ac/safe/2")[0].status_code == 403
    assert b.get(ORIGIN + "/ac/safe/2")[0].status_code == 200


def test_invalid_authentication_fails_before_crawl(backend, lab, monkeypatch):
    api, _, _ = backend
    fixture_app, _, _, factory, _ = lab
    monkeypatch.setenv("LAB_PASSWORD_A", secrets.token_urlsafe(20))
    monkeypatch.setattr(scanner, "SafeHttpClient", factory)
    fixture_app.extensions["fixture_requests"].clear()
    headers = auth(api)
    response = api.post("/api/scans", headers=headers, json={"name": "bad login", "target_url": ORIGIN + "/",
                        "target_profile": "capstone", "modules": ["access"]})
    scan_id = response.json()["id"]
    api.post(f"/api/scans/{scan_id}/start", headers=headers)
    scan = api.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert scan["status"] == "FAILED" and "authentication failed" in scan["error_message"]
    assert scan["findings_count"] == 0
    assert fixture_app.extensions["fixture_requests"] == [("GET", "/session/login"), ("POST", "/session/login")]


def test_profile_scope_and_required_cases(backend, lab):
    api, _, _ = backend
    headers = auth(api)
    for payload in [
        {"target_url": ORIGIN, "modules": ["access"]},
        {"target_url": "http://127.0.0.1:9999", "target_profile": "capstone"},
        {"target_url": ORIGIN, "target_profile": "unknown"},
    ]:
        assert api.post("/api/scans", headers=headers, json={"name": "bad scope", **payload}).status_code == 400


def test_csrf_rotates_and_hidden_fields_are_preserved(lab):
    _, _, sessions, _, _ = lab
    client = sessions.get("user_a")
    url = ORIGIN + "/inj/safe"
    form = extract_forms(url, client.get(url)[0].text)[0]
    values = {p.name: p.default_value or "" for p in form.parameters}
    assert client.post(url, data={"q": "book"})[0].status_code == 403
    replay = FormReplayClient(client, url, form)
    for _ in range(3):
        response, error = replay.post(url, data=values)
        assert not error and response.status_code == 200 and json.loads(response.text)["matches"] == 1


def test_missing_csrf_does_not_submit_probe():
    client = Mock()
    url = ORIGIN + "/form"
    form = extract_forms(url, '<form method="POST"><input name="q"><input type="hidden" name="csrf_token" value="old"></form>')[0]
    client.get.return_value = (SafeResponse(url, 200, {}, '<form method="POST"><input name="q"></form>', 1, "text/html"), None)
    with pytest.raises(FormReplayError):
        FormReplayClient(client, url, form).post(url, {"q": "test"})
    client.post.assert_not_called()


@pytest.mark.parametrize("context", [
    '<!-- {probe} -->', '<textarea>{probe}</textarea>', '<title>{probe}</title>',
    '<script>var text = "{probe}";</script>', '<style>{probe}</style>', '<template>{probe}</template>',
    '<noscript>{probe}</noscript>', '<div data-text="{tag}"></div>', '<p>&lt;XSS_TEST_FIXED&gt;</p>',
])
def test_xss_inert_or_escaped_contexts_are_not_findings(context, monkeypatch):
    monkeypatch.setattr(xss, "_make_marker", lambda: "XSS_TEST_FIXED")
    client = Mock()
    body = context.format(probe='<XSS_TEST_FIXED>"\'', tag='<XSS_TEST_FIXED>')
    client.get.return_value = (SafeResponse(ORIGIN, 200, {}, body, 1, "text/html"), None)
    assert xss.test_parameter(client, ORIGIN, "GET", "q", {}) is None


@pytest.mark.parametrize("scenario", ["changed_only", "generic_error", "baseline_error", "transient_error", "control_error"])
def test_injection_negative_evidence(scenario):
    client = Mock()
    calls = []
    def get(url, params):
        calls.append(params["q"])
        body, status = "changed response " + str(len(calls)), 200
        if scenario == "generic_error":
            body = "database error"
        if scenario == "baseline_error" or (scenario == "transient_error" and len(calls) == 2):
            body = "sqlite3.OperationalError: syntax error"
        if scenario == "control_error" and len(calls) > 1:
            body, status = "sqlite3.OperationalError: syntax error", 500
        return SafeResponse(url, status, {}, body, 1, "text/html"), None
    client.get.side_effect = get
    assert sql_injection.test_parameter(client, ORIGIN, "GET", "q", {"q": "book"}) is None


def test_access_control_http_200_without_protected_data_is_not_finding(lab, monkeypatch):
    _, profile, sessions, _, _ = lab
    requester = sessions.get("user_a")
    original = requester.get
    def get(url, **kwargs):
        if url.endswith("/ac/vulnerable/2"):
            return SafeResponse(url, 200, {}, '{"resource_id":"2","owner_id":"2"}', 1, "application/json"), None
        return original(url, **kwargs)
    monkeypatch.setattr(requester, "get", get)
    assert access_control.check_access(sessions, profile.access_checks[0]) == []


def test_access_control_bad_owner_baseline_is_incomplete(lab):
    _, profile, sessions, _, _ = lab
    check = profile.access_checks[0].model_copy(update={"protected_marker": "WRONG_PRIVATE_MARKER"})
    with pytest.raises(TargetSessionError, match="owner reference"):
        access_control.check_access(sessions, check)


@pytest.mark.parametrize("behavior", ["html_login", "foreign_owner", "redirect", "transient_leak"])
def test_access_control_negative_comparisons(lab, monkeypatch, behavior):
    _, profile, sessions, _, _ = lab
    client = sessions.get("user_a")
    original = client.get
    reads = 0
    def get(url, **kwargs):
        nonlocal reads
        if url.endswith("/ac/vulnerable/2"):
            reads += 1
            if behavior == "transient_leak" and reads == 1:
                return original(url, **kwargs)
            if behavior == "html_login":
                return SafeResponse(url, 200, {}, "<h1>Login</h1>", 1, "text/html"), None
            if behavior == "foreign_owner":
                return SafeResponse(url, 200, {}, '{"owner_id":"1","resource_id":"2","private_marker":"LAB_PRIVATE_RESOURCE_2"}', 1, "application/json"), None
            return SafeResponse(url, 302, {"location": "http://example.com/login"}, "", 1), None
        return original(url, **kwargs)
    monkeypatch.setattr(client, "get", get)
    assert access_control.check_access(sessions, profile.access_checks[0]) == []


def test_profile_rejects_external_paths_and_duplicate_identities(lab):
    _, profile, _, _, _ = lab
    for modify in [
        lambda data: data.update(login_path="//example.com/login"),
        lambda data: data["access_checks"][0].update(resource_path="http://example.com/2"),
        lambda data: data["identities"]["user_b"].update(identity_id="1"),
    ]:
        data = profile.model_dump()
        modify(data)
        with pytest.raises(ValueError):
            TargetProfile.model_validate(data)


def test_missing_credentials_fails_without_password_in_error(lab, monkeypatch):
    _, profile, _, factory, _ = lab
    monkeypatch.delenv("LAB_PASSWORD_A")
    client = factory()
    with pytest.raises(TargetSessionError, match="environment value"):
        TargetSessions(profile, client, factory)


def test_auth_headers_never_follow_external_redirect():
    seen = []
    def handler(request):
        seen.append(request)
        return httpx.Response(302, headers={"location": "http://example.com/"})
    client = SafeHttpClient(target_url=ORIGIN, requests_per_second=0, transport=httpx.MockTransport(handler))
    client.client.headers["Authorization"] = "Bearer " + secrets.token_hex(16)
    try:
        response, error = client.get(ORIGIN)
        assert response is None and "outside" in error
        assert len(seen) == 1 and seen[0].url.host == "127.0.0.1"
    finally:
        client.close()


def test_denied_csrf_replay_is_incomplete(lab, monkeypatch):
    _, _, sessions, _, _ = lab
    client = sessions.get("user_a")
    url = ORIGIN + "/inj/safe"
    form = extract_forms(url, client.get(url)[0].text)[0]
    monkeypatch.setattr(client, "post", lambda *args, **kw: (SafeResponse(url, 403, {}, "denied", 1), None))
    with pytest.raises(FormReplayError, match="incomplete"):
        FormReplayClient(client, url, form).post(url, {"q": "book"})


def test_target_header_state_and_identity_failure(lab, monkeypatch):
    _, profile, _, factory, _ = lab
    monkeypatch.setenv("LAB_CUSTOM_HEADER", "fixture-context")
    profile.identities["user_a"].headers_env = {"X-Lab-Context": "LAB_CUSTOM_HEADER"}
    client = factory()
    sessions = TargetSessions(profile, client, lambda: factory(budget=client.budget))
    assert sessions.get("user_a").client.headers["X-Lab-Context"] == "fixture-context"
    client.client.cookies.clear()
    with pytest.raises(TargetSessionError):
        sessions.get("user_a")
    sessions.close()


def test_shared_budget_applies_to_both_identities(lab):
    _, _, sessions, _, _ = lab
    a, b = sessions.get("user_a"), sessions.get("user_b")
    b.max_requests = a.request_count
    with pytest.raises(ScanStopped, match="request limit"):
        b.get(ORIGIN + "/")


def test_restart_recovers_running_scan_and_keeps_findings(backend):
    api, sessions, _ = backend
    headers = auth(api)
    scan_id = api.post("/api/scans", headers=headers, json={"name": "interrupted", "target_url": "http://localhost/", "modules": ["headers"]}).json()["id"]
    api.post(f"/api/scans/{scan_id}/start", headers=headers)
    with sessions() as db:
        scan = db.get(Scan, scan_id)
        scan.status = ScanStatus.RUNNING
        before = db.query(Vulnerability).filter_by(scan_id=scan_id).count()
        db.commit()
    with TestClient(app):  # trigger the actual application startup hook
        pass
    with sessions() as db:
        scan = db.get(Scan, scan_id)
        assert scan.status == ScanStatus.FAILED and "interrupted" in scan.error_message
        assert scan.finished_at and db.query(Vulnerability).filter_by(scan_id=scan_id).count() == before > 0
        assert db.query(ScanLog).filter_by(scan_id=scan_id, level="WARNING").count() == 1
    with TestClient(app):
        pass
    with sessions() as db:
        assert db.query(ScanLog).filter_by(scan_id=scan_id, level="WARNING").count() == 1


def test_evaluation_detects_false_results_and_incomplete_work():
    findings = [{"type": c["finding_type"], "scanner_module": c["module"], "url": ORIGIN + c["path"]}
                for c in ORACLE if not c["expected_vulnerable"]]
    comparison = compare_fixtures(ORACLE, findings, scan_completed=True, executed_modules={"xss", "sqli", "access"})
    assert comparison["counts"]["FP"] == comparison["counts"]["FN"] == 3
    assert comparison["detection_coverage"] == 0 and comparison["false_positive_rate"] == 1
    for completed, modules in [(False, {"xss", "sqli", "access"}), (True, {"xss"})]:
        comparison = compare_fixtures(ORACLE, [], scan_completed=completed, executed_modules=modules)
        assert comparison["counts"]["INCOMPLETE"] > 0
        assert comparison["detection_coverage"] is None and comparison["false_positive_rate"] is None


def test_all_passive_module_results_are_normalized():
    findings = security_headers.check_headers(ORIGIN, {})
    findings += cookie_checker.check_cookies(ORIGIN, {"set-cookie": "sid=redacted"})
    findings += information_disclosure.check_headers(ORIGIN, {"server": "fixture"})
    findings += information_disclosure.check_body(ORIGIN, "Traceback (most recent call last)")
    client = Mock()
    client.get.return_value = (SafeResponse(ORIGIN, 200, {}, "Disallow: /backup\n", 1, "text/plain"), None)
    findings += directory_exposure.check_robots_txt(client, ORIGIN)
    findings += ssl_checker.check_http_to_https_redirect(client, ORIGIN)
    assert findings and all(isinstance(f, Finding) and f.scanner_module and f.remediation for f in findings)
