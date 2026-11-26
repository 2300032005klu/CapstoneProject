"""API -> worker -> database -> reports against in-process lab HTTP fixtures."""
import sqlite3
import re
import datetime as dt
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker

from app.config import BACKEND_DIR, settings
from app.api import auth as auth_api
from app.database import database
from app.main import app
from app.models.scan import Scan, ScanStatus
from app.models.google_account import GoogleAccount
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.services import scanner
from app.utils.http_client import SafeHttpClient
from app.utils.logging import mask_secrets


def lab_response(request):
    path = request.url.path
    if path == "/":
        return httpx.Response(200, headers=[("content-type", "text/html"), ("set-cookie", "session=maskedvalue")], text='''
            <a href="/search?q=initial">Search</a>
            <form method="POST" action="/login"><input name="user"></form>
            <form method="GET" action="http://localhost:9999/escape"><input name="x"></form>
        ''')
    if path == "/search":
        return httpx.Response(200, headers={"content-type": "text/html"}, text=f"<p>{request.url.params.get('q', '')}</p>")
    if path == "/login":
        body = request.content.decode()
        if "%27" in body:
            return httpx.Response(500, text="sqlite3.OperationalError: malformed query")
        return httpx.Response(200, text="Invalid credentials")
    if path == "/backup":
        return httpx.Response(200, text="id,username,password\n1,lab,example\n")
    if path == "/robots.txt":
        return httpx.Response(200, text="User-agent: *\nDisallow: /backup\n")
    return httpx.Response(404)


def test_oauth_codes_and_state_are_redacted_from_logs():
    message = "GET /api/auth/google/callback?state=state-secret&code=code-secret&access_token=token-secret"
    redacted = mask_secrets(message)
    assert "state-secret" not in redacted
    assert "code-secret" not in redacted
    assert "token-secret" not in redacted


@pytest.fixture
def backend(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}", connect_args={"check_same_thread": False})
    @event.listens_for(engine, "connect")
    def foreign_keys(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")
    sessions = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessions)
    monkeypatch.setattr(scanner, "SessionLocal", sessions)
    monkeypatch.setattr(settings, "REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(settings, "AUTHORIZED_TARGETS", "localhost,127.0.0.1,::1")
    clients = []
    def make_client(**kwargs):
        client = SafeHttpClient(**kwargs, requests_per_second=0, transport=httpx.MockTransport(lab_response))
        clients.append(client)
        return client
    monkeypatch.setattr(scanner, "SafeHttpClient", make_client)
    with TestClient(app) as api:
        yield api, sessions, clients
    engine.dispose()


def auth(api, email="owner@example.com"):
    response = api.post("/api/auth/register", json={"name": "Lab User", "email": email, "password": "testing-password"})
    assert response.status_code == 201, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def create(api, headers, modules=None):
    payload = {"name": "Lab scan", "target_url": "http://localhost/", "max_depth": 1}
    if modules:
        payload["modules"] = modules
    response = api.post("/api/scans", json=payload, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_full_pipeline_and_reports(backend):
    api, sessions, clients = backend
    assert api.get("/api/health").status_code == 200
    headers = auth(api)
    assert api.post("/api/auth/login", json={"email": "owner@example.com", "password": "testing-password"}).status_code == 200
    scan_id = create(api, headers)
    assert api.post(f"/api/scans/{scan_id}/start", headers=headers).status_code == 200
    result = api.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert result["status"] == "COMPLETED", result
    assert result["requests_sent"] == clients[0].request_count
    assert result["forms_discovered"] == 2
    assert clients[0].client.is_closed
    findings = api.get(f"/api/scans/{scan_id}/vulnerabilities", headers=headers).json()
    assert {"SQL Injection", "Reflected XSS", "Exposed Sensitive Path"} <= {f["type"] for f in findings}
    assert all(f["scanner_module"] != "legacy" and f["created_at"] and f["remediation"] for f in findings)
    assert all(f["status"] == "Potential" for f in findings if f["scanner_module"] in {"sqli", "xss"})
    for _ in range(2):
        html = api.get(f"/api/scans/{scan_id}/report", headers=headers)
        assert html.status_code == 200 and "None</td>" not in html.text
        pdf = api.get(f"/api/scans/{scan_id}/report/pdf", headers=headers)
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
        assert pdf.headers["cache-control"] == "no-store, no-cache, must-revalidate, max-age=0"
        assert pdf.headers["x-report-layout-version"] == "cyber19-2026-11-v1"
    assert len(re.findall(rb"/Type\s*/Page\b", pdf.content)) > 1
    dark_pdf = api.get(f"/api/scans/{scan_id}/report/pdf?theme=dark", headers=headers)
    assert dark_pdf.status_code == 200 and dark_pdf.content.startswith(b"%PDF")
    assert dark_pdf.content != pdf.content
    assert api.get(f"/api/scans/{scan_id}/report/pdf?theme=invalid", headers=headers).status_code == 422
    with sessions() as db:
        assert db.execute(text("SELECT COUNT(*) FROM reports")).scalar() == 2
        assert db.execute(text("PRAGMA foreign_key_check")).all() == []
    assert len(api.get("/api/scans", headers=headers).json()) == 1
    assert api.get("/api/dashboard/summary", headers=headers).json()["completed_scans"] == 1
    assert api.delete(f"/api/scans/{scan_id}", headers=headers).status_code == 204
    with sessions() as db:
        assert db.query(Vulnerability).count() == 0


def test_zero_findings_pdf_generates_owner_attributed_report(backend):
    api, sessions, _ = backend
    headers = auth(api)
    with sessions() as db:
        owner = db.query(User).filter_by(email="owner@example.com").one()
        owner.name = "Report Owner"
        db.commit()
        scan = Scan(
            owner_id=owner.id,
            name="Zero findings scan",
            target_url="http://localhost/",
            modules="headers",
            status=ScanStatus.COMPLETED,
            pages_discovered=1,
        )
        db.add(scan)
        db.commit()
        scan_id = scan.id

    response = api.get(f"/api/scans/{scan_id}/report/pdf", headers=headers)
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")
    assert len(re.findall(rb"/Type\s*/Page\b", response.content)) >= 1


def test_auth_scope_validation_and_limits(backend):
    api, _, _ = backend
    assert api.get("/api/scans").status_code == 401
    owner = auth(api)
    other = auth(api, "other@example.com")
    scan_id = create(api, owner)
    for suffix in ["", "/pages", "/logs", "/vulnerabilities", "/report"]:
        assert api.get(f"/api/scans/{scan_id}{suffix}", headers=other).status_code == 404
    assert api.post("/api/scans/validate-target", headers=owner, json={"target_url": "http://localhost/"}).status_code == 200
    assert api.post("/api/scans/validate-target", headers=owner, json={"target_url": "http://example.com/"}).status_code == 400
    for changes in [{"target_url": "http://example.com/"}, {"request_timeout": 999}, {"modules": ["unknown"]}]:
        response = api.post("/api/scans", headers=owner, json={"name": "bad", "target_url": "http://localhost/", **changes})
        assert response.status_code in {400, 422}
    response = api.post("/api/auth/register", json={"name": "Long", "email": "long@example.com", "password": "é" * 40})
    assert response.status_code == 422


def test_duplicate_start_and_cancel_before_worker(backend, monkeypatch):
    from app.api import scans
    api, sessions, _ = backend
    headers = auth(api)
    scan_id = create(api, headers)
    scheduled = []
    monkeypatch.setattr(scans, "run_scan", scheduled.append)
    assert api.post(f"/api/scans/{scan_id}/start", headers=headers).status_code == 200
    assert api.post(f"/api/scans/{scan_id}/start", headers=headers).status_code == 409
    assert scheduled == [scan_id]
    assert api.delete(f"/api/scans/{scan_id}", headers=headers).status_code == 409
    assert api.post(f"/api/scans/{scan_id}/cancel", headers=headers).status_code == 200
    scanner.run_scan(scan_id)
    with sessions() as db:
        assert db.get(Scan, scan_id).status == ScanStatus.CANCELLED


def test_module_failure_preserves_other_modules_and_closes_client(backend, monkeypatch):
    api, _, clients = backend
    headers = auth(api)
    scan_id = create(api, headers, ["xss", "headers"])
    def fail(*args):
        raise RuntimeError("simulated detector failure")
    monkeypatch.setattr(scanner.xss, "test_parameter", fail)
    api.post(f"/api/scans/{scan_id}/start", headers=headers)
    result = api.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert result["status"] == "FAILED" and "xss" in result["error_message"]
    assert result["findings_count"] > 0
    assert clients[0].client.is_closed


def test_budget_exhaustion_is_incomplete(backend, monkeypatch):
    api, _, clients = backend
    monkeypatch.setattr(settings, "MAX_REQUESTS_PER_SCAN", 2)
    headers = auth(api)
    scan_id = create(api, headers)
    api.post(f"/api/scans/{scan_id}/start", headers=headers)
    result = api.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert result["status"] == "FAILED" and "request limit" in result["error_message"]
    assert result["requests_sent"] == 2 and clients[0].client.is_closed


def test_cancel_running_worker_stops_network(backend, monkeypatch):
    api, sessions, _ = backend
    headers = auth(api)
    scan_id = create(api, headers)
    seen = []
    def handler(request):
        seen.append(request)
        with sessions() as db:
            db.get(Scan, scan_id).status = ScanStatus.CANCELLED
            db.commit()
        return lab_response(request)
    monkeypatch.setattr(scanner, "SafeHttpClient", lambda **kw: SafeHttpClient(**kw, requests_per_second=0, transport=httpx.MockTransport(handler)))
    api.post(f"/api/scans/{scan_id}/start", headers=headers)
    result = api.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert result["status"] == "CANCELLED" and len(seen) == 1


def test_existing_database_migration_preserves_rows(tmp_path, monkeypatch):
    copy = tmp_path / "existing.db"
    with sqlite3.connect(copy) as destination:
        destination.execute("CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY, evidence TEXT)")
        destination.execute("INSERT INTO vulnerabilities (evidence) VALUES ('existing finding')")
    engine = create_engine(f"sqlite:///{copy.as_posix()}")
    monkeypatch.setattr(database, "engine", engine)
    with engine.connect() as connection:
        before = connection.execute(text("SELECT COUNT(*) FROM vulnerabilities")).scalar()
    database.init_db()
    database.init_db()
    assert {"scanner_module", "status"} <= {c["name"] for c in inspect(engine).get_columns("vulnerabilities")}
    with engine.connect() as connection:
        assert connection.execute(text("SELECT COUNT(*) FROM vulnerabilities")).scalar() == before
    engine.dispose()


def _begin_google_login(api, monkeypatch):
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "test-client-id")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "test-client-secret")
    monkeypatch.setattr(settings, "GOOGLE_REDIRECT_URI", "http://localhost:8000/api/auth/google/callback")
    response = api.get("/api/auth/google", follow_redirects=False)
    assert response.status_code == 302
    google_params = parse_qs(urlsplit(response.headers["location"]).query)
    assert google_params["scope"] == ["openid email profile"]
    assert google_params["code_challenge_method"] == ["S256"]
    state_cookie = api.cookies.get(auth_api.GOOGLE_STATE_COOKIE)
    state_data = auth_api.jwt.decode(state_cookie, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    return google_params["state"][0], state_data


def _complete_google_login(api, monkeypatch, state, state_data, claims, code="mock-code"):
    def exchange_code(submitted_code, verifier):
        assert submitted_code == code
        assert verifier == state_data["verifier"]
        return "mock-id-token"

    monkeypatch.setattr(auth_api, "_exchange_google_code", exchange_code)
    def verified_claims(identity_token, audience=None):
        assert identity_token == "mock-id-token"
        assert audience is None
        return {**claims, "nonce": state_data["nonce"]}

    monkeypatch.setattr(auth_api, "_verify_google_identity", verified_claims)
    return api.get(
        "/api/auth/google/callback",
        params={"code": code, "state": state},
        follow_redirects=False,
    )


def test_google_oauth_creates_normal_user_and_returns_application_jwt(backend, monkeypatch):
    api, sessions, _ = backend
    state, state_data = _begin_google_login(api, monkeypatch)
    callback = _complete_google_login(
        api,
        monkeypatch,
        state,
        state_data,
        {"sub": "google-user-123", "email": "google@example.com", "email_verified": True, "name": "Google User"},
    )
    assert callback.status_code == 302
    location = urlsplit(callback.headers["location"])
    assert location.path == "/oauth/callback"
    app_token = parse_qs(location.fragment)["access_token"][0]
    assert app_token != "mock-id-token"
    me = api.get("/api/auth/me", headers={"Authorization": f"Bearer {app_token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "google@example.com"
    assert me.json()["role"] == "user"
    with sessions() as db:
        user = db.query(User).filter_by(email="google@example.com").one()
        assert user.name == "Google User"
        assert user.role == "user"
        assert db.query(GoogleAccount).filter_by(user_id=user.id, google_sub="google-user-123").one()


def test_google_oauth_links_existing_verified_email_without_duplicate(backend, monkeypatch):
    api, sessions, _ = backend
    existing_headers = auth(api, "existing@example.com")
    with sessions() as db:
        original_name = db.query(User).filter_by(email="existing@example.com").one().name

    state, state_data = _begin_google_login(api, monkeypatch)
    callback = _complete_google_login(
        api,
        monkeypatch,
        state,
        state_data,
        {"sub": "google-existing-123", "email": "existing@example.com", "email_verified": True, "name": "Changed Google Name"},
    )
    app_token = parse_qs(urlsplit(callback.headers["location"]).fragment)["access_token"][0]
    assert api.get("/api/auth/me", headers={"Authorization": f"Bearer {app_token}"}).status_code == 200
    assert api.get("/api/auth/me", headers=existing_headers).status_code == 200
    assert api.post(
        "/api/auth/login",
        json={"email": "existing@example.com", "password": "testing-password"},
    ).status_code == 200
    with sessions() as db:
        assert db.query(User).filter_by(email="existing@example.com").count() == 1
        user = db.query(User).filter_by(email="existing@example.com").one()
        assert user.name == original_name
        assert db.query(GoogleAccount).filter_by(user_id=user.id, google_sub="google-existing-123").one()


def test_google_oauth_rejects_bad_state_unverified_email_and_admin_account(backend, monkeypatch):
    api, sessions, _ = backend

    state, _ = _begin_google_login(api, monkeypatch)
    mismatch = api.get(
        "/api/auth/google/callback",
        params={"code": "mock-code", "state": "not-the-issued-state"},
        follow_redirects=False,
    )
    assert "google_error=invalid_state" in mismatch.headers["location"]

    state, state_data = _begin_google_login(api, monkeypatch)
    monkeypatch.setattr(
        auth_api,
        "_exchange_google_code",
        lambda submitted_code, verifier: "mock-id-token",
    )
    monkeypatch.setattr(
        auth_api,
        "_verify_google_identity",
        lambda identity_token: {
            "sub": "nonce-mismatch-sub",
            "email": "nonce-mismatch@example.com",
            "email_verified": True,
            "nonce": "incorrect-nonce",
        },
    )
    nonce_mismatch = api.get(
        "/api/auth/google/callback",
        params={"code": "mock-code", "state": state},
        follow_redirects=False,
    )
    assert "google_error=invalid_response" in nonce_mismatch.headers["location"]

    state, state_data = _begin_google_login(api, monkeypatch)
    unverified = _complete_google_login(
        api,
        monkeypatch,
        state,
        state_data,
        {"sub": "unverified-google-id", "email": "unverified@example.com", "email_verified": False},
    )
    assert "google_error=unverified_email" in unverified.headers["location"]

    state, state_data = _begin_google_login(api, monkeypatch)
    admin = _complete_google_login(
        api,
        monkeypatch,
        state,
        state_data,
        {"sub": "admin-google-id", "email": settings.ADMIN_EMAIL, "email_verified": True, "name": "Admin"},
    )
    assert "google_error=account_not_allowed" in admin.headers["location"]
    with sessions() as db:
        assert db.query(User).filter_by(email="nonce-mismatch@example.com").count() == 0
        assert db.query(User).filter_by(email="unverified@example.com").count() == 0
        assert db.query(User).filter_by(email=settings.ADMIN_EMAIL.lower()).one().role == "admin"


def test_google_oauth_rejects_expired_state_and_disabled_registration(backend, monkeypatch):
    api, sessions, _ = backend
    _, state_data = _begin_google_login(api, monkeypatch)
    expired_cookie = auth_api.jwt.encode(
        {
            **state_data,
            "exp": dt.datetime.utcnow() - dt.timedelta(seconds=1),
        },
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    expired = api.get(
        "/api/auth/google/callback",
        params={"code": "mock-code", "state": state_data["state"]},
        headers={"Cookie": f"{auth_api.GOOGLE_STATE_COOKIE}={expired_cookie}"},
        follow_redirects=False,
    )
    assert "google_error=invalid_state" in expired.headers["location"]

    monkeypatch.setattr(settings, "ALLOW_REGISTRATION", False)
    assert api.post(
        "/api/auth/register",
        json={"name": "No Signup", "email": "disabled@example.com", "password": "valid-password"},
    ).status_code == 403
    state, state_data = _begin_google_login(api, monkeypatch)
    disabled = _complete_google_login(
        api,
        monkeypatch,
        state,
        state_data,
        {"sub": "disabled-google-id", "email": "disabled@example.com", "email_verified": True, "name": "Disabled"},
    )
    assert "google_error=account_not_allowed" in disabled.headers["location"]
    with sessions() as db:
        assert db.query(User).filter_by(email="disabled@example.com").count() == 0


def test_google_identity_verification_checks_google_audience_and_expiration(monkeypatch):
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "configured-client-id")
    observed = {}

    def verify(identity_token, request, audience):
        observed.update(token=identity_token, audience=audience)
        if identity_token == "expired-id-token":
            raise ValueError("expired")
        return {"sub": "verified-subject"}

    monkeypatch.setattr(auth_api.google_id_token, "verify_oauth2_token", verify)
    assert auth_api._verify_google_identity("valid-id-token") == {"sub": "verified-subject"}
    assert observed == {"token": "valid-id-token", "audience": "configured-client-id"}
    with pytest.raises(auth_api.HTTPException) as exception:
        auth_api._verify_google_identity("expired-id-token")
    assert exception.value.status_code == 401


def test_google_oauth_rejects_invalid_authorization_code(backend, monkeypatch):
    api, sessions, _ = backend
    state, _ = _begin_google_login(api, monkeypatch)

    def reject_code(code, verifier):
        raise auth_api.HTTPException(status_code=401, detail="invalid code")

    monkeypatch.setattr(auth_api, "_exchange_google_code", reject_code)
    callback = api.get(
        "/api/auth/google/callback",
        params={"code": "expired-or-invalid-code", "state": state},
        follow_redirects=False,
    )
    assert "google_error=invalid_response" in callback.headers["location"]
    assert callback.headers["cache-control"] == "no-store"
    with sessions() as db:
        assert db.query(GoogleAccount).count() == 0
