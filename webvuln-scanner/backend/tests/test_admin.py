import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import database
from app.main import app
from app.models.scan import Scan, ScanStatus
from app.models.scan_log import ScanLog
from app.models.target_validation_event import TargetValidationEvent
from app.models.user import User
from app.models.vulnerability import Confidence, Severity, Vulnerability
from app.services.auth_service import hash_password


@pytest.fixture
def admin_api(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'admin-test.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessions)
    monkeypatch.setattr(settings, "REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(settings, "AUTHORIZED_TARGETS", "localhost,127.0.0.1,::1")
    monkeypatch.setattr(settings, "TARGET_PROFILES_FILE", None)
    with TestClient(app) as client:
        yield client, sessions
    engine.dispose()


def _login(client, email, password):
    response = client.post("/api/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _create_owner(client):
    response = client.post(
        "/api/auth/register",
        json={"name": "Scanner Operator", "email": "operator@example.com", "password": "operator-password"},
    )
    assert response.status_code == 201, response.text
    return response.json()["user"]["id"]


def test_admin_apis_are_role_protected_and_record_safe_rejections(admin_api):
    client, sessions = admin_api
    _create_owner(client)
    owner_headers = _login(client, "operator@example.com", "operator-password")
    assert client.get("/api/admin/summary").status_code == 401
    assert client.get("/api/admin/summary", headers=owner_headers).status_code == 403
    admin_headers = _login(client, settings.ADMIN_EMAIL, settings.ADMIN_PASSWORD)
    all_users = client.get("/api/admin/users", headers=admin_headers)
    assert all_users.status_code == 200
    assert {user["email"] for user in all_users.json()} == {
        "operator@example.com",
        settings.ADMIN_EMAIL.lower(),
    }
    assert client.get("/api/admin/users", headers=admin_headers, params={"search": "operator"}).json()[0]["email"] == "operator@example.com"

    denied = client.post(
        "/api/scans/validate-target",
        headers=owner_headers,
        json={"target_url": "http://example.com/private?token=do-not-store#secret"},
    )
    assert denied.status_code == 400
    rejected_scan = client.post(
        "/api/scans",
        headers=owner_headers,
        json={"name": "Rejected request", "target_url": "http://example.org/private?key=not-persisted"},
    )
    assert rejected_scan.status_code == 400
    rejected = client.get("/api/admin/target-rejections", headers=admin_headers)
    assert rejected.status_code == 200
    assert len(rejected.json()) == 2
    example_com = next(item for item in rejected.json() if "example.com" in item["target_url"])
    assert example_com["owner_email"] == "operator@example.com"
    assert example_com["target_url"] == "http://example.com/private"
    assert "token=" not in example_com["target_url"]
    assert client.get("/api/admin/health", headers=admin_headers).json()["database_status"] == "available"
    with sessions() as db:
        assert db.query(TargetValidationEvent).count() == 2


def test_contact_requests_are_user_scoped_and_admin_replies_are_visible(admin_api):
    client, _sessions = admin_api
    _create_owner(client)
    owner_headers = _login(client, "operator@example.com", "operator-password")
    admin_headers = _login(client, settings.ADMIN_EMAIL, settings.ADMIN_PASSWORD)

    assert client.post("/api/contact", json={"subject": "Question", "message": "Need help."}).status_code == 401
    submitted = client.post(
        "/api/contact",
        headers=owner_headers,
        json={"subject": "  Question  ", "message": "  Need help.  "},
    )
    assert submitted.status_code == 201
    request_id = submitted.json()["id"]
    assert submitted.json()["subject"] == "Question"
    assert submitted.json()["status"] == "open"

    assert client.get("/api/admin/contact-requests", headers=owner_headers).status_code == 403
    admin_list = client.get("/api/admin/contact-requests", headers=admin_headers)
    assert admin_list.status_code == 200
    assert admin_list.json()[0]["user_email"] == "operator@example.com"
    assert admin_list.json()[0]["message"] == "Need help."

    replied = client.post(
        f"/api/admin/contact-requests/{request_id}/reply",
        headers=admin_headers,
        json={"reply": "Please see the setup guide."},
    )
    assert replied.status_code == 200
    assert replied.json()["status"] == "replied"
    assert replied.json()["reply"] == "Please see the setup guide."
    assert client.get("/api/contact", headers=owner_headers).json()[0]["reply"] == "Please see the setup guide."
    assert client.post(
        f"/api/admin/contact-requests/{request_id}/reply",
        headers=admin_headers,
        json={"reply": "   "},
    ).status_code == 422


def test_admin_overview_filters_details_analytics_health_and_reports(admin_api):
    client, sessions = admin_api
    owner_id = _create_owner(client)
    admin_headers = _login(client, settings.ADMIN_EMAIL, settings.ADMIN_PASSWORD)
    with sessions() as db:
        complete = Scan(
            owner_id=owner_id,
            name="Completed lab scan",
            target_url="http://localhost:5010/",
            modules="xss,sqli",
            status=ScanStatus.COMPLETED,
            findings_count=1,
        )
        failed = Scan(
            owner_id=owner_id,
            name="Failed lab scan",
            target_url="http://localhost:5010/",
            modules="xss",
            status=ScanStatus.FAILED,
            error_message="Request failed; coverage is incomplete.",
        )
        pending = Scan(
            owner_id=owner_id,
            name="Pending lab scan",
            target_url="http://localhost:5010/other",
            modules="xss",
            status=ScanStatus.QUEUED,
        )
        db.add_all([complete, failed, pending])
        db.flush()
        db.add(Vulnerability(
            scan_id=complete.id,
            type="Reflected XSS",
            title="Reflected input",
            scanner_module="xss",
            status="Potential",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            url="http://localhost:5010/search",
            method="GET",
            parameter="q",
            description="Observed reflected input.",
            impact="Script injection may be possible.",
            evidence="marker reflected",
            remediation="Encode untrusted input.",
        ))
        db.add(ScanLog(scan_id=failed.id, level="ERROR", message="Detector failed."))
        db.commit()
        complete_id, failed_id = complete.id, failed.id

    summary = client.get("/api/admin/summary", headers=admin_headers)
    assert summary.status_code == 200
    assert summary.json()["total_scans"] == 3
    assert summary.json()["completed_scans"] == 1
    assert summary.json()["pending_scans"] == 1
    assert summary.json()["failed_scans"] == 1
    assert summary.json()["total_findings"] == 1
    assert summary.json()["severity_distribution"]["High"] == 1

    filtered = client.get("/api/admin/scans", headers=admin_headers, params={
        "username": "Scanner Operator", "target": "localhost:5010", "status": "COMPLETED", "severity": "High",
    })
    assert filtered.status_code == 200
    assert [scan["id"] for scan in filtered.json()] == [complete_id]
    assert client.get("/api/admin/scans", headers=admin_headers, params={"status": "UNKNOWN"}).status_code == 400

    details = client.get(f"/api/admin/scans/{complete_id}", headers=admin_headers)
    assert details.status_code == 200
    assert details.json()["findings"][0]["evidence"] == "marker reflected"
    assert details.json()["findings"][0]["remediation"] == "Encode untrusted input."
    assert client.get(f"/api/admin/scans/{failed_id}", headers=admin_headers).json()["error_message"]

    analytics = client.get("/api/admin/analytics", headers=admin_headers)
    assert analytics.status_code == 200
    assert analytics.json()["category_distribution"]["XSS"] == 1
    assert analytics.json()["most_common_categories"][0]["category"] == "Reflected XSS"
    assert analytics.json()["top_targets"][0]["comparisons"]

    health = client.get("/api/admin/health", headers=admin_headers).json()
    assert health["worker_heartbeat_available"] is False
    assert health["failed_scans"] == 1
    assert health["recent_errors"][0]["message"] == "Detector failed."

    html_report = client.get(f"/api/admin/scans/{complete_id}/report", headers=admin_headers)
    pdf_report = client.get(f"/api/admin/scans/{complete_id}/report/pdf", headers=admin_headers)
    dark_pdf_report = client.get(f"/api/admin/scans/{complete_id}/report/pdf?theme=dark", headers=admin_headers)
    assert html_report.status_code == 200 and "Reflected XSS" in html_report.text
    assert pdf_report.status_code == 200 and pdf_report.content.startswith(b"%PDF")
    assert pdf_report.headers["cache-control"] == "no-store, no-cache, must-revalidate, max-age=0"
    assert pdf_report.headers["x-report-layout-version"] == "cyber19-2026-11-v1"
    assert dark_pdf_report.status_code == 200 and dark_pdf_report.content.startswith(b"%PDF")
    assert dark_pdf_report.content != pdf_report.content
    assert client.get(f"/api/admin/scans/{failed_id}/report", headers=admin_headers).status_code == 409


def test_admin_profiles_are_shared_operator_config_and_list_scan_usage(admin_api, tmp_path, monkeypatch):
    client, sessions = admin_api
    owner_id = _create_owner(client)
    profile_file = tmp_path / "profiles.json"
    profile_file.write_text(json.dumps({
        "local-lab": {
            "origin": "http://localhost:5010",
            "primary_identity": "reviewer",
            "identities": {
                "reviewer": {
                    "identity_id": "reviewer",
                    "username_env": "LAB_USER",
                    "password_env": "LAB_PASS",
                }
            },
        }
    }), encoding="utf-8")
    monkeypatch.setattr(settings, "TARGET_PROFILES_FILE", str(profile_file))
    with sessions() as db:
        db.add(Scan(
            owner_id=owner_id,
            name="Profile scan",
            target_url="http://localhost:5010/",
            target_profile="local-lab",
            modules="xss",
            status=ScanStatus.COMPLETED,
        ))
        db.commit()
    admin_headers = _login(client, settings.ADMIN_EMAIL, settings.ADMIN_PASSWORD)
    result = client.get("/api/admin/target-profiles", headers=admin_headers)
    assert result.status_code == 200
    profile = result.json()["profiles"][0]
    assert profile["target_url"] == "http://localhost:5010"
    assert profile["scope"] == "operator-configured, shared lab profile"
    assert profile["users"][0]["email"] == "operator@example.com"
    assert profile["scan_count"] == 1
