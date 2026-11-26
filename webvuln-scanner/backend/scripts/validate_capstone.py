"""Real FastAPI -> authenticated local fixture -> SQLite/reports/oracle validation.

Run from backend: .venv/Scripts/python.exe scripts/validate_capstone.py [--https] [--output path.json]
All credentials, databases and TLS keys are generated in temporary storage. Services are stopped.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

import httpx
from werkzeug.serving import WSGIRequestHandler, make_server

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
from app.services.evaluation import compare_fixtures
from app.utils.http_client import SafeHttpClient
from lab.fixtures import create_fixture_app
from lab.https import create_lab_certificate


class QuietHandler(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


def run_validation(https=False, expanded=False, reference_runner=None):
    oracle_path = BACKEND / "lab" / ("oracle-v2.json" if expanded else "oracle.json")
    oracle = json.loads(oracle_path.read_text())
    with tempfile.TemporaryDirectory(prefix="capstone-o2-") as directory:
        directory = Path(directory)
        credentials = {identity: {"username": "fixture-" + secrets.token_hex(6), "password": secrets.token_urlsafe(24)} for identity in ("1", "2")}
        fixture = create_fixture_app(credentials, expanded=expanded)
        tls_options = {}
        if https:
            ca, cert, key = create_lab_certificate(directory)
            tls_options["ssl_context"] = (str(cert), str(key))
        server = make_server("127.0.0.1", 0, fixture, request_handler=QuietHandler, **tls_options)
        origin = f"{'https' if https else 'http'}://127.0.0.1:{server.server_port}"
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        process = None
        try:
            profiles = json.loads((BACKEND / "lab" / "target_profiles.example.json").read_text())
            profiles["capstone"]["origin"] = origin
            if expanded:
                for case_id, variant in [("TEST-AC-03", "redirect"), ("TEST-AC-04", "redacted"), ("TEST-AC-05", "details"), ("TEST-AC-06", "notfound")]:
                    check = dict(profiles["capstone"]["access_checks"][0], case_id=case_id,
                                 own_path=f"/ac/{variant}/1", resource_path=f"/ac/{variant}/2")
                    profiles["capstone"]["access_checks"].append(check)
            if https:
                profiles["capstone"]["ca_file"] = str(ca)
            profiles_path = directory / "profiles.json"
            profiles_path.write_text(json.dumps(profiles))
            env = dict(os.environ, DATABASE_URL=f"sqlite:///{(directory / 'scanner.db').as_posix()}",
                       REPORTS_DIR=str(directory / "reports"), AUTHORIZED_TARGETS="127.0.0.1",
                       TARGET_PROFILES_FILE=str(profiles_path), JWT_SECRET_KEY=secrets.token_urlsafe(48))
            for identity, suffix in [("1", "A"), ("2", "B")]:
                env["LAB_USER_" + suffix] = credentials[identity]["username"]
                env["LAB_PASSWORD_" + suffix] = credentials[identity]["password"]
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                api_port = sock.getsockname()[1]
            with (directory / "api.log").open("w", encoding="utf-8") as log:
                process = subprocess.Popen(
                    [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(api_port)],
                    cwd=BACKEND, env=env, stdout=log, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                with httpx.Client(base_url=f"http://127.0.0.1:{api_port}", timeout=10, trust_env=False) as api:
                    deadline = time.monotonic() + 30
                    while True:
                        try:
                            api.get("/api/health").raise_for_status()
                            break
                        except httpx.HTTPError:
                            if time.monotonic() > deadline or process.poll() is not None:
                                raise RuntimeError("FastAPI startup failed.")
                            time.sleep(0.2)
                    password = secrets.token_urlsafe(24)
                    auth = api.post("/api/auth/register", json={"name": "O2 validation", "email": "o2@example.com", "password": password})
                    auth.raise_for_status()
                    api.headers["Authorization"] = "Bearer " + auth.json()["access_token"]
                    rejection = api.post("/api/scans", json={"name": "outside scope", "target_url": "http://example.com/"})
                    assert rejection.status_code == 400  # rejected without contacting the domain
                    response = api.post("/api/scans", json={"name": "O2 controlled fixtures", "target_url": origin + "/",
                                        "target_profile": "capstone", "modules": ["xss", "sqli", "access"], "max_depth": 1})
                    response.raise_for_status()
                    scan_id = response.json()["id"]
                    api.post(f"/api/scans/{scan_id}/start").raise_for_status()
                    deadline = time.monotonic() + 120
                    while True:
                        scan = api.get(f"/api/scans/{scan_id}").json()
                        if scan["status"] not in {"RUNNING", "QUEUED"}:
                            break
                        if time.monotonic() > deadline:
                            raise RuntimeError("Validation scan exceeded the smoke-test deadline.")
                        time.sleep(0.2)
                    findings = api.get(f"/api/scans/{scan_id}/vulnerabilities").json()
                    assert scan["requests_sent"] == len(fixture.extensions["fixture_requests"]), "Scan request accounting differs from the fixture's observed requests."
                    comparison = compare_fixtures(oracle, findings, scan_completed=scan["status"] == "COMPLETED", executed_modules=scan["modules"].split(","))
                    comparison.update({"checked_at": datetime.now(timezone.utc).isoformat(), "transport": "HTTPS" if https else "HTTP",
                                       "scan_status": scan["status"], "scan_error": scan["error_message"],
                                       "pages": scan["pages_discovered"], "forms": scan["forms_discovered"],
                                       "requests": scan["requests_sent"], "finding_count": len(findings), "external_target_rejected": True})
                    comparison["per_category"] = {module: compare_fixtures([c for c in oracle if c["module"] == module], findings,
                        scan_completed=scan["status"] == "COMPLETED", executed_modules=scan["modules"].split(",")) for module in ("xss", "sqli", "access")}
                    comparison["severity_checks"] = [{"case_id": case["case_id"], "expected": case.get("expected_severity"),
                        "observed": sorted({f["severity"] for f in findings if f["type"] == case["finding_type"] and
                            urlsplit(f["url"]).path == case["path"]})}
                        for case in oracle if case["expected_vulnerable"]]
                    if scan["status"] == "COMPLETED":
                        html = api.get(f"/api/scans/{scan_id}/report")
                        pdf = api.get(f"/api/scans/{scan_id}/report/pdf")
                        assert html.status_code == pdf.status_code == 200
                        assert "Broken Object-Level Authorization" in html.text and pdf.content.startswith(b"%PDF")
                        comparison["html_pdf_verified"] = True
                        owner_token = api.headers["Authorization"]
                        other = api.post("/api/auth/register", json={"name": "Other reviewer", "email": "other@example.com", "password": secrets.token_urlsafe(24)})
                        other.raise_for_status()
                        api.headers["Authorization"] = "Bearer " + other.json()["access_token"]
                        assert api.get(f"/api/scans/{scan_id}/report").status_code == 404
                        assert api.get(f"/api/scans/{scan_id}/report/pdf").status_code == 404
                        assert api.get(f"/api/scans/{scan_id}/vulnerabilities").status_code == 404
                        del api.headers["Authorization"]
                        assert api.get(f"/api/scans/{scan_id}/report").status_code == 401
                        api.headers["Authorization"] = owner_token
                        comparison["report_ownership_verified"] = True
                    with closing(sqlite3.connect(directory / "scanner.db")) as db:
                        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
                        stored = db.execute("SELECT type, severity, confidence, remediation, scanner_module FROM vulnerabilities WHERE scan_id=?", (scan_id,)).fetchall()
                        assert len(stored) == len(findings)
                        assert all(row[3] for row in stored)
                        comparison["database_verified"] = True
                    if https:
                        client = SafeHttpClient(target_url=origin)
                        try:
                            response, error = client.get(origin)
                            assert response is None and error == "TLS certificate verification failed."
                            comparison["untrusted_ca_rejected_by_default"] = True
                        finally:
                            client.close()
                    if reference_runner is not None:
                        reference_runner(origin, credentials, fixture, comparison)
                    return comparison
        finally:
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--https", action="store_true")
    parser.add_argument("--expanded", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run_validation(args.https, args.expanded)
    output = json.dumps(result, indent=2)
    print(output)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output + "\n", encoding="utf-8")
    if result["counts"]["FP"] or result["counts"]["FN"] or result["counts"]["INCOMPLETE"]:
        raise SystemExit(1)
