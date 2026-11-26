"""Run the real API against the bundled Flask target, on loopback and temporary DBs.

Usage from backend: .venv/Scripts/python.exe scripts/smoke_lab.py
Requires the training app's requirements as well as backend requirements.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

import httpx
from werkzeug.serving import make_server

BACKEND = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix="webvuln-smoke-") as temp:
        temp = Path(temp)
        spec = importlib.util.spec_from_file_location("training_app", BACKEND.parent / "test-vulnerable-app" / "app.py")
        training = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(training)
        training.DB_PATH = str(temp / "training.db")
        training.init_db()
        server = make_server("127.0.0.1", 0, training.app)
        target = f"http://127.0.0.1:{server.server_port}/"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            api_port = sock.getsockname()[1]
        env = dict(os.environ, DATABASE_URL=f"sqlite:///{(temp / 'scanner.db').as_posix()}",
                   REPORTS_DIR=str(temp / "reports"), AUTHORIZED_TARGETS="127.0.0.1",
                   ALLOW_PRIVATE_NETWORK_TARGETS="false", REQUESTS_PER_SECOND="5")
        with (temp / "api.log").open("w+", encoding="utf-8") as log:
            process = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(api_port)],
                cwd=BACKEND, env=env, stdout=log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            try:
                with httpx.Client(base_url=f"http://127.0.0.1:{api_port}", trust_env=False, timeout=10) as api:
                    deadline = time.monotonic() + 30
                    while True:
                        try:
                            api.get("/api/health").raise_for_status()
                            break
                        except httpx.HTTPError:
                            if time.monotonic() > deadline or process.poll() is not None:
                                raise RuntimeError("Backend did not start")
                            time.sleep(0.2)
                    response = api.post("/api/auth/register", json={"name": "Smoke test", "email": "smoke@example.com", "password": "local-fixture-password"})
                    response.raise_for_status()
                    api.headers["Authorization"] = "Bearer " + response.json()["access_token"]
                    response = api.post("/api/scans", json={"name": "Bundled training app", "target_url": target, "max_depth": 2})
                    response.raise_for_status()
                    scan_id = response.json()["id"]
                    api.post(f"/api/scans/{scan_id}/start").raise_for_status()
                    deadline = time.monotonic() + 120
                    while True:
                        scan = api.get(f"/api/scans/{scan_id}").json()
                        if scan["status"] not in {"RUNNING", "QUEUED"}:
                            break
                        if time.monotonic() > deadline:
                            raise RuntimeError("Smoke scan timed out")
                        time.sleep(0.25)
                    assert scan["status"] == "COMPLETED", scan
                    findings = api.get(f"/api/scans/{scan_id}/vulnerabilities").json()
                    kinds = {finding["type"] for finding in findings}
                    expected = {"SQL Injection", "Reflected XSS", "Exposed Sensitive Path", "Cookie Missing HttpOnly Flag"}
                    assert expected <= kinds, kinds
                    for suffix in ["report", "report/pdf"]:
                        api.get(f"/api/scans/{scan_id}/{suffix}").raise_for_status()
                    summary = {key: scan[key] for key in ["status", "pages_discovered", "forms_discovered", "requests_sent", "findings_count"]}
                    summary["expected_detection_types_verified"] = sorted(expected)
                    print(json.dumps(summary, indent=2))
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    main()
