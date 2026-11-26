"""Existing scan pipeline with bounded requests, cooperative cancellation and module isolation."""
from __future__ import annotations

import datetime as dt

from app.database.database import SessionLocal
from app.models.form import FormRecord, Parameter
from app.models.page import Page
from app.models.scan import Scan, ScanPhase, ScanStatus
from app.models.scan_log import ScanLog
from app.models.vulnerability import Vulnerability
from app.scanners import access_control, cookie_checker, directory_exposure, information_disclosure, security_headers, sql_injection, ssl_checker, xss
from app.schemas.finding import Finding
from app.schemas.target_profile import load_target_profile
from app.services.target_session import TargetSessions, scoped_path, verify_identity
from app.services.form_replay import FormReplayClient, is_csrf_field
from app.services import form_detector
from app.services.crawler import crawl
from app.services.report_generator import generate_html_report, generate_pdf_report
from app.utils.http_client import SafeHttpClient, ScanStopped
from app.utils.logging import get_logger, mask_secrets
from app.utils.url_utils import same_origin
from app.utils.validation import validate_target_url

logger = get_logger(__name__)


def _log(db, scan, level, message):
    message = mask_secrets(message)
    db.add(ScanLog(scan_id=scan.id, level=level, message=message))
    db.commit()
    getattr(logger, level.lower(), logger.info)("[scan %s] %s", scan.id, message)


def _set_phase(db, scan, phase, percent):
    scan.phase, scan.progress_percent = phase.value, percent
    db.commit()


def run_scan(scan_id: int) -> None:
    db = SessionLocal()
    client = None
    sessions = None
    scan = None
    try:
        scan = db.get(Scan, scan_id)
        # The API atomically claims QUEUED -> RUNNING before scheduling this task.
        if scan is None or scan.status != ScanStatus.RUNNING:
            return
        scan.started_at = dt.datetime.utcnow()
        db.commit()
        validation = validate_target_url(scan.target_url)
        if not validation.allowed:
            raise ValueError(f"Target not authorized: {validation.reason}")

        def cancelled():
            with SessionLocal() as status_db:
                state = status_db.query(Scan.status).filter(Scan.id == scan_id).scalar()
                return state != ScanStatus.RUNNING

        profile = load_target_profile(scan.target_profile, scan.target_url)
        if "access" in scan.modules_list and (profile is None or not profile.access_checks):
            raise ValueError("Access-control checks require a configured lab profile.")
        client_options = {"timeout": scan.request_timeout, "target_url": scan.target_url, "should_cancel": cancelled}
        if profile and profile.ca_file:
            client_options["ca_file"] = profile.ca_file
        client = SafeHttpClient(**client_options)
        if profile:
            sessions = TargetSessions(profile, client, lambda: SafeHttpClient(**client_options, budget=client.budget))
            _log(db, scan, "INFO", "Configured target session authenticated and identity verified")
        _log(db, scan, "INFO", f"Scan started for {scan.target_url}")
        page_ids = {}

        def on_page(cp):
            page = Page(scan_id=scan.id, url=cp.url, parent_url=cp.parent_url, depth=cp.depth,
                        method=cp.method, status_code=cp.status_code, content_type=cp.content_type,
                        response_time_ms=cp.response_time_ms)
            db.add(page)
            db.flush()
            page_ids[cp.url] = page.id
            scan.pages_discovered += 1
            scan.requests_sent = client.request_count
            db.commit()
            if cp.error:
                _log(db, scan, "WARNING", f"Page could not be fetched: {cp.url}: {cp.error}")

        _set_phase(db, scan, ScanPhase.CRAWLING, 10)
        result = crawl(scan.target_url, scan.max_depth, scan.max_pages, client, on_page=on_page)
        if not any(cp.status_code is not None for cp in result.pages):
            raise RuntimeError("No target pages could be fetched; scan coverage is incomplete.")

        _set_phase(db, scan, ScanPhase.DISCOVERING_FORMS, 25)
        discovered = []
        seen_forms = set()
        for cp in result.pages:
            forms = form_detector.extract_forms(cp.url, cp.html)
            params = form_detector.extract_get_parameters(cp.url)
            if params:
                forms.append(form_detector.DetectedForm(cp.url, "GET", params))
            for form in forms:
                if profile and form.action == scoped_path(profile, profile.login_path):
                    continue  # login is configuration, not an injection test endpoint
                if not same_origin(form.action, scan.target_url):
                    continue
                key = (form.action, form.method, tuple((p.name, p.input_type, p.default_value) for p in form.parameters))
                if key in seen_forms:
                    continue
                seen_forms.add(key)
                record = FormRecord(scan_id=scan.id, page_id=page_ids[cp.url], action=form.action, method=form.method)
                db.add(record)
                db.flush()
                for p in form.parameters:
                    # Credentials/tokens are useful in memory, but never persist their defaults.
                    value = "" if p.input_type in {"password", "hidden"} or is_csrf_field(p.name) else (p.default_value or "")[:500]
                    db.add(Parameter(form_id=record.id, name=p.name, input_type=p.input_type, default_value=value))
                discovered.append((page_ids[cp.url], cp.url, form))
                scan.forms_discovered += 1
        db.commit()
        _log(db, scan, "INFO", f"Discovered {len(result.pages)} pages and {len(discovered)} form/query endpoints")

        seen_findings = set()

        def store(module, detection, page_id=None, **kwargs):
            finding = Finding.from_detection(module, detection, **kwargs)
            if not same_origin(finding.url, scan.target_url):
                raise ValueError("Finding is outside the scan origin")
            key = (finding.type, finding.url, finding.method, finding.parameter)
            if key in seen_findings:
                return
            seen_findings.add(key)
            values = finding.model_dump()
            values["evidence"] = mask_secrets(values["evidence"])
            db.add(Vulnerability(scan_id=scan.id, page_id=page_id, **values))
            scan.findings_count += 1
            db.commit()

        def test_inputs(module):
            detector = sql_injection if module == "sqli" else xss
            for page_id, page_url, form in discovered:
                replay = FormReplayClient(client, page_url, form)
                values = {p.name: p.default_value if p.default_value is not None else "test" for p in form.parameters}
                for p in form.parameters:
                    client.checkpoint()
                    if p.input_type in {"submit", "button", "hidden", "select", "checkbox", "radio", "file"} or is_csrf_field(p.name):
                        continue
                    finding = detector.test_parameter(replay, form.action, form.method, p.name, values)
                    if finding:
                        kind = "SQL Injection" if module == "sqli" else "Reflected XSS"
                        store(module, finding, page_id, vuln_type=kind)

        def passive(module):
            if module == "cookies":
                for (url, method), headers in client.cookie_responses.items():
                    client.checkpoint()
                    for finding in cookie_checker.check_cookies(url, headers):
                        store(module, finding, page_ids.get(url), url=url, method=method)
                return
            for cp in result.pages:
                client.checkpoint()
                response = cp.response
                if response is None:
                    continue
                if module == "headers":
                    findings = security_headers.check_headers(cp.url, response.headers) if cp.html else []
                else:
                    findings = information_disclosure.check_headers(cp.url, response.headers)
                    findings += information_disclosure.check_body(cp.url, response.text)
                for finding in findings:
                    store(module, finding, page_ids[cp.url], url=cp.url)

        phases = {
            "sqli": ScanPhase.TESTING_SQLI, "xss": ScanPhase.TESTING_XSS,
            "access": ScanPhase.TESTING_ACCESS_CONTROL,
            "headers": ScanPhase.CHECKING_HEADERS, "cookies": ScanPhase.CHECKING_COOKIES,
            "ssl": ScanPhase.CHECKING_SSL, "info": ScanPhase.CHECKING_INFO_DISCLOSURE,
            "dirs": ScanPhase.CHECKING_DIRECTORY_EXPOSURE,
        }
        errors = []
        modules = list(dict.fromkeys(scan.modules_list))
        # Include cookies set by probe POST responses, not only initial crawl pages.
        modules.sort(key=lambda module: module == "cookies")
        for index, module in enumerate(modules):
            client.checkpoint()
            try:
                if profile:
                    verify_identity(client, profile, profile.primary_identity)
                _set_phase(db, scan, phases[module], 30 + int(55 * index / max(len(modules), 1)))
                _log(db, scan, "INFO", f"Running module: {module}")
                if module in {"sqli", "xss"}:
                    test_inputs(module)
                elif module == "access":
                    for check in profile.access_checks:
                        for finding in access_control.check_access(sessions, check):
                            store(module, finding)
                elif module in {"headers", "cookies", "info"}:
                    passive(module)
                elif module == "ssl":
                    for finding in ssl_checker.check_target(client, scan.target_url):
                        store(module, finding, url=scan.target_url)
                elif module == "dirs":
                    findings, _ = directory_exposure.check_common_paths(client, scan.target_url)
                    findings += directory_exposure.check_robots_txt(client, scan.target_url)
                    for finding in findings:
                        store(module, finding)
                _log(db, scan, "INFO", f"Module completed: {module}")
            except ScanStopped:
                raise
            except Exception as exc:
                db.rollback()
                errors.append(module)
                logger.exception("Module %s failed for scan %s", module, scan.id)
                _log(db, scan, "ERROR", f"Module {module} failed: {type(exc).__name__}; coverage is incomplete")
            scan.requests_sent = client.request_count
            db.commit()

        client.checkpoint()
        if profile:
            verify_identity(client, profile, profile.primary_identity)
        scan.requests_sent = client.request_count
        if errors:
            raise RuntimeError(f"Modules failed: {', '.join(errors)}. Partial findings retained.")
        if client.error_count:
            raise RuntimeError(f"{client.error_count} request(s) failed or were blocked. Partial findings retained; coverage is incomplete.")
        _set_phase(db, scan, ScanPhase.ANALYZING, 92)
        scan.finished_at = dt.datetime.utcnow()
        _set_phase(db, scan, ScanPhase.GENERATING_REPORT, 96)
        for generator in (generate_html_report, generate_pdf_report):
            client.checkpoint()
            try:
                generator(db, scan)
            except Exception as exc:
                db.rollback()
                _log(db, scan, "WARNING", f"{generator.__name__} failed: {type(exc).__name__}")
        client.checkpoint()
        completed = db.query(Scan).filter(Scan.id == scan.id, Scan.status == ScanStatus.RUNNING).update(
            {Scan.status: ScanStatus.COMPLETED, Scan.phase: ScanPhase.DONE.value, Scan.progress_percent: 100},
            synchronize_session=False,
        )
        db.commit()
        if completed:
            _log(db, scan, "INFO", "Scan completed")
    except Exception as exc:
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan:
            db.refresh(scan)
            if scan.status != ScanStatus.CANCELLED:
                scan.status = ScanStatus.FAILED
                scan.error_message = mask_secrets(f"{type(exc).__name__}: {exc}")
            scan.finished_at = dt.datetime.utcnow()
            if client:
                scan.requests_sent = client.request_count
            db.commit()
            _log(db, scan, "WARNING" if isinstance(exc, ScanStopped) else "ERROR", f"Scan stopped: {exc}")
    finally:
        if sessions:
            sessions.close()
        if client:
            client.close()
        db.close()
