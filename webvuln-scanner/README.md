# Web Vulnerability Scanner

## Project Overview

CYBER-19 is an engineering capstone for authorised local web testing. It discovers pages and
forms, checks XSS, Injection and Access Control, and produces findings with severity,
evidence and remediation. See [final status](FINAL_COMPLETION_STATUS.md) for measured results
and genuine acceptance gaps.

## Architecture

React/Vite UI → FastAPI with JWT ownership → bounded scanner → authorised fixture.
SQLite stores users, scans, findings and logs. HTML/PDF reports use stored results with
per-user ownership checks and separate administrator-only cross-account endpoints.
Target login sessions are separate from scanner accounts. Use one backend worker.

## Requirements

Python 3.12, Node.js/npm, and PowerShell on Windows. Internet is needed for initial dependency
installation. Java 17+ and the official ZAP distribution are needed only for the ZAP comparison;
this machine was verified with Java 21 and ZAP 2.17.0. Active tests use disposable loopback fixtures.

## Installation

From the project root:

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
if (!(Test-Path .env)) { Copy-Item .env.example .env }
cd ../frontend
npm.cmd ci
```

Preserve an existing `.env`. Set a random `JWT_SECRET_KEY` of at least 32 characters in it.
Copied virtual environments are not portable; create your own on a different machine.

## Run Backend

From `backend`, after configuring `.env`:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

SQLite initializes automatically and retains history. Configure `AUTHORIZED_TARGETS` and
operator-owned target profiles for your authorised private lab. The supplied demo launcher
configures its own disposable environment automatically.

## Run Frontend

In another terminal, from `frontend`:

```powershell
npm.cmd run dev -- --host localhost
```

Open `http://localhost:5173` for the public product page. Use **Sign in** or **Get started**
to enter the workspace. Keep the hostname as `localhost` throughout the OAuth flow;
`localhost` and `127.0.0.1` use separate browser cookies.
If the app is opened at `127.0.0.1`, the Google sign-in button switches to `localhost`
before starting OAuth so the state cookie matches the configured callback host.
The `/api` development proxy uses port 8000 by default;
`VITE_API_PROXY_TARGET` overrides it. Register a scanner account for persistent use.
`npm.cmd run build` creates a production bundle that requires a same-origin `/api` proxy.

## Google Sign-In

Google sign-in is optional; email/password login continues to work without Google credentials.
In Google Cloud Console, configure the OAuth consent screen and create an OAuth client ID for
a Web application. Add `http://localhost:5173` as an authorised JavaScript origin and
`http://localhost:8000/api/auth/google/callback` as an authorised redirect URI. Copy the
client ID, client secret, and that exact redirect URI into `backend/.env` as
`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI`. Keep the client secret
only in the backend environment; never put it in a frontend `.env` file. Set
`ALLOW_REGISTRATION=false` to prevent creating new accounts through either registration method.
Restart the backend, then use **Continue with Google** on the login or registration page.
For deployment, use HTTPS redirect/origin URLs and add the frontend origin to `CORS_ORIGINS`.

## Admin Panel

Sign in using the server-configured `ADMIN_EMAIL` and `ADMIN_PASSWORD`; change the example
values in `backend/.env` before any shared or deployed use. The admin panel has independent
sections for platform overview, user management, global scan monitoring, security analytics,
scanner health, authorized targets, and contact requests. Users can raise queries from Contact
us in their workspace; administrators can review and reply in the inbox, and users can see those
replies on their Contact us page. Global scan inspection and report access require an
administrator token. Target profiles remain operator-configured shared lab profiles; their
credentials are not shown in the panel. Rejected target attempts are recorded from this version
onward with URL query strings and fragments removed. The backend does not currently store a
worker heartbeat, so worker liveness is explicitly reported as unavailable rather than inferred.

## Start Local Test Fixture

For the clean viva demonstration, run from the project root:

```powershell
.\backend\.venv\Scripts\python.exe backend/scripts/demo_workspace.py
```

This one launcher starts the fixture, backend and frontend on free loopback ports, then prints
URLs and a temporary reviewer login. It supplies two generated target identities and the
`capstone` profile. Keep its terminal open; Ctrl+C stops all three services and removes demo data.
Follow [the demo checklist](FINAL_DEMO_CHECKLIST.md).

## Run Scan

Log in, choose New Scan, enter the printed target URL, select `capstone`, and enable only XSS,
SQL Injection and Access Control. Use depth 1, 50 pages and an 8-second request timeout.
Start the scan and follow real progress, then open each finding's Details.
For a safe/no-finding example use the printed origin plus `/xss/safe`, the same profile,
only XSS, and depth 0. No findings does not establish that a website is secure.

## Run Tests

From `backend`:

```powershell
.\.venv\Scripts\python.exe -m pytest -q --junitxml=validation/pytest-results.xml
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe scripts/summarize_negative.py
```

From `frontend`: `npm.cmd test`, `npm.cmd run build`, and `npm.cmd ls --depth=0`.

## Run Evaluation

From `backend`:

```powershell
.\.venv\Scripts\python.exe scripts/final_evidence.py
.\.venv\Scripts\python.exe scripts/validate_capstone.py --https --expanded --output validation/o5/frozen-https.json
.\.venv\Scripts\python.exe scripts/final_kpis.py
```

The first command verifies the frozen hashes, executes all 18 labelled cases and measures
30 SQLite recovery trials. Preserve dated evidence before rerunning. Never re-freeze or tune
rules against this dataset. The KPI command derives values from evidence and leaves missing
review scores pending. Give [the unscored review package](backend/validation/o3/README.md)
to an independent reviewer. Results apply only to these local regression fixtures.

## Run ZAP Comparison

From the project root:

```powershell
.\backend\.venv\Scripts\python.exe backend/scripts/run_zap_comparison.py
```

See [exact prerequisites and outputs](RUN_ZAP_COMPARISON.md). Both scanners use the same frozen
live fixture. Access Control is unsupported by this comparison protocol. A completed benchmark
is not proof of perfect detection or general superiority.

## Generate Reports

Scan History → completed scan → View results → View HTML or Download PDF.
The authenticated PDF is named `vulnerability-scan-<id>.pdf` and includes scan ID, target,
findings, severity, evidence and guidance. Other users cannot retrieve it. If the browser
blocks the automatic save, use the visible Save PDF again link.

## Project Limitations

XSS covers implemented reflection contexts; it does not prove universal browser execution.
SQL Injection validation is primarily error-based. Access Control uses configured identities
and resources, not automatic discovery of every authorization flaw. The HTTP crawler does
not reproduce full JavaScript-heavy application behavior. New vulnerability classes require
new detection logic and validation; no AI, zero-day prediction or attack-chain measurement is
implemented. Recovery timings cover database/startup reconciliation only. Zero findings means
“No vulnerabilities detected within supported checks and tested scope.” Independent acceptance,
approved thresholds and faculty sign-off are separate from software tests.

## Safety / Authorised Use

Use only systems you are authorised to test. This implementation additionally requires an
operator allowlisted hostname and private/loopback resolved addresses; public and metadata
addresses remain blocked even if listed. Credentials stay server-side through environment
references. Redirects, request volume, rate, size and runtime are bounded. Do not disable
these controls to run a demo. Failed/cancelled/interrupted scans retain evidence and have
incomplete coverage; start a new scan to retry.
