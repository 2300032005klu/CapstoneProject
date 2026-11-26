# Backend foundation review

This is the historical first-pass review. Access-control scanning, target sessions, CSRF refresh,
interrupted-job recovery and HTTPS fixtures were completed afterward; see [CAPSTONE_STATUS.md](CAPSTONE_STATUS.md).

Reviewed and validated on 2026-09-21. Scope: inspect and repair the existing backend, preserve working
modules, stop before frontend development or formal evaluation/benchmarking.

## 1. Current architecture

`backend/app/main.py` creates FastAPI and initializes SQLAlchemy/SQLite during lifespan startup.
JWT-authenticated routers cover authentication, owned scans, dashboard summaries, findings and reports.
The scan API creates a record, atomically starts it, and dispatches `services/scanner.py` with
FastAPI BackgroundTasks. The worker opens its own session, validates the target, crawls it, discovers
forms/query parameters, runs modules, validates common findings, stores them and generates reports.

The separation already suited this project; it did not need a new framework or folder hierarchy.

| Area | Existing files | Current assessment |
| --- | --- | --- |
| Entry point/config | `app/main.py`, `app/config.py` | Operational; portable paths and constrained lab settings |
| API/auth | `app/api/*`, `services/auth_service.py`, `schemas/*` | Owned CRUD/status/findings/report APIs; validation endpoint added |
| Crawl/discovery | `services/crawler.py`, `services/form_detector.py`, `utils/url_utils.py` | Bounded BFS and basic HTML forms/query discovery; no JavaScript rendering |
| HTTP safety | `utils/validation.py`, `utils/http_client.py` | Explicit isolated allowlist, exact origin, per-hop validation, DNS pinning and limits |
| Orchestration | `services/scanner.py` | Real cancellation, module isolation, accurate request counts and explicit incomplete status |
| Analysis | `schemas/finding.py`, `services/severity.py`, `services/remediation.py` | Common validated adapter; deterministic type-to-severity and remediation mappings |
| Storage | `database/database.py`, `models/*` | SQLite retained; ownership/scan/page/form/parameter/finding/log/report relationships |
| Reporting | `services/report_generator.py`, `api/reports.py` | Working HTML/PDF API; repeat generation reuses report rows |
| Logging | `utils/logging.py`, `models/scan_log.py` | Console logging plus persisted scan logs; masking also applied to stored log/evidence text |
| Tests | `tests/*`, `scripts/smoke_lab.py` | Original tests plus safety, integration, failure-path and real localhost validation |
| Infrastructure | requirements files, `.env`, new `.env.example` | Copied environments were broken; no Docker/Compose files exist |

## 2. What already existed

- FastAPI, SQLAlchemy models, SQLite data, JWT auth, user-scoped APIs and React API consumers.
- Seven connected scanner modules, BFS crawling, form parsing and parameter discovery.
- Severity/confidence enums, remediation text and finding timestamps.
- HTML/PDF generation with existing report artifacts, and database scan logs.
- Twenty-three unit tests covering URL helpers, allowlisting, forms, headers and severity.
- A deliberately vulnerable Flask lab with actual SQL concatenation, HTML reflection and a backup route.

No circular import or missing application-module import was found after restoring the environment.
The main architecture was usable; most defects were at integration and safety boundaries.

## 3. Problems found

- Both copied `venv` launchers referenced another user's Python installation. The README claimed
  Docker/Compose files and environment templates that were absent; the lab DB path assumed Unix.
- Private-network authorization was enabled by default and included reserved/multicast/link-local
  addresses. Explicitly allowlisted hosts skipped DNS and metadata resolution checks entirely.
- Automatic redirects bypassed validation; crawler scope checked hostname alone. Form actions could
  post probes to another host/port. Environment proxies and a second DNS lookup weakened scoping.
- Response truncation occurred after full download. No total scan request budget existed and request
  counters were estimates; clients leaked when workers failed.
- Duplicate queued starts could dispatch the same scan twice. Cancellation did not stop the worker.
  Restarts appended results and counters to the previous attempt. Failed DB transactions were not
  rolled back before attempting to persist failure state.
- Duplicate queued links could crowd out unique pages. Query discovery depended on nonempty HTML;
  implicit query forms were tested but not stored. Duplicate/external/disabled form controls were unsafe.
- SQLi used a missing baseline as empty text. XSS could flag JSON/plain text as HTML reflection.
  Ordinary successful admin/login pages and redirected paths were called exposed sensitive paths.
- Per-module return types differed; persisted findings lacked detector identity and validation status.
  One detector exception aborted all remaining modules. Unreachable targets could be marked completed.
- Re-fetching pages separately for passive checks wasted requests; cookie folding lost distinctions,
  while cookies set on POST responses were missed. TLS used an independent socket on port 443 and
  mislabelled all certificate errors as hostname mismatches.
- Report rows accumulated on every download; automatic reports lacked a finished timestamp, and a
  target URL was interpolated unescaped into one PDF paragraph.
- Default JWT secret was predictable. Passwords could exceed bcrypt's byte limit and silently truncate.
- Access-control tests, authenticated target sessions, formal evaluation fixtures and job durability
  were missing. No blockchain implementation was found.

## 4. Changes made

- **config, validation, URL/HTTP helpers:** explicit isolated authorization; credential/malformed URL
  rejection; pinned destination IP; exact origin at every hop; no environment proxies; streamed
  size cap; request/duration/redirect limits; accurate attempts; original query-key preservation.
- **crawler and form detector:** deduplicate scheduled/final URLs and forms, enforce full origin,
  retain responses for passive checks, omit disabled/non-submittable controls, persist query endpoints.
- **scanner service:** retain the same workflow with independent module failure handling, rollback,
  client cleanup, cancellation checkpoints, common finding validation/deduplication, and incomplete
  scan errors. Cookie checks also consume observed POST/redirect Set-Cookie headers.
- **finding schema/model/API and database:** add common normalization with method/parameter/evidence,
  module, status, confidence, deterministic severity, remediation and timestamp. Add two SQLite
  columns non-destructively and enable foreign-key enforcement for application connections.
- **scan routes/schema:** add target validation; cap timeouts; atomically claim starts; make terminal
  records immutable; preserve cancellation; reject deletion of active RUNNING scans.
- **SQLi/XSS/header/cookie/TLS/directory modules:** fix the concrete baseline, content-type, cookie,
  CSP, scope/port and evidence problems above. Remove SQL boolean-tautology probes; retain only the
  existing small syntax-breaking probe subset. Do not infer access-control defects from HTTP 200.
- **auth and reports:** keep bcrypt hashes with direct bcrypt verification and byte-length validation;
  replace placeholder JWT keys; make report directories when needed, escape PDF URL markup and
  reuse report rows. Retain current output layout and endpoints.
- **requirements, tests, setup:** create usable Python 3.12 `.venv`; remove unused requests, lxml,
  passlib and pytest-asyncio requirements; add local `.env.example`, backend tests and real smoke
  script; fix Flask lab path/loopback binding; correct README claims. Frontend code is unchanged.

## 5. Backend status and evidence

- **Application:** starts successfully as a real Uvicorn process bound to loopback; health/auth/scan
  and report endpoints were exercised. Smoke-test processes are stopped afterward.
- **Tests:** 58 passed. The original 23 are included. Remaining warnings are deprecations from
  existing datetime/schema code and pinned dependencies; they are not test failures.
- **Dependencies:** Python 3.12.14 with the existing direct version pins; `pip check` passes.
- **Database:** fresh database, finding persistence, report reuse, foreign-key integrity, deletion
  cascades and additive migration/idempotence tested. No reset or replacement of user scan history.
  Migration was also run twice on a copy of the supplied database: 1 user, 1 scan, 31 findings and
  2 reports were preserved; SQLite integrity and foreign-key checks passed. The original file is unchanged.
- **Crawler:** live bundled target discovered 4 pages and 3 forms. Fixtures verify duplicate-link
  behavior, form/query discovery, same-origin boundaries and GET/POST plumbing.
- **Modules:** all seven execute. The real lab smoke completed 48 HTTP requests and produced 34
  findings, including SQLi, reflected XSS, insecure cookies and exposed backup evidence. These counts
  are a smoke check of the bundled app, not a benchmark or an accuracy claim.
- **Target validation:** tests cover approved/rejected targets, malformed URLs, public/metadata and
  mixed DNS results, DNS changes, redirect/port escape, limits and cancellation. No external scans run.
- **Reports:** HTML and PDF endpoints pass; findings retain confidence and remediation. XSS/SQLi
  observations remain potential findings requiring verification.

## 6. Remaining backend work

1. Add a small fixture-driven access-control module with explicit protected resources and expected
   permissions. Multi-account checks need separate authorized target sessions and known expectations.
2. Improve XSS context analysis and negative cases (comments, inert HTML, script contexts); current
   reflected-markup evidence does not prove script execution. Expand injection negative fixtures
   before claiming accuracy; repeated input names and complex browser form semantics need follow-up.
3. Add explicit POST-form safety policy and authenticated/CSRF-aware workflows for more complex labs.
   Syntax probes themselves are limited, but submitting an application form can still change state.
4. Recover interrupted jobs after process restarts and add bounded concurrency/queueing before
   supporting multiple users/workers. BackgroundTasks are local to one process and not durable.
5. Add HTTPS lab fixtures for a trusted private CA, expiry and hostname failure; current real smoke
   covers HTTP. The HTTP transport rejects invalid certificates; it never disables TLS verification.
6. Complete packaging only if needed: Docker assets are absent; PostgreSQL migrations/drivers are
   not validated. Address deprecation warnings and dependency security maintenance separately.
7. Later, build labelled lab fixtures and evaluate false positives/negatives. No formal benchmarking
   or blockchain work was done in this backend-foundation pass.

## 7. Recommended Prompt 2

Implement and test explicit lab access-control expectations and authenticated session fixtures,
then improve SQLi/XSS negative-case validation using local vulnerable and corrected examples.
Keep the common finding contract and request boundary. Continue backend work before a frontend
redesign or formal evaluation. If blockchain is a capstone requirement, specify its purpose first.
