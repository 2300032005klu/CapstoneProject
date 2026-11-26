# CYBER-19 engineering contract — closure record

Recorded 2026-09-29 from the existing implementation and supplied charter. This is a
reviewable engineering record, not a claim of faculty approval. The dataset/rules were
frozen on 2026-09-21; this document does not retrospectively freeze hardware or acceptance thresholds.

## Problem and scope

Students need a reproducible way to discover a bounded set of web vulnerabilities,
inspect evidence and severity, and obtain practical remediation guidance without
scanning unauthorised systems. CYBER-19 demonstrates this workflow in isolated labs.

The evaluated scope is potential reflected HTML/XSS injection, reproducible error-based
SQL injection, and fixed two-account object access checks. Existing passive checks remain
available but are excluded from the labelled three-module evaluation. No general
business-logic coverage, exploit chains, brute force, public discovery or AI/ML is claimed.

## Requirements and evidence

| Requirement | Implementation/evidence |
| --- | --- |
| Explicit authorisation and bounded network activity | `backend/app/config.py`; shared scope/client controls; `backend/tests/test_backend.py`; negative campaign |
| Three reproducible detector categories | `backend/app/scanners/{xss,sql_injection,access_control}.py`; `backend/lab/oracle-v2.json` |
| Independent expected-result oracle | Flask/SQLite fixture implementation does not import detectors; labelled vulnerable/safe routes and explanations in `backend/lab/oracle-v2.json` |
| Separate target authentication and rotating CSRF handling | Operator profile example, credential environment references, isolated target clients; capstone tests |
| Normalized findings, severity and guidance | Scanner Finding model and `backend/app/services/{severity,remediation}.py`; six severity checks |
| Persistent owned results and reports | FastAPI API, SQLite models, JWT ownership, HTML/PDF; HTTP/HTTPS validation |
| Usable frontend and honest progress | Existing React/Vite workspace; actual counters, incomplete/failed states; UI evidence |
| Safe interruption | Bounded requests and cancellation; startup reconciliation retains findings/logs and does not replay a scan; recovery trials |
| Reproducible evaluation | Frozen manifest, per-case TP/FP/TN/FN/incomplete results; live ZAP executed; independent human review remains pending |

## Architecture and authorised fixtures

Browser → same-origin API proxy → FastAPI/JWT ownership checks → bounded scan worker →
shared authorised HTTP client → isolated Flask/SQLite fixture. The worker stores findings
and activity logs in SQLite; reports read the owned stored results. Scanner JWTs and
target-account sessions are separate. A single backend process is the supported capstone setup.

`backend/lab/frozen-v2.json` identifies CYBER19-local-v2: 18 cases, six per category,
two vulnerable and four safe per category. It hashes fixture source, oracle, target profile,
detectors, evaluation, severity and remediation. The original six development cases and
twelve regression cases are not independently held-out acceptance data.
Use only the launcher's loopback origin and generated test accounts during the demo.

## Threats, risks and controls

| Risk | Existing control and remaining limit |
| --- | --- |
| Requests escaping authorisation or leaking sessions | Host allowlist plus address checks, exact-origin redirect checks, separate clients; regression boundary tests |
| Unbounded or disruptive probes | Request/rate/response/time/depth/page limits; harmless XSS marker and fixed resource IDs; only disposable lab targets |
| False confidence from escaped content or generic errors | XSS context checks and SQLi interleaved controls; incomplete auth/CSRF treated explicitly; narrow detection scope remains |
| Reading another user's results | JWT ownership enforced for scans/reports; unauthenticated 401 and other-owner 404 verified |
| Lost findings after interruption | Persisted findings/logs retained; running jobs fail on restart without automatic replay; recovery excludes host/process boot |
| Exposure of target credentials | Server environment references, profile metadata only in UI, evidence redaction; operator must secure its environment |
| Overstated evaluation | Frozen small local corpus, explicit oracle, separate independent review; no real-world accuracy claim |

## Acceptance rules and resource envelope

The exact O1–O5 / AC-1–AC-4 wording and KPI mapping are in `CAPSTONE_STATUS.md`.
PASS requires evidence for the stated bounded condition. PARTIAL means evidence exists
but acceptance requirements remain. PENDING means the required measurement/review is absent.
Missing review scores and unfinished scans must never be converted into safe results.

Only the ≥95% detection target is supplied. FPR, remediation quality, unsafe outcome,
attack-path and complete recovery-time targets/measurement definitions require supervisor
confirmation. The implementation's prohibition on unauthorised scanning remains mandatory.

Frozen workload: modules xss/sqli/access, max depth 1, max pages 50; observed 13 pages,
12 forms, 193 requests, six findings. `backend/validation/closure-2026-09-29/environment.json`
records current software/hardware observations and code/lockfile hashes. It is not proof
that historical and final hardware, runtime versions, competing load or facility limits
were identical or approved. A live ZAP comparison was completed on 2026-10-07 against the same fixture instance.
Its configuration/software/machine observations are in `backend/validation/zap/run-metadata.json`.
The resource envelope was not independently approved in advance; obtain explicit supervisor
review of that limitation rather than claiming retrospective equivalence.

Faculty/supervisor approval: ____________________ Date: ____________________
Approved KPI thresholds and resource limits evidence: ____________________
