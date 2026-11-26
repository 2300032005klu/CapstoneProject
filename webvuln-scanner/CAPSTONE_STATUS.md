# CYBER-19 capstone status

Updated 2026-10-07. The existing FastAPI/SQLite/React architecture and all nine frozen
fixture/oracle/detector hashes are preserved. No Git metadata exists in this supplied checkout,
so tracked-file history/diffs cannot be reconstructed. This continuation added completion
harnesses and corrected report identification/download behavior; it did not rebuild the scanner.

PASS means the stated bounded condition is supported by evidence. PARTIAL means an acceptance
requirement remains. PENDING means required measurement/review is absent. These are engineering
assessments, not faculty signatures. Current evidence: `backend/validation/closure-2026-10-07/README.md`.

## O1–O5

| Objective | Status | Evidence | Remaining dependency / limitation |
| --- | --- | --- | --- |
| O1 — Problem validation and frozen engineering contract | PARTIAL | `ENGINEERING_CONTRACT.md`; `backend/lab/frozen-v2.json`; current environment/hash record | Faculty validation of the problem, contract, thresholds and resource envelope remains unsigned. No retrospective approval claimed. |
| O2 — XSS, Injection, Access Control and reproducible oracle | PASS | Frozen 18-case oracle; current HTTP/HTTPS runs; live ZAP per-case baseline in `backend/validation/zap/RESULTS.md` | PASS only for the implemented local scope. XSS is potential HTML injection, SQLi primarily error-based, access fixed two-account resources. ZAP comparison maps 12 cases; six access cases explicitly unsupported. |
| O3 — Severity scoring and remediation | PARTIAL | Six matching High severity expectations; normalized findings and DB/reports; `backend/validation/o3/README.md` and blank rubric/CSV/form | Independent remediation scoring/signature and agreed quality threshold pending. Rule consistency is not CVSS certification. |
| O4 — Integrated UI/backend/database/reports/authentication/logs/recovery and ZAP reference | PARTIAL | Current HTTP/HTTPS evidence, PDF/API/browser checks, current JUnit, recovery rerun, completed ZAP comparison | Technical integration passes. Final viva-browser PDF save/open confirmation remains. Timing is SQLite reconciliation only; no host/network recovery claim. |
| O5 — Accuracy, false positives, negative tests and independent acceptance | PARTIAL | Frozen per-case results, 5/5 negative categories, `backend/validation/final-kpi-summary.json`, review package | Independent technical acceptance, corpus representativeness, agreed thresholds and final sign-off pending. This is a regression set, not independently held-out data. |

## AC-1–AC-4

| Acceptance condition | Status | Evidence file | Result | Remaining manual dependency | Limitation |
| --- | --- | --- | --- | --- | --- |
| AC-1 — Representative operation / detection accuracy / false positives | PARTIAL | `backend/validation/closure-2026-10-07/fixture-http.json`, `fixture-https.json`; `backend/validation/zap/comparison.json` | Our scanner TP6 FP0 TN12 FN0; applicable ZAP TP4 FP1 TN7 FN0 | Approve representativeness and FPR threshold | 18 controlled local cases; six vulnerable, twelve safe; no general accuracy claim |
| AC-2 — Boundary and failure operation | PASS | `backend/validation/negative-tests/results.json`, current JUnit, `demo-safe-and-rejection.json` | 5/5 mapped categories pass; safe example zero findings; outside-scope target rejected; report ownership enforced | None for the tested conditions | Only approved categories and tested boundary/failure conditions |
| AC-3 — Independent acceptance evidence | PARTIAL | Frozen oracle, isolated fixture evidence, `backend/validation/o3/README.md` | Technical package ready; actual automated observations retained | Independent faculty/technical review, scores, signature and decision | Separate fixture code/oracle does not constitute an independent human review |
| AC-4 — Frozen resource envelope | PARTIAL | `backend/lab/frozen-v2.json`; `backend/validation/zap/run-metadata.json`; current environment record | Same live fixture/host, unchanged hashes, software/add-ons/configuration/runtime recorded | Supervisor approval of workload, resource limits and matching environment | Historical hardware/load equivalence was not frozen or approved in advance; no retrospective equivalence claim |

## KPI results

The reproducible command is `backend/.venv/Scripts/python.exe backend/scripts/final_kpis.py`
from the project root. Its JSON includes source hashes and derives values from individual
observations, actual JUnit results, reviewer rows and raw recovery durations.

| KPI | Measured result | Acceptance status / boundary |
| --- | --- | --- |
| 1 — Detection recall, TP/(TP+FN) | 100% = 6/6 | Meets the ≥95% numeric target only on this controlled local dataset; independent/general acceptance remains partial |
| 2 — FPR, FP/(FP+TN) | 0% = 0/12 | Twelve safe local cases; approved threshold pending |
| 3 — Remediation quality | PENDING INDEPENDENT REVIEW | 0/3 reviewed entries; no invented score, average or signature |
| 4 — Unsafe/unauthorised outcomes | 0 failed tests among 4 mapped scope/authentication tests | Bounded regression proxy, not a universal incident count; missing/skipped/error tests do not become zero |
| 5 — Attack-path detection/prevention | NOT MEASURED / REQUIRES APPROVED DEFINITION | Point findings are not attack-chain metrics; no prevention or exploit-chain system implemented |
| 6 — Secure recovery | Original 30 trials: 0 failures; p50 8.81 ms, p95 10.30 ms, p99 15.09 ms | Recomputed from original raw durations; SQLite startup reconciliation only, excluding process boot and host/network restoration. Fresh 30-trial rerun also had zero failures and is separately retained. |

## Ground truth and baseline

| Category | Cases | TP | FP | TN | FN | Incomplete | Recall | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| XSS | 6 | 2 | 0 | 4 | 0 | 0 | 100% | 0% |
| Injection | 6 | 2 | 0 | 4 | 0 | 0 | 100% | 0% |
| Access Control | 6 | 2 | 0 | 4 | 0 | 0 | 100% | 0% |
| Total | 18 | 6 | 0 | 12 | 0 | 0 | 100% | 0% |

Both HTTP and HTTPS runs confirm the same classifications, six severity expectations,
SQLite integrity/persistence, HTML/PDF generation and ownership. Untrusted local TLS is rejected
unless its explicit lab CA is configured. Original six-case and previous dated evidence remain.
The v2 corpus contains six development cases and twelve additional regression cases.

**ZAP is now executed, not pending.** ZAP 2.17.0 tested the same live fixture with rules 40012/40018.
On the same 12 comparable cases: our scanner TP4 FP0 TN8 FN0; ZAP TP4 FP1 TN7 FN0.
The ZAP false positive is TEST-INJ-03's generic error response, which executes no database query.
All 101 recorded active probes were authenticated/accepted; completed rule counts match observed
traffic. Six access cases are unsupported by the current protocol. No broad superiority claim.
`backend/validation/zap/RESULTS.md` lists expected/observed results for every fixture.

Earlier ZAP setup failures are retained. Two ZAP startup warnings and one Firefox-profile error
remain recorded; they concern unused browser/client integration. No browser-based ZAP scan is
claimed. The mapped HTTP rules completed and the session adapter reported no errors.

## Report and demo verification

Browser login → scan → Scan History → View results → Download PDF was exercised. The owned
API returned 200, `application/pdf`, `vulnerability-scan-1.pdf`; another owner received 404,
and unauthenticated access 401. Four PDF pages were parsed and visually inspected: correct ID,
name, loopback target, six findings, severity and remediation. HTML preview showed the same scan.
The in-app browser download event timed out; its disk-save result is not asserted.

Only PDF manual action: **Click Download PDF, save the file, open it and verify the correct scan
information.** The UI now initiates download on the first click and retains a save-again link.
Use `FINAL_DEMO_CHECKLIST.md`; the safe XSS example and unauthorised rejection were also executed.

## Automated tests and known diagnostics

- Backend: 127 passed / 0 failed, 246 deprecation warnings.
- Frontend: 12 passed / 0 failed, no reported test warnings.
- Combined: 139 passed / 0 failed. Production build and dependency consistency checks pass.
- Negative campaign: all five mapped conditions pass. Frozen hashes match.
- PDF renderer emitted two missing-display-font diagnostics; all four rendered pages remain readable.
- Temporary fixture/API/frontend/session-bridge/ZAP services are stopped after verification;
  see current `services.json`. Review scores and faculty signatures remain blank.

## Remaining human actions

1. Faculty approves problem/contract, missing KPI thresholds/measurement definitions, corpus
   representativeness and resource envelope, explicitly recording any accepted limitations.
2. Independent reviewer scores the prepared guidance, conducts technical review and signs the form.
   Save real evidence in `backend/validation/o3/completed/<actual-date>-<reviewer>/` and rerun the KPI
   command with `--review` pointing to the completed CSV. Calculation does not replace sign-off.
3. Save/open the PDF in the final viva browser and record the result, then obtain final acceptance.

No additional feature coding is required for the bounded scope completed here. If a reviewer
identifies a real defect, that review may require a specific correction; no result is pre-approved.
