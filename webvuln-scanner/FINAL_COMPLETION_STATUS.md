# Final technical completion status — 2026-10-07

### Software Implementation

The existing scanner, authenticated sessions/CSRF handling, normalized severity/remediation,
SQLite, owned HTML/PDF reports and restart recovery remain integrated. This pass added a live,
one-command ZAP runner, evidence-derived KPI calculator and complete unscored reviewer handoff.
PDF download is one click with a fallback link; both report formats identify the scan ID and the
PDF filename matches it. No new vulnerability modules, redesign, AI or architecture replacement.

### Automated Testing

139/139 tests pass: 127 backend, 12 frontend; zero failures, 246 backend deprecation warnings.
Production build and dependency checks pass. Fresh HTTP/HTTPS runs: TP6 FP0 TN12 FN0,
incomplete0, six matching severities; persistence/report/ownership and scope/TLS rejection pass.
All five negative-test categories pass. A fresh 30-trial recovery rerun had zero failures.
All nine frozen hashes match. Evidence: `backend/validation/closure-2026-10-07/README.md`.

### O1–O5

O1 PARTIAL (faculty contract approval); O2 PASS within validated scope; O3 PARTIAL
(independent guidance review); O4 PARTIAL (final browser PDF save/open); O5 PARTIAL
(independent acceptance). Detailed evidence and boundaries: `CAPSTONE_STATUS.md`.

### AC-1–AC-4

AC-1 PARTIAL (independent representativeness/threshold approval); AC-2 PASS for tested boundaries;
AC-3 PARTIAL (independent review/signature); AC-4 PARTIAL (approved resource envelope absent).

### KPI Results

Recall 100% (6/6), FPR 0% (0/12), only on frozen local fixtures. Remediation quality:
PENDING INDEPENDENT REVIEW. Unsafe outcomes: zero failures in four mapped scope/authentication
tests, a bounded proxy. Attack paths: NOT MEASURED / REQUIRES APPROVED DEFINITION.
Original 30-trial recovery evidence: p50 8.81 ms, p95 10.30 ms, p99 15.09 ms, zero failures;
database/startup reconciliation only. `backend/validation/final-kpi-summary.json` records formulas,
raw-evidence sources and hashes. The ≥95% target is not certified outside the local corpus.

### ZAP Benchmark

COMPLETED with ZAP 2.17.0 on the same live frozen fixture. Comparable 12-case result:
TP4 FP1 TN7 FN0; six access cases unsupported. The false positive is the safe generic-error
fixture. All 101 active probes were accepted; rule completion/traffic counts match. Two startup
warnings and one Firefox-profile error are recorded for unused browser integration; mapped HTTP
rules and the session adapter completed. No scanner-superiority claim. See `RUN_ZAP_COMPARISON.md`
and `backend/validation/zap/RESULTS.md`.

### Remaining Human Actions

- Faculty approves contract, thresholds/definitions, representativeness and resource envelope.
- Independent reviewer supplies actual scores, technical assessment and signature using the ready package.
- In the final demo browser, click Download PDF, save/open it and verify the scan information.
- Supervisor gives final acceptance after reviewing this evidence.

No further coding is required for the completed bounded scope. Software completion is not
independent capstone acceptance. Temporary validation services have been stopped.
