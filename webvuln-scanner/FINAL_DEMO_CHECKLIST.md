# Final viva checklist

From the project root, run:

```powershell
.\backend\.venv\Scripts\python.exe backend/scripts/demo_workspace.py
```

This starts the authorised fixture, backend and frontend, and prints fresh URLs plus a temporary
reviewer login. Keep the terminal open. Demo records are disposable. Do not reuse old printed ports.

1. [ ] Open the printed frontend URL and log in with the printed reviewer account.
2. [ ] New Scan: name the assessment, enter the printed target URL and select `capstone`.
3. [ ] Enable only XSS, SQL Injection and Access Control. Set depth 1, pages 50 and timeout 8 seconds.
4. [ ] Start the scan. Show actual phase, pages/forms/requests and activity log while it runs.
5. [ ] After completion, show six findings: two XSS, two Injection, two Access Control.
6. [ ] Open an XSS finding's Details. Explain its HTML reflection evidence and execution limitation.
7. [ ] Open an Injection finding's Details. Explain repeated database-error evidence and controls.
8. [ ] Open an Access-Control finding's Details. Explain the configured two-account resource check.
9. [ ] Show High severity, impact and remediation. Rule agreement is not CVSS certification;
   independent remediation quality review remains separate.
10. [ ] Run the safe example: target = printed origin plus `/xss/safe`, profile `capstone`,
    only XSS, depth 0. Completion should show zero findings. Say: “No vulnerabilities detected
    within supported checks and tested scope.” This does not guarantee website security.
11. [ ] In New Scan, enter `https://example.com`, choose no target session and submit.
    Show the authorisation rejection. The scanner must reject it before contacting the target.
12. [ ] Open Scan History and reopen the original six-finding completed assessment.
13. [ ] Choose View HTML. Check scan ID/name, loopback target, six findings, severity and guidance.
14. [ ] **Click Download PDF, save the file, open it and verify the correct scan information.**
    Expected filename: `vulnerability-scan-<id>.pdf`. Confirm the same scan ID/name, target,
    six findings, severity and remediation. If automatic saving is blocked, use Save PDF again.
    Record the browser/version, date and saved-file evidence in a dated `manual-pdf/` folder.
    This save/open confirmation is the only remaining PDF action; API/content/ownership checks passed.
15. [ ] Open Evaluation: TP 6, FP 0, TN 12, FN 0; recall 100%, FPR 0%, only on the frozen local corpus.
16. [ ] Show the completed ZAP comparison and `backend/validation/zap/RESULTS.md`:
    applicable 12 cases = TP 4, FP 1, TN 7, FN 0; access cases unsupported. Explain the disagreement.
17. [ ] Show `backend/validation/final-kpi-summary.json`: missing human scores and attack-path
    definitions remain explicit. Recovery timing measures only SQLite reconciliation.
18. [ ] Show latest tests and the blank independent review package. Do not claim signed acceptance.
19. [ ] Ctrl+C in the launcher; confirm all temporary services stopped. For a noninteractive
    launcher, create `backend/validation/.stop-ui` and wait for its stopped message.

Faculty/reviewer: ____________________ Date: ____________________
PDF save/open outcome and evidence path: ____________________
Acceptance decision and remaining actions: ____________________
