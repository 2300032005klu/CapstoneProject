# Final closure evidence — 2026-09-29

This is a new dated evidence folder. Prior frozen HTTP/HTTPS runs, recovery timings and UI
observations remain in their original locations. No frozen detector/fixture file was changed.

| File | Observation and boundary |
| --- | --- |
| `fixture-http.json` | Fresh real authorised 18-case HTTP run: TP 6, FP 0, TN 12, FN 0, incomplete 0; per-case labels/results; six severity matches; SQLite/report/ownership and external-target rejection checks |
| `environment.json` | Current Python/Node/package/OS/CPU observations, lockfile hashes and nine verified frozen source hashes; not historical resource equivalence or faculty approval |
| `hardware-memory.json` | RAM observation PENDING: system inventory access denied; no value invented |
| `zap-availability.json` | PATH/standard-directory search and unavailable Docker engine; live comparison PENDING, not a ZAP run |
| `review-package-check.json` | Three blank guidance rows match current implementation; criterion/reviewer/rationale fields blank; independent review PENDING |
| `pdf-demo.json` | Actual browser login, completed scan and PDF request; prepared link; owner/other-owner/no-auth statuses; PDF content/render inspection; browser file-save PENDING |
| `demo-report-api.pdf` | API-retrieved copy of the same owned scan's report, saved for inspection. This is **not** evidence that the browser Save PDF action succeeded |
| `demo-report-text.txt`, `pdf-page-1.png` … `pdf-page-4.png` | Extracted content and four rendered report pages inspected. Poppler emitted two display-font diagnostics, recorded in `pdf-demo.json`; pages were readable |
| `pytest-results.xml`, `pytest-output.log` | Full fresh backend suite: 109 passing, 0 failing, 245 deprecation warnings |
| `frontend-tests.log`, `frontend-build.log` | 10 passing frontend tests, no test warnings; successful production build, 107 modules |
| `test-summary.json` | Combined 119/119 passing, zero failures; test warnings counted separately from PDF-render diagnostics |
| `services.json` | Demo launcher exit 0 and cleanup message; fixture/frontend ports closed; temporary browser tab closed |
| `SHA256SUMS.json` | Integrity hashes for this folder's evidence files at closure, excluding the hash index itself |

## Reproduction

From `backend`, use `.venv/Scripts/python.exe` to run:

```powershell
.\.venv\Scripts\python.exe -m pytest -q --junitxml=validation/pytest-results.xml
.\.venv\Scripts\python.exe scripts/validate_capstone.py --expanded --output validation/new-run/fixture-http.json
.\.venv\Scripts\python.exe scripts/summarize_negative.py
.\.venv\Scripts\python.exe scripts/demo_workspace.py
```

From `frontend`, run `npm test` and `npm run build`. Use a new dated output folder for subsequent
evidence rather than overwriting this closure record. The frozen integrity test checks all manifest hashes.
The fresh closure runner output was supplemented with the existing dataset version/manifest hash;
case labels and measured results were not modified.

The browser used the real New scan form with only xss/sqli/access, `capstone` profile, depth 1,
50 pages and timeout 8 seconds. It completed with 13 pages, 12 forms, 193 requests and six findings.
Download PDF produced the explicit Save PDF link. The automated in-app download attempt timed out.
The API report copy was then independently parsed and rendered; all four pages were inspected.
Temporary reviewer/target credentials were not written to this evidence folder.

## Evidence still to obtain

- Follow `FINAL_DEMO_CHECKLIST.md` step 16 in the final viva browser: save/open the PDF,
  verify scan name/target/six findings/guidance, record browser version/date/file/screenshot
  under `manual-pdf/` here. That directory has no completed manual evidence yet.
- Faculty fills `../o3/FACULTY_REVIEW_FORM.md` and copied CSV, signs the review, and stores it at
  `../o3/completed/<YYYY-MM-DD>-<reviewer>/` with an index. Scores are still blank.
- Follow `../zap/PROTOCOL.md` if ZAP becomes available; approve common versions, workload,
  hardware/facility and resource conditions before claiming AC-4 equivalence.
- Obtain supervisor validation of the engineering contract, missing KPI targets/definitions,
  acceptance representativeness and final sign-off. Local recall/FPR are not universal accuracy.
