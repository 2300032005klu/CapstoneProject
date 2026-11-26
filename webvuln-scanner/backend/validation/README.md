# Validation evidence and reproduction

The `o2-http.json` and `o2-https.json` files retain the original six-case results.
Current expanded evidence lives alongside them; no original evidence was moved.

| File | Meaning | Reproduce from backend |
| --- | --- | --- |
| `o5/frozen-evaluation.json` | 18-case HTTP pipeline, per-category confusion counts, database/reports/ownership checks | `python scripts/final_evidence.py` |
| `o5/frozen-https.json` | Same 18 routes over trusted local HTTPS; untrusted CA must fail | `python scripts/validate_capstone.py --https --expanded --output validation/o5/frozen-https.json` |
| `o3/severity.json` | Expected vs actual severity for detected vulnerable fixtures | `python scripts/final_evidence.py` |
| `o3/remediation-review.csv` | Blank human reviewer form; never overwritten on rerun | Human assessment using RUBRIC.md |
| `recovery/trials.json` | 30 measured local reconciliation durations | `python scripts/final_evidence.py` |
| `negative-tests/results.json` | Five boundary categories indexed to actual passing JUnit cases | Run pytest with JUnit, then `python scripts/summarize_negative.py` |
| `zap/comparison.json` | Live 12-case baseline plus six unsupported access cases | `python scripts/run_zap_comparison.py` |
| `o4/ui-verification.json` | Manually observed browser checks and explicit host limitations | Run `python scripts/demo_workspace.py`, follow the recorded checks |
| `pytest-results.xml`, `pytest-output.log` | Full backend results and deprecation warnings | `python -m pytest -q --junitxml=validation/pytest-results.xml` |
| `frontend-tests.log`, `frontend-build.log` | Frontend request/formatting tests and production build | From frontend, `npm test` and `npm run build` |

Use `.venv/Scripts/python.exe` in place of `python` unless that environment is already active.

The v2 corpus contains six XSS, six Injection and six Access-Control cases: six vulnerable and twelve safe.
Its frozen manifest is `../lab/frozen-v2.json`; stable IDs and independent explanations are in
`../lab/oracle-v2.json`. It combines the six known development cases with twelve additional regression
cases. It is not an independently held-out acceptance set. No detection rules were tuned after freeze.

Incorrect owner baselines, invalid identities and denied CSRF replays are incomplete-coverage boundary
tests, not safe acceptance cases. Same-user baselines are verified by the access scanner before each
cross-user comparison. These boundary results remain separate from the 18 binary labels.

Recovery percentiles use linear interpolation across 30 ordered observations. They measure only
SQLite startup reconciliation, excluding process boot, network restoration and host recovery.
No broad secure-recovery service-level claim is implied.

## Final closure pass — 2026-09-29

See [the closure evidence index](closure-2026-09-29/README.md) for the new versioned HTTP run,
PDF demo/content/authentication checks, current environment observations and ZAP availability check.
Original fixture/recovery evidence remains intact. Root-level `CAPSTONE_STATUS.md` now uses the
exact supplied charter definitions; `FINAL_DEMO_CHECKLIST.md` is the twenty-step viva sequence.
Independent review uses [the blank faculty form](o3/FACULTY_REVIEW_FORM.md) and the existing CSV;
completed evidence must be stored in `o3/completed/<YYYY-MM-DD>-<reviewer>/`.

## Final technical pass — 2026-10-07

See [the current evidence index](closure-2026-10-07/README.md). The one-command ZAP runner now
executes both scanners on the same live fixture, verifies active coverage and preserves failed
attempts. [ZAP results](zap/RESULTS.md) include the real generic-error false positive.

`python scripts/final_kpis.py` derives the six KPI outputs from per-case observations, actual JUnit
outcomes, blank or independently completed reviewer rows, and the original 30 raw recovery durations.
Its output is `final-kpi-summary.json`; missing/invalid/incomplete evidence cannot become success.
Pass `--review path/to/completed.csv` only after a real reviewer scores the package.

The [reviewer handoff](o3/README.md) includes scoring instructions and the completed-evidence folder.
The four-page report was checked for content/ownership and visually rendered. Actual browser disk
save remains a manual viva confirmation. Prior dated evidence remains intact; current canonical
HTTP/HTTPS/JUnit files are refreshed from the dated run and original files copied into that run.
