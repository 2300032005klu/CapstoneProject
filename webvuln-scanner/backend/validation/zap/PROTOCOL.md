# Controlled OWASP ZAP comparison protocol

The live 2026-10-07 comparison completed. Read [RESULTS.md](RESULTS.md) for all 18 cases,
including six unsupported access cases and the generic-error false positive. Raw observations,
coverage, configuration, versions, runtime and diagnostics remain beside it.

Run from the project root:

```powershell
.\backend\.venv\Scripts\python.exe backend/scripts/run_zap_comparison.py
```

See [RUN_ZAP_COMPARISON.md](../../../RUN_ZAP_COMPARISON.md) for installation and output checks.
No target URL is accepted. The runner verifies the frozen v2 manifest, starts the authorised
fixture, and runs both scanners against the same origin and source. Generated two-account
profiles are used by our scanner; ZAP uses generated identity 1 for the XSS/Injection cases.

Only reflected-XSS rule 40012 and generic SQL-injection rule 40018 are enabled. Separate blind,
time-based, stored/DOM-XSS and unrelated active rules are excluded. Passive observations in ZAP's
raw report are not mapped. The session bridge only refreshes cookies and rotating CSRF tokens;
it never changes q payloads, response content, handler logic, labels or finding rules.

The observer independently records method/path/status/rule/authentication for each active probe.
Completion requires authenticated, non-denied requests, completed rule state, and equality between
ZAP's request count and the observed count. An unfinished scan, failed adapter, missing traffic,
redirect to login, or CSRF denial remains INCOMPLETE. Six access cases remain UNSUPPORTED / NOT
COMPARABLE under this protocol. A missing alert alone never proves a true negative.

`comparison.json` includes fixture ID, category, expected label, our result, ZAP result and
classification. `run-metadata.json` records the manifest, runner/adapter/JAR hashes, software and
machine observations, active policies, runtime and diagnostics. `coverage.json`, `zap-report.json`
and `traffic-summary.json` are the supporting observations. Raw sessions and credentials are
temporary. Previous top-level evidence is archived under `history/` on a rerun; failed attempts
publish FAILED with incomplete coverage, not stale success.

An operator may still import a separately reviewed standard report and coverage record with
`python scripts/compare_zap.py --report <report.json> --coverage <coverage.json>` from `backend`.
Do not run the legacy importer without arguments to replace a live result with a NOT_RUN template.
The importer is a mapping tool, not an independent security assessment.

This is a local regression baseline, not independently held-out acceptance or general superiority.
Independent resource-envelope approval and human technical review remain pending.

References: [ZAP API](https://www.zaproxy.org/docs/api/),
[HTTP sender scripts](https://www.zaproxy.org/docs/getting-further/scripting/script-types/),
[active scan options](https://www.zaproxy.org/docs/desktop/ui/dialogs/options/ascan/).
