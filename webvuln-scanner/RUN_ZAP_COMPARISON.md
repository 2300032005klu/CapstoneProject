# Run the local ZAP comparison

The benchmark has no target-URL argument. It creates the unchanged frozen fixture on a random
`http://127.0.0.1:<port>` origin and runs both scanners against that same live instance.
It stops its temporary fixture, API, session bridge and ZAP process when finished.

1. **Prerequisite:** use the project Python environment and a local Java runtime compatible with
   ZAP. This machine has Java 21 and the official portable **ZAP 2.17.0** distribution at
   `.tools/ZAP_2.17.0`. No Docker service is required for this runner. On another machine,
   extract the [official cross-platform release](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.0)
   under `.tools`, or set `$env:ZAP_HOME` to its extracted directory. Keep the bundled active
   scan rules and GraalJS add-ons. The portable distribution is local tooling, not project source.
2. From the project root, run this **one command**:

   ```powershell
   .\backend\.venv\Scripts\python.exe backend/scripts/run_zap_comparison.py
   ```

   Alternative installation: append `--zap-home "C:\path\to\ZAP_2.17.0"`.
   Preserve a separate run with `--output backend/validation/zap/my-new-run`.
3. The script verifies all frozen hashes, runs the real authenticated scanner/API/SQLite/report
   pipeline, then runs ZAP on the identical live fixture. It prints each case's coverage.
   ZAP uses reflected-XSS rule 40012 and generic SQL-injection rule 40018 only, with one active
   thread, 50 ms delay and bounded per-case runtime. No spider or public discovery runs.
4. Results appear in `backend/validation/zap/`: `comparison.json`, `summary.json`,
   `run-metadata.json`, `our-scanner.json`, `coverage.json`, `zap-report.json`,
   `traffic-summary.json` and `script-status.json`.
5. **Verify success:** the command exits zero, `run-metadata.json` and `comparison.json` say
   `COMPLETED`, and the comparison has 12 scored XSS/Injection cases, six access cases marked
   `UNSUPPORTED`, and no `INCOMPLETE`. COMPLETED means the protocol executed; it does not mean
   every vulnerability was detected. Read TP/FP/TN/FN and per-case disagreements as recorded.

Authentication and CSRF are preserved. `scripts/zap_session.js` is a transport adapter that
obtains a generated fixture session and a fresh CSRF token before each POST. It never changes
the `q` payload or the fixture response. The fixture observer records only path, method, rule,
status and authentication; missing or denied probes cannot become true negatives.
Access-control comparison remains unsupported by this protocol, not a limitation claimed
for every ZAP configuration. Independent review and resource-envelope approval remain separate.

If execution fails, read `run-metadata.json` and the concise terminal error. Check Java, the
complete ZAP distribution and add-ons, and loopback permissions. Do not remove authentication,
disable scope checks, change the oracle or label a failed run as safe. A failed attempt must not
be presented as the earlier successful run; use a separate output directory for new attempts.

Protocol/API references: [ZAP API](https://www.zaproxy.org/docs/api/),
[HTTP sender scripts](https://www.zaproxy.org/docs/getting-further/scripting/script-types/),
[active scan options](https://www.zaproxy.org/docs/desktop/ui/dialogs/options/ascan/).
