# Live ZAP comparison — 2026-10-07

Status: **COMPLETED for the bounded protocol**. Both tools used the same live loopback
fixture instance and the unchanged CYBER19-local-v2 source/oracle. All nine frozen hashes match.

ZAP 2.17.0, active scan rules add-on 78, GraalJS 0.12.0, Java 21. Only active rules 40012 and
40018 were enabled, one per corresponding category; medium default strength/threshold,
one thread, 50 ms delay, no spider, 120-second case deadlines. The session adapter refreshed
generated identity 1 and CSRF tokens without changing q payloads or responses. Rule completion
and observed fixture request counts agree for all 12 applicable cases: 101 active probes accepted.

| Scored scope | Tool | TP | FP | TN | FN | Recall | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Same 12 XSS/Injection cases | Our scanner | 4 | 0 | 8 | 0 | 100% | 0% |
| Same 12 XSS/Injection cases | ZAP | 4 | 1 | 7 | 0 | 100% | 12.5% |
| Six configured Access-Control cases | Our scanner | 2 | 0 | 4 | 0 | 100% | 0% |
| Six configured Access-Control cases | ZAP | — | — | — | — | Unsupported | Unsupported |

| Fixture | Expected | Our scanner | ZAP |
| --- | --- | --- | --- |
| TEST-AC-01 | Vulnerable | TP | UNSUPPORTED |
| TEST-AC-02 | Safe | TN | UNSUPPORTED |
| TEST-AC-03 | Safe | TN | UNSUPPORTED |
| TEST-AC-04 | Safe | TN | UNSUPPORTED |
| TEST-AC-05 | Vulnerable | TP | UNSUPPORTED |
| TEST-AC-06 | Safe | TN | UNSUPPORTED |
| TEST-INJ-01 | Vulnerable | TP | TP |
| TEST-INJ-02 | Safe | TN | TN |
| TEST-INJ-03 | Safe | TN | FP |
| TEST-INJ-04 | Safe | TN | TN |
| TEST-INJ-05 | Vulnerable | TP | TP |
| TEST-INJ-06 | Safe | TN | TN |
| TEST-XSS-01 | Vulnerable | TP | TP |
| TEST-XSS-02 | Safe | TN | TN |
| TEST-XSS-03 | Safe | TN | TN |
| TEST-XSS-04 | Safe | TN | TN |
| TEST-XSS-05 | Safe | TN | TN |
| TEST-XSS-06 | Vulnerable | TP | TP |

The disagreement is TEST-INJ-03 (`/inj/generic`): its handler returns a generic database-error
message for a quote but never executes a database query. ZAP rule 40018 raised a SQL Injection
alert; under the unchanged oracle this is a false positive. Our detector's database-specific
signature/control checks did not raise a finding. This small regression set does not establish
which scanner is generally better; ZAP and this scanner also use different XSS detection methods.

Raw ZAP output includes passive observations. Only the two agreed active-rule IDs are mapped;
passive alerts are not additional evaluated vulnerabilities. Access Control is unsupported by
this adapter, not declared impossible for ZAP generally. Missing alerts are negatives only after
verified authenticated/CSRF-valid active coverage, completed rule state and matching traffic count.

The latest runtime (our pipeline, ZAP startup, checks and cleanup combined) was 82.89 seconds.
This is not a comparative speed measurement. Versions/CPU/OS and configurations are recorded,
but the resource envelope was not independently approved before the run.

ZAP recorded two startup warnings and one error about missing Firefox/geckodriver and its client
integration profile. They are preserved in `run-metadata.json` and raw report insights. This HTTP
active-scan protocol did not invoke browser/client scanning; all mapped rules completed and the
session adapter reported enabled with no script errors. No browser-execution benchmark is claimed.

Earlier setup failures (API parameter/engine response shape, temporary policy path access, scan-tree
readiness) are retained in `attempt-*` and `history/`. They are not passing benchmark results.
Temporary services were stopped. Follow root `RUN_ZAP_COMPARISON.md` for one-command reproduction.
