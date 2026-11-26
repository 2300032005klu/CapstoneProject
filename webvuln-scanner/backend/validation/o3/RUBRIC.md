# O3 remediation quality rubric

An independent human reviewer scores each guidance entry in `remediation-review.csv`.
Scores are intentionally blank. The software does not use AI scoring or fill perfect scores.
Review the implementation and vulnerable/safe fixture pair as well as the guidance text.

| Criterion | 0 | 1 | 2 |
| --- | --- | --- | --- |
| Correctness | Missing, incorrect, or unsafe advice | Mostly correct with an important caveat omitted | Technically correct for the demonstrated vulnerability |
| Relevance | Unrelated to the finding | General security advice with only partial connection | Addresses the root cause and observed evidence |
| Actionability | No implementable action | Suggests an approach but leaves key steps unclear | Gives a concrete implementation approach and verification direction |
| Specificity | Generic or contextless | Identifies the mechanism but lacks target-context details | Clearly identifies the affected mechanism, control placement and relevant context |

Record reviewer name and a short rationale for every row. Total = four scores, range 0–8;
normalised quality = total / 8. Report individual criteria and averages, not just the total.
A zero in correctness prevents a recommendation from being accepted regardless of total.
The project has not supplied an approved pass threshold for this rubric; the supervisor must agree it.
Do not change missing scores into zero or include unreviewed entries in an average.

Current coverage: Reflected XSS, SQL Injection, Broken Object-Level Authorization.
Additional passive-module guidance remains available in the existing remediation mapping; extend the
review sheet if the final approved evaluation includes those modules. Human review is pending.

Use `FACULTY_REVIEW_FORM.md` for reviewer identity, independence, agreed threshold, summary,
technical review and signature. Copy the form and CSV; leave the blank originals untouched.
Completed evidence belongs in `backend/validation/o3/completed/<YYYY-MM-DD>-<reviewer>/`,
with an `INDEX.md`, filled CSV, signed form and supporting notes. No review has been completed yet.

Severity validation is separate: the controlled vulnerable cases expect High under the project's
fixed rules. `severity.json` records the expected/observed values. Agreement with those expectations
demonstrates consistency, not universal correctness or CVSS certification.
