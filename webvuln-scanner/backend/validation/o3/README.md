# Independent review handoff

This is a ready-to-use, **unscored** review package. An independent faculty member or
technical reviewer must perform the review; automation cannot supply a signature.

1. Read `RUBRIC.md` and `FACULTY_REVIEW_FORM.md`. Agree the quality threshold with the
   supervisor before scoring. Record the reviewer role and any conflicts of interest.
2. Inspect the three verbatim guidance entries in `remediation-review.csv`, the corresponding
   scanner findings, and the vulnerable/safe implementations in `../../lab/fixtures.py`.
   The expected results and explanations are in `../../lab/oracle-v2.json`.
3. Create `completed/<actual-review-date>-<reviewer>/`. Copy the blank CSV and faculty form
   there. Preserve the originals. Follow the example index in `completed/README.md`.
4. Score correctness, relevance, actionability and specificity independently: 0, 1 or 2.
   Add a reviewer name and rationale to every scored row. Leave unreviewed scores blank.
   Do not edit the guidance being evaluated; put proposed corrections in separate notes.
5. Sign the copied faculty form, including the independent technical assessment and decision.
   Save a signed form or scanned signed PDF, the scored CSV, review notes and `INDEX.md` together.
6. From `backend`, calculate the metric with the completed CSV:

   ```powershell
   .\.venv\Scripts\python.exe scripts/final_kpis.py --review "validation/o3/completed/<actual-review-date>-<reviewer>/remediation-review.csv"
   ```

Each complete row has total 0–8 and quality = total / 8. The harness reports criterion means,
the average normalized quality, and correctness-zero entries. A correctness score of zero
prevents acceptance regardless of the average. Partly reviewed sheets report their completed
row average separately; the overall KPI remains pending until all three entries are complete.
Missing scores are never zeros. Invalid scores and changed guidance are rejected.

The numeric calculation does not prove independence or approval. The signed form, agreed
threshold and supervisor acceptance must still be checked by a human. Current severity
evidence is separate: six project-rule expectations match; this is not CVSS certification.
