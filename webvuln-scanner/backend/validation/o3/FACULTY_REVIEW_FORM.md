# Independent remediation and technical review

Blank form — no reviewer, scores, decision or approval has been supplied.
Copy this form and `remediation-review.csv` into `completed/<YYYY-MM-DD>-<reviewer>/`.
Keep these blank originals unchanged. Use the actual review date and reviewer identifier.

## Reviewer and evidence

Name: ____________________ Role/institution: ____________________

Review date: ____________________ Independence/conflicts: ____________________

Dataset: CYBER19-local-v2 (18 cases). Manifest: `backend/lab/frozen-v2.json`.
Manifest SHA-256: `b4a7e32c74c9d9e7de0d6e3f52bc6ea74e53890274f8538ad6b4e2b51bc2bbc3`.

Reviewed code/evidence revision or hashes: ____________________

Agreed quality threshold (before scoring), approver and approval reference: ____________________

## Review procedure

1. Read `RUBRIC.md` and the three actual guidance entries in `remediation-review.csv`.
2. Inspect the associated finding/evidence and vulnerable/safe fixture implementations.
   XSS: TEST-XSS-01/02 and 06; SQLi: TEST-INJ-01/02 and 05;
   object access: TEST-AC-01/02 and 05. Oracle explanations are in `lab/oracle-v2.json`.
3. In the copied CSV, score **correctness, relevance, actionability and specificity**
   independently from 0 to 2. Add your name and a reason for every scored row.
   Leave unreviewed fields blank. Guidance intentionally remains verbatim; record proposed
   corrections separately, without silently changing the guidance you evaluated.
4. Sum the four scores (0–8) and divide by 8 for a normalized quality value. Record each
   criterion average as well as total. Do not average incomplete rows. Correctness 0
   prevents acceptance, regardless of total. No acceptance decision until a threshold is agreed.
5. Record technical limitations and the final decision below. Sign the completed copy.

## Results (reviewer to fill)

Fully reviewed entries / 3: __________

Mean correctness: ____ Relevance: ____ Actionability: ____ Specificity: ____

Mean total / 8: ____ Normalized quality: ____ Threshold met: ____

Correctness-zero entries and required corrections: ____________________

Independent technical review of isolated scope, oracle and reported metrics:

________________________________________________________________________

Limitations/disagreements and evidence references:

________________________________________________________________________

Decision (accepted / revisions needed / incomplete): ____________________

Reviewer signature/attestation: ____________________ Date: ____________________

## Required completed evidence location

Store the filled CSV, signed form (Markdown or scanned PDF), review notes and any supporting
screenshots under **`backend/validation/o3/completed/<YYYY-MM-DD>-<reviewer>/`**.
Add `INDEX.md` there listing the files, review date, manifest hash, code/evidence revision,
agreed threshold and decision. Link that index from `CAPSTONE_STATUS.md` only after the
review actually occurs. A blank package is not independent acceptance evidence.
