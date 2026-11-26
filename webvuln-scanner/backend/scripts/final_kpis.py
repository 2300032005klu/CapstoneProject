"""Derive bounded capstone metrics from saved evidence, with source hashes."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.summarize_negative import summarize

CRITERIA = ['correctness_0_2', 'relevance_0_2', 'actionability_0_2', 'specificity_0_2']


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def classification_counts(evidence, oracle):
    rows = evidence['cases']
    expected = {c['case_id']: c['expected_vulnerable'] for c in oracle}
    if len(rows) != len(expected) or {r['case_id'] for r in rows} != set(expected):
        raise ValueError('Evaluation must contain every oracle ID exactly once.')
    counts = Counter(dict(TP=0, FP=0, TN=0, FN=0, INCOMPLETE=0))
    for row in rows:
        actual = row.get('observed_detected')
        truth = expected[row['case_id']]
        if row['expected_vulnerable'] is not truth:
            raise ValueError('Evaluation disagrees with the frozen oracle.')
        if row['classification'] == 'INCOMPLETE':
            label = 'INCOMPLETE'
        elif type(actual) is not bool:
            raise ValueError('Completed case must have a boolean observation.')
        else:
            label = ('TP' if actual else 'FN') if truth else ('FP' if actual else 'TN')
        if row['classification'] != label:
            raise ValueError('Stored classification contradicts observed result.')
        counts[label] += 1
    return dict(counts)


def review_quality(path, template):
    with template.open(encoding='utf-8-sig', newline='') as f:
        expected = {r['vulnerability']: r['remediation'] for r in csv.DictReader(f)}
    with path.open(encoding='utf-8-sig', newline='') as f:
        rows = list(csv.DictReader(f))
    if len(rows) != len(expected) or {r['vulnerability'] for r in rows} != set(expected):
        raise ValueError('Review must retain all template entries exactly once.')
    complete = []
    for row in rows:
        if row['remediation'] != expected[row['vulnerability']]:
            raise ValueError('Reviewed guidance differs from the supplied guidance.')
        values = [row.get(c, '').strip() for c in CRITERIA]
        if any(v and v not in {'0', '1', '2'} for v in values):
            raise ValueError('Reviewer scores must be integer 0, 1 or 2, or blank.')
        if all(values) and row.get('reviewer', '').strip() and row.get('rationale', '').strip():
            complete.append(dict(vulnerability=row['vulnerability'], scores=[int(v) for v in values]))
    result = dict(status='PENDING INDEPENDENT REVIEW', reviewed_entries=len(complete), required_entries=len(expected), value=None, criterion_means=None,
                  acceptance='Requires independent signature and supervisor-approved threshold; calculation does not certify independence.')
    if complete:
        result['criterion_means'] = {c: sum(r['scores'][i] for r in complete) / len(complete) for i, c in enumerate(CRITERIA)}
        result['completed_row_quality'] = sum(sum(r['scores']) for r in complete) / (8 * len(complete))
        result['correctness_zero_entries'] = [r['vulnerability'] for r in complete if r['scores'][0] == 0]
        if len(complete) == len(expected):
            result.update(status='SCORED / REQUIRES INDEPENDENT SIGN-OFF', value=result['completed_row_quality'])
    return result


def percentile(values, fraction):
    values = sorted(values)
    position = (len(values) - 1) * fraction
    low = int(position)
    high = min(low + 1, len(values) - 1)
    return values[low] + (values[high] - values[low]) * (position - low)


def recovery_metrics(data):
    values = data['durations_ms']
    if len(values) != data['trials'] or len(values) != 30 or any(type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in values):
        raise ValueError('Recovery requires exactly 30 finite nonnegative raw trial durations.')
    failures = data['failures']
    if type(failures) is not int or not 0 <= failures <= len(values):
        raise ValueError('Invalid recovery failure count.')
    return dict(trials=len(values), failures=failures, **{f'p{int(q * 100)}_ms': percentile(values, q) for q in (.5, .95, .99)},
                measured_at=data['measured_at'], scope=data['scope'],
                boundary='Database/startup reconciliation only; excludes process boot and complete host/network disaster recovery.',
                percentile_method='Linear interpolation of raw sorted durations')


def safety_metrics(negative):
    conditions = [r for r in negative['conditions'] if r['condition'] in {'unauthorised_target', 'authentication_boundary'}]
    tests = [t for r in conditions for t in r['tests']]
    incomplete = len(conditions) != 2 or any(r['missing'] for r in conditions) or any(t['outcome'] in {'ERROR', 'SKIPPED'} for t in tests)
    failures = sum(t['outcome'] == 'FAILURE' for t in tests)
    return dict(status='INCOMPLETE' if incomplete else 'MEASURED BOUNDED ASSERTIONS', value=None if incomplete else failures,
                failed_mapped_tests=failures, mapped_tests=len(tests),
                scope='Failed unauthorised-target and authentication-boundary regression tests; a proxy for observed unsafe outcomes, not an incident count or universal safety proof.')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--evaluation', type=Path, default=ROOT / 'validation/o5/frozen-evaluation.json')
    parser.add_argument('--junit', type=Path, default=ROOT / 'validation/pytest-results.xml')
    parser.add_argument('--review', type=Path, default=ROOT / 'validation/o3/remediation-review.csv')
    parser.add_argument('--recovery', type=Path, default=ROOT / 'validation/recovery/trials.json')
    parser.add_argument('--output', type=Path, default=ROOT / 'validation/final-kpi-summary.json')
    args = parser.parse_args()
    manifest_path = ROOT / 'lab/frozen-v2.json'
    manifest = read(manifest_path)
    if any(digest(ROOT / p) != value for p, value in manifest['sha256'].items()):
        raise SystemExit('Frozen source/label/rule hashes changed; do not reuse this dataset label.')
    evidence = read(args.evaluation)
    if evidence.get('manifest_sha256') != digest(manifest_path):
        raise SystemExit('Evaluation must reference the current frozen manifest hash.')
    counts = classification_counts(evidence, read(ROOT / 'lab/oracle-v2.json'))
    complete = counts['INCOMPLETE'] == 0
    ratio = lambda n, d: n / d if complete and d else None
    negative = summarize(args.junit)
    result = dict(generated_at=datetime.now(timezone.utc).isoformat(), dataset_version=manifest['dataset_version'],
                  scope=manifest['scope'], counts=counts,
                  sources={name: dict(path=str(path.resolve()), sha256=digest(path)) for name, path in dict(evaluation=args.evaluation, junit=args.junit, review=args.review, recovery=args.recovery, manifest=manifest_path).items()},
                  kpi_1=dict(name='Detection recall', value=ratio(counts['TP'], counts['TP'] + counts['FN']), formula='TP / (TP + FN)', status='MEASURED LOCAL FIXTURES' if complete else 'INCOMPLETE'),
                  kpi_2=dict(name='False-positive rate', value=ratio(counts['FP'], counts['FP'] + counts['TN']), formula='FP / (FP + TN)', status='MEASURED LOCAL FIXTURES' if complete else 'INCOMPLETE'),
                  kpi_3=review_quality(args.review, ROOT / 'validation/o3/remediation-review.csv'),
                  kpi_4=safety_metrics(negative),
                  kpi_5=dict(status='NOT MEASURED / REQUIRES APPROVED DEFINITION', value=None),
                  kpi_6=recovery_metrics(read(args.recovery)), negative_campaign=negative)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({k: v for k, v in result.items() if k.startswith('kpi_')}, indent=2))


if __name__ == '__main__':
    main()
