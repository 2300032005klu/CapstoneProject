import copy
import csv
import json
from pathlib import Path
import pytest
from scripts.final_kpis import classification_counts, recovery_metrics, review_quality, safety_metrics
from scripts.summarize_negative import summarize, CASES
from scripts.run_zap_comparison import coverage_result, rule_completed

ROOT = Path(__file__).resolve().parents[1]


def test_kpi_uses_observations_not_aggregate_success():
    oracle = [dict(case_id='v', expected_vulnerable=True), dict(case_id='s', expected_vulnerable=False)]
    evidence = dict(counts={'TP': 99}, cases=[dict(oracle[0], observed_detected=False, classification='FN'), dict(oracle[1], observed_detected=True, classification='FP')])
    assert classification_counts(evidence, oracle) == dict(TP=0, FP=1, TN=0, FN=1, INCOMPLETE=0)
    evidence['cases'][0]['classification'] = 'TP'
    with pytest.raises(ValueError):
        classification_counts(evidence, oracle)


@pytest.mark.parametrize('change', ['missing', 'duplicate', 'wrong_truth'])
def test_kpi_rejects_invalid_evaluation_provenance(change):
    oracle = json.loads((ROOT / 'lab/oracle-v2.json').read_text())
    evidence = json.loads((ROOT / 'validation/o5/frozen-evaluation.json').read_text())
    if change == 'missing': evidence['cases'].pop()
    if change == 'duplicate': evidence['cases'][-1] = evidence['cases'][0]
    if change == 'wrong_truth': evidence['cases'][0]['expected_vulnerable'] = False
    with pytest.raises(ValueError): classification_counts(evidence, oracle)


def test_blank_review_does_not_become_zero():
    template = ROOT / 'validation/o3/remediation-review.csv'
    result = review_quality(template, template)
    assert result['status'] == 'PENDING INDEPENDENT REVIEW'
    assert result['value'] is None


def test_review_calculation_partial_invalid_and_zero_correctness(tmp_path):
    template = ROOT / 'validation/o3/remediation-review.csv'
    with template.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f); fields = reader.fieldnames; rows = list(reader)
    path = tmp_path / 'review.csv'
    def save():
        with path.open('w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fields); writer.writeheader(); writer.writerows(rows)
    for row in rows:
        row.update(correctness_0_2='0', relevance_0_2='2', actionability_0_2='1', specificity_0_2='1', reviewer='Synthetic unit-test reviewer', rationale='Synthetic unit-test input only')
    rows[0]['specificity_0_2'] = ''
    save()
    assert review_quality(path, template)['value'] is None
    rows[0]['specificity_0_2'] = '1'; save()
    result = review_quality(path, template)
    assert result['value'] == .5 and len(result['correctness_zero_entries']) == 3
    rows[0]['correctness_0_2'] = '3'; save()
    with pytest.raises(ValueError): review_quality(path, template)


def test_recovery_recomputed_from_raw_trials():
    data = dict(trials=30, failures=2, durations_ms=list(range(1, 31)), p50_ms=999, measured_at='test', scope='test')
    result = recovery_metrics(data)
    assert result['p50_ms'] == 15.5 and result['failures'] == 2
    data['durations_ms'][0] = float('nan')
    with pytest.raises(ValueError): recovery_metrics(data)


@pytest.mark.parametrize('outcome,expected', [('', 0), ('failure', 1), ('error', None), ('skipped', None)])
def test_safety_uses_actual_junit_outcomes(tmp_path, outcome, expected):
    names = [p for prefixes in CASES.values() for p in prefixes]
    tests = [f'<testcase name="{name}">{"<" + outcome + "/>" if i == 0 and outcome else ""}</testcase>' for i, name in enumerate(names)]
    path = tmp_path / 'tests.xml'
    path.write_text('<testsuite>' + ''.join(tests) + '</testsuite>')
    assert safety_metrics(summarize(path))['value'] == expected


def test_missing_safety_test_is_not_zero(tmp_path):
    path = tmp_path / 'tests.xml'; path.write_text('<testsuite/>')
    assert safety_metrics(summarize(path))['value'] is None


@pytest.mark.parametrize('status,authenticated,finished,expected', [(500, True, True, 'COMPLETED'), (403, True, True, 'INCOMPLETE'), (302, False, True, 'INCOMPLETE'), (200, True, False, 'INCOMPLETE')])
def test_zap_denied_or_unfinished_probes_are_not_negatives(status, authenticated, finished, expected):
    result = coverage_result([dict(rule='40018', status=status, authenticated=authenticated)], finished, '40018')
    assert result['status'] == expected


def test_zap_no_active_requests_is_incomplete():
    assert coverage_result([], True, '40012')['status'] == 'INCOMPLETE'


def test_zap_progress_must_match_completed_rule_and_observed_traffic():
    progress = {'scanProgress': ['http://127.0.0.1', {'HostProcess': [{'Plugin': ['SQL Injection', '40018', 'release', 'Complete', '1500', '22', '0']}]}]}
    assert rule_completed(progress, '40018', 22)
    assert not rule_completed(progress, '40018', 21)
    assert not rule_completed(progress, '40012', 22)
    progress['scanProgress'][1]['HostProcess'][0]['Plugin'][3] = 'Skipped'
    assert not rule_completed(progress, '40018', 22)
