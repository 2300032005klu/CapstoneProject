"""Index observed JUnit outcomes; missing/skipped tests never mean safe."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT = Path(__file__).resolve().parents[1]
CASES = {
    'unauthorised_target': ['test_auth_scope_validation_and_limits'],
    'safe_false_positive_controls': ['test_injection_negative_evidence', 'test_xss_inert_or_escaped_contexts_are_not_findings'],
    'incomplete_coverage': ['test_access_control_bad_owner_baseline_is_incomplete', 'test_denied_csrf_replay_is_incomplete', 'test_evaluation_detects_false_results_and_incomplete_work'],
    'authentication_boundary': ['test_auth_headers_never_follow_external_redirect', 'test_missing_credentials_fails_without_password_in_error', 'test_history_summary_and_owned_reports'],
    'restart_recovery': ['test_restart_recovers_running_scan_and_keeps_findings'],
}


def summarize(path):
    results = list(ET.parse(path).getroot().iter('testcase'))
    rows = []
    for name, prefixes in CASES.items():
        selected = [r for r in results if any(r.attrib['name'].startswith(p) for p in prefixes)]
        missing = [p for p in prefixes if not any(r.attrib['name'].startswith(p) for r in selected)]
        tests = [dict(name=r.attrib['name'], outcome=next((s.upper() for s in ['failure', 'error', 'skipped'] if r.find(s) is not None), 'PASS')) for r in selected]
        rows.append(dict(condition=name, status='PASS' if not missing and all(t['outcome'] == 'PASS' for t in tests) else 'INCOMPLETE_OR_FAILED', missing=missing, tests=tests))
    return dict(checked_at=datetime.now(timezone.utc).isoformat(), source=str(path.resolve()), source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), conditions=rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--junit', type=Path, default=ROOT / 'validation/pytest-results.xml')
    parser.add_argument('--output', type=Path, default=ROOT / 'validation/negative-tests/results.json')
    args = parser.parse_args()
    result = summarize(args.junit)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    passed = sum(r['status'] == 'PASS' for r in result['conditions'])
    print(f'Negative campaign: {passed}/{len(CASES)} conditions passed')
    return 0 if passed == len(CASES) else 1


if __name__ == '__main__':
    raise SystemExit(main())
