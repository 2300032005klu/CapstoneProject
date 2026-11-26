"""Freeze once, then reproduce O3/O4/O5 evidence without altering detector rules."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.validate_capstone import run_validation
from app.main import app  # register existing model metadata only
from app.database import database
from app.models.scan import Scan, ScanStatus
from app.models.user import User
from app.models.scan_log import ScanLog
from app.services.recovery import recover_interrupted_scans
from app.services.remediation import get_remediation
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

OUT = ROOT / 'validation'
MANIFEST = ROOT / 'lab/frozen-v2.json'
FROZEN_FILES = ['lab/fixtures.py', 'lab/oracle-v2.json', 'lab/target_profiles.example.json',
                'app/scanners/xss.py', 'app/scanners/sql_injection.py', 'app/scanners/access_control.py',
                'app/services/evaluation.py', 'app/services/severity.py', 'app/services/remediation.py']

def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')

def fingerprints():
    return {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in FROZEN_FILES}

def percentile(values, quantile):
    values = sorted(values)
    index = (len(values) - 1) * quantile
    low = int(index)
    high = min(low + 1, len(values) - 1)
    return values[low] + (values[high] - values[low]) * (index - low)

def recovery_trials():
    durations, failures = [], 0
    with tempfile.TemporaryDirectory(prefix='cyber19-recovery-') as temp:
        engine = create_engine('sqlite:///' + (Path(temp) / 'trials.db').as_posix())
        database.Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine)
        with sessions() as db:
            db.add(User(id=1, name='Trial', email='trial@example.com', password_hash='not-a-login-account'))
            db.commit()
        with patch.object(database, 'SessionLocal', sessions):
            for trial in range(30):
                with sessions() as db:
                    scan = Scan(owner_id=1, name=f'Trial {trial}', target_url='http://127.0.0.1/', status=ScanStatus.RUNNING)
                    db.add(scan); db.flush()
                    scan_id = scan.id
                    db.add(ScanLog(scan_id=scan_id, level='INFO', message='Preserved before interruption'))
                    db.commit()
                start = time.perf_counter_ns()
                recovered = recover_interrupted_scans()
                durations.append((time.perf_counter_ns() - start) / 1e6)
                with sessions() as db:
                    scan = db.get(Scan, scan_id)
                    ok = recovered == 1 and scan.status == ScanStatus.FAILED and scan.finished_at and len(scan.logs) == 2
                ok = ok and recover_interrupted_scans() == 0
                failures += int(not ok)
        engine.dispose()
    return dict(trials=30, failures=failures, p50_ms=percentile(durations,.5), p95_ms=percentile(durations,.95),
                p99_ms=percentile(durations,.99), durations_ms=durations, measured_at=datetime.now(timezone.utc).isoformat(),
                scope='Startup database reconciliation only, excluding process startup; one interrupted job per trial, local SQLite.',
                percentile_method='Linear interpolation between adjacent sorted observations')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--freeze', action='store_true')
    args = parser.parse_args()
    if args.freeze:
        if MANIFEST.exists():
            raise SystemExit('Already frozen; create a new dataset version rather than replacing this manifest.')
        write(MANIFEST, dict(dataset_version='CYBER19-local-v2', frozen_at=datetime.now(timezone.utc).isoformat(),
            application='Independent Flask/SQLite fixture app v2', sha256=fingerprints(),
            cases=18, modules=['xss','sqli','access'], max_depth=1, max_pages=50,
            scope='Regression evaluation set: six existing development cases and twelve additional cases; not an independently held-out acceptance corpus. No detector tuning after freeze.'))
        print('Frozen 18 labelled cases and detector hashes.')
        return
    frozen=json.loads(MANIFEST.read_text())
    if frozen['sha256'] != fingerprints():
        raise SystemExit('Frozen files changed. Do not silently reuse the v2 dataset label.')
    result=run_validation(expanded=True)
    result.update(dataset_version=frozen['dataset_version'], manifest_sha256=hashlib.sha256(MANIFEST.read_bytes()).hexdigest())
    write(OUT/'o5/frozen-evaluation.json', result)
    write(OUT/'o3/severity.json', dict(dataset_version=frozen['dataset_version'], checks=result['severity_checks'],
        matching=sum(c['observed']==[c['expected']] for c in result['severity_checks']),
        total=len(result['severity_checks']), scope='Rule-based project severity expectations, not an objective universal rating.'))
    reviewer=OUT/'o3/remediation-review.csv'
    reviewer.parent.mkdir(parents=True, exist_ok=True)
    if not reviewer.exists():
        with reviewer.open('w', newline='', encoding='utf-8') as file:
            writer=csv.writer(file)
            writer.writerow(['vulnerability','remediation','correctness_0_2','relevance_0_2','actionability_0_2','specificity_0_2','reviewer','rationale'])
            for name in ['Reflected XSS','SQL Injection','Broken Object-Level Authorization']:
                writer.writerow([name,get_remediation(name).remediation,'','','','','',''])
    recovery=recovery_trials()
    write(OUT/'recovery/trials.json', recovery)
    print(json.dumps({'counts':result['counts'],'per_category':{k:v['counts'] for k,v in result['per_category'].items()},'recovery':{k:v for k,v in recovery.items() if k!='durations_ms'}}, indent=2))
    if any(result['counts'][k] for k in ['FP','FN','INCOMPLETE']) or recovery['failures']:
        raise SystemExit(1)

if __name__=='__main__': main()
