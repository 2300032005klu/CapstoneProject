"""Coverage provenance and ZAP import boundaries, without any external scanning."""
import hashlib,json
from pathlib import Path
import pytest
from scripts.compare_zap import compare
ROOT=Path(__file__).resolve().parents[1]

def test_frozen_fixture_and_detector_hashes_match():
 manifest=json.loads((ROOT/'lab/frozen-v2.json').read_text())
 for filename,expected in manifest['sha256'].items():assert hashlib.sha256((ROOT/filename).read_bytes()).hexdigest()==expected
 oracle=json.loads((ROOT/'lab/oracle-v2.json').read_text())
 assert len(oracle)==len({c['case_id'] for c in oracle})==18
 assert all(c['reason'] and type(c['expected_vulnerable']) is bool for c in oracle)

@pytest.mark.parametrize('complete,expected',[(False,'INCOMPLETE'),(True,'FN')])
def test_missing_zap_alert_requires_completed_coverage(complete,expected):
 case=dict(case_id='X',module='xss',path='/xss/vulnerable',expected_vulnerable=True)
 coverage=dict(manifest_sha256='hash',origin='http://127.0.0.1:5010',cases={'X':dict(status='COMPLETED' if complete else 'NOT_RUN',authenticated=True,csrf_validated=True)})
 result=compare({'site':[]},coverage,[case],{'cases':[{'case_id':'X','classification':'TP'}]},'hash')
 assert result['cases'][0]['zap']==expected


def test_zap_rejects_public_origin_and_mismatched_dataset():
 with pytest.raises(ValueError):compare({},dict(manifest_sha256='different'),[],{'cases':[]},'hash')
 with pytest.raises(ValueError):compare({},dict(manifest_sha256='hash',origin='https://example.com'),[],{'cases':[]},'hash')


def test_zap_alert_on_safe_case_is_false_positive():
 case=dict(case_id='S',module='sqli',path='/inj/safe',expected_vulnerable=False)
 coverage=dict(manifest_sha256='hash',origin='http://127.0.0.1:5010',cases={'S':dict(status='COMPLETED',authenticated=True,csrf_validated=True)})
 report={'site':[{'alerts':[{'pluginid':'40018','instances':[{'uri':'http://127.0.0.1:5010/inj/safe'}]}]}]}
 assert compare(report,coverage,[case],{'cases':[{'case_id':'S','classification':'TN'}]},'hash')['cases'][0]['zap']=='FP'
