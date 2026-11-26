import json
from app.config import settings
from app.api import workspace
from tests.test_backend import backend, auth, create
from tests.test_capstone import lab


def test_workspace_profiles_omit_private_configuration(backend,lab):
    api,_,_=backend
    assert api.get('/api/workspace/target-profiles').status_code==401
    headers=auth(api)
    rows=api.get('/api/workspace/target-profiles',headers=headers).json()
    assert rows==[{'name':'capstone','origin':'http://127.0.0.1:5010','access_checks':2}]
    assert not any(s in json.dumps(rows) for s in ['password','username','LAB_USER','protected_marker','ca_file'])


def test_workspace_missing_and_invalid_profiles(backend,monkeypatch,tmp_path):
    api,_,_=backend
    headers=auth(api)
    monkeypatch.setattr(settings,'TARGET_PROFILES_FILE',None)
    assert api.get('/api/workspace/target-profiles',headers=headers).json()==[]
    path=tmp_path/'invalid.json';path.write_text('[]')
    monkeypatch.setattr(settings,'TARGET_PROFILES_FILE',str(path))
    assert api.get('/api/workspace/target-profiles',headers=headers).status_code==503


def test_evidence_endpoint_is_authenticated_and_handles_absence(backend,monkeypatch,tmp_path):
    api,_,_=backend
    monkeypatch.setattr(workspace,'EVIDENCE',tmp_path)
    assert api.get('/api/workspace/evaluation').status_code==401
    headers=auth(api)
    data=api.get('/api/workspace/evaluation',headers=headers).json()
    assert all(v is None for v in data.values())
    (tmp_path/'o5').mkdir();(tmp_path/'o5/frozen-evaluation.json').write_text('{')
    assert api.get('/api/workspace/evaluation',headers=headers).status_code==503


def test_history_summary_and_owned_reports(backend):
    api,_,_=backend;headers=auth(api)
    scan_id=create(api,headers,['xss'])
    api.post(f'/api/scans/{scan_id}/start',headers=headers)
    history=api.get('/api/scans',headers=headers).json()
    findings=api.get(f'/api/scans/{scan_id}/vulnerabilities',headers=headers).json()
    assert history[0]['high_critical_count']==sum(f['severity'] in ['High','Critical'] for f in findings)
    assert api.get('/api/dashboard/summary',headers=headers).json()['failed_scans']==0
    pdf=api.get(f'/api/scans/{scan_id}/report/pdf',headers=headers)
    assert pdf.status_code==200 and pdf.content.startswith(b'%PDF-')
    assert pdf.headers['content-type']=='application/pdf'
    assert pdf.headers['content-disposition']==f'attachment; filename="vulnerability-scan-{scan_id}.pdf"'
    other=auth(api,'second@example.com')
    for endpoint in ['report','report/pdf','vulnerabilities']:
        assert api.get(f'/api/scans/{scan_id}/{endpoint}',headers=other).status_code==404
        assert api.get(f'/api/scans/{scan_id}/{endpoint}').status_code==401
    assert api.get('/api/scans',headers=other).json()==[]
