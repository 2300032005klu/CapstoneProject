"""Import a ZAP JSON report with a separately reviewed per-case coverage record.

No network requests are made. No missing alert is classified TN/FN without explicit
completed authenticated coverage for that fixture and a matching frozen manifest.
"""
import argparse
from collections import Counter
from datetime import datetime,timezone
import hashlib,json
from pathlib import Path
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parents[1]

def compare(report,coverage,oracle,ours,manifest_hash):
 if coverage.get('manifest_sha256')!=manifest_hash:raise ValueError('Coverage must reference the frozen manifest hash.')
 origin=coverage.get('origin','');parsed=urlsplit(origin)
 if parsed.scheme not in ['http','https'] or parsed.hostname not in ['127.0.0.1','localhost','::1'] or parsed.username or parsed.password or parsed.path not in ['', '/'] or parsed.query or parsed.fragment:raise ValueError('Only an exact loopback fixture origin is accepted.')
 sites=report.get('site',[]);sites=sites if isinstance(sites,list) else [sites]
 alerts=[]
 for site in sites:
  for alert in site.get('alerts',[]):
   if str(alert.get('pluginid')) not in ['40012','40018']:continue
   for instance in alert.get('instances',[]):
    uri=urlsplit(instance.get('uri',''))
    if (uri.scheme,uri.netloc)!=(parsed.scheme,parsed.netloc):raise ValueError('ZAP report contains a mapped alert outside the declared fixture origin.')
    alerts.append((str(alert['pluginid']),uri.path))
 rows=[];prior={c['case_id']:c for c in ours['cases']}
 for case in oracle:
  state=coverage.get('cases',{}).get(case['case_id'],{})
  code={'xss':'40012','sqli':'40018'}.get(case['module'])
  complete=state.get('status')=='COMPLETED' and state.get('authenticated') is True and state.get('csrf_validated') is True
  detected=(code,case['path']) in alerts if code else None
  label='UNSUPPORTED' if code is None else 'INCOMPLETE' if not complete else ('TP' if detected else 'FN') if case['expected_vulnerable'] else ('FP' if detected else 'TN')
  rows.append(dict(case_id=case['case_id'],category=case['module'],expected_vulnerable=case['expected_vulnerable'],our_scanner=prior[case['case_id']]['classification'],zap=label,observed_detected=detected if complete and code else None))
 counts=Counter(c['zap'] for c in rows)
 return dict(status='IMPORTED',summary='Imported ZAP evidence. Incomplete and unsupported cases are not scored as negatives.',checked_at=datetime.now(timezone.utc).isoformat(),manifest_sha256=manifest_hash,cases=rows,counts=dict(counts))

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--report',type=Path);parser.add_argument('--coverage',type=Path);args=parser.parse_args()
 oracle=json.loads((ROOT/'lab/oracle-v2.json').read_text());ours=json.loads((ROOT/'validation/o5/frozen-evaluation.json').read_text());manifest_hash=hashlib.sha256((ROOT/'lab/frozen-v2.json').read_bytes()).hexdigest()
 if bool(args.report)!=bool(args.coverage):parser.error('Supply both report and coverage, or neither.')
 if args.report:
  result=compare(json.loads(args.report.read_text(encoding='utf-8-sig')),json.loads(args.coverage.read_text(encoding='utf-8-sig')),oracle,ours,manifest_hash)
  result['source_report_sha256']=hashlib.sha256(args.report.read_bytes()).hexdigest()
 else:
  result=dict(status='NOT_RUN',summary='No local ZAP installation was found; the Docker engine was unavailable. No ZAP findings or detection rates are claimed.',manifest_sha256=manifest_hash,cases=[dict(case_id=c['case_id'],category=c['module'],expected_vulnerable=c['expected_vulnerable'],our_scanner=next(x['classification'] for x in ours['cases'] if x['case_id']==c['case_id']),zap='UNSUPPORTED' if c['module']=='access' else 'INCOMPLETE',observed_detected=None) for c in oracle])
  template=dict(origin='http://127.0.0.1:REPLACE_WITH_LAB_PORT',manifest_sha256=manifest_hash,zap_version='',reviewer='',cases={c['case_id']:dict(status='NOT_RUN',authenticated=False,csrf_validated=False,notes='') for c in oracle})
  (ROOT/'validation/zap/coverage-template.json').write_text(json.dumps(template,indent=2)+'\n')
 (ROOT/'validation/zap/comparison.json').write_text(json.dumps(result,indent=2)+'\n')
 print(result['summary'])
if __name__=='__main__':main()
