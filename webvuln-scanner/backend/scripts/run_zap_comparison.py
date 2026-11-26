"""One-command loopback-only comparison; never accepts an arbitrary target URL.

Runs our real API pipeline first, then ZAP against the same live frozen fixture.
Only a transport adapter refreshes generated login cookies and rotating CSRF.
No payload, response, label or scanner rule is changed. Raw ZAP sessions are temporary.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import httpx
from bs4 import BeautifulSoup
from flask import Flask, jsonify, request, session
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.compare_zap import compare
from scripts.validate_capstone import run_validation, QuietHandler


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def verify_frozen():
    path = ROOT / 'lab/frozen-v2.json'
    manifest = json.loads(path.read_text(encoding='utf-8'))
    for name, expected in manifest['sha256'].items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError('Frozen file changed: ' + name)
    return manifest, hashlib.sha256(path.read_bytes()).hexdigest()


def coverage_result(observations, finished, rule):
    probes = [r for r in observations if r['rule'] == rule]
    valid = [r for r in probes if r['authenticated'] and r['status'] not in (301, 302, 303, 307, 308, 401, 403, 404)]
    complete = finished and bool(valid) and len(valid) == len(probes)
    return dict(status='COMPLETED' if complete else 'INCOMPLETE', authenticated=bool(valid) and all(r['authenticated'] for r in probes),
                csrf_validated=bool(valid) and len(valid) == len(probes),
                active_requests=len(probes), accepted_requests=len(valid),
                status_counts=dict(Counter(str(r['status']) for r in probes)),
                notes='CSRF is not applicable to GET XSS forms; POST probes require authenticated, non-denied fixture responses. 500 may be intentional fixture behavior.')


def rule_completed(progress, rule, observed_requests):
    """100% overall progress alone can include skipped/errored rules."""
    if isinstance(progress, dict):
        if 'Plugin' in progress:
            row = progress['Plugin']
            return len(row) >= 6 and row[1] == rule and row[3] == 'Complete' and str(observed_requests) == row[5]
        return any(rule_completed(v, rule, observed_requests) for v in progress.values())
    if isinstance(progress, list):
        return any(rule_completed(v, rule, observed_requests) for v in progress)
    return False


def find_jar(home):
    candidates = [home] if home else []
    if os.environ.get('ZAP_HOME'):
        candidates.append(Path(os.environ['ZAP_HOME']))
    candidates += list((ROOT.parent / '.tools').glob('ZAP_*'))
    candidates += [Path('C:/Program Files/ZAP/Zed Attack Proxy'), Path('C:/Program Files/OWASP/Zed Attack Proxy')]
    for folder in candidates:
        if folder.is_dir():
            jars = sorted(folder.glob('zap-*.jar'))
            if jars:
                return jars[-1].resolve()
    raise FileNotFoundError('Portable/local ZAP not found. Extract official ZAP under .tools or set ZAP_HOME. See RUN_ZAP_COMPARISON.md.')


class Zap:
    def __init__(self, origin, key):
        self.client = httpx.Client(base_url=origin, timeout=30, trust_env=False)
        self.key = key

    def call(self, component, operation, endpoint, **params):
        response = self.client.get(f'/JSON/{component}/{operation}/{endpoint}/', params=dict(apikey=self.key, **params))
        result = response.json()
        if isinstance(result, dict) and 'code' in result:
            raise RuntimeError(f'ZAP {component}/{endpoint}: {result["code"]} {result.get("message", "")}')
        if response.is_error:
            raise RuntimeError(f'ZAP {component}/{endpoint}: HTTP {response.status_code}')
        return result


def benchmark(jar, output, manifest, manifest_hash):
    oracle = json.loads((ROOT / 'lab/oracle-v2.json').read_text())
    start = time.monotonic()
    metadata = dict(status='STARTING', started_at=datetime.now(timezone.utc).isoformat(), fixture_version=manifest['dataset_version'],
                    manifest_sha256=manifest_hash, zap_version=None, target=None,
                    configuration=dict(rules=['40012', '40018'], threads=1, delay_ms=50, per_case_deadline_seconds=120,
                                       max_total_active_requests=5000, recurse=False, access_control='UNSUPPORTED / NOT COMPARABLE',
                                       session_adapter='scripts/zap_session.js: generated identity 1; fresh CSRF GET before each POST; q payload/response unchanged'),
                    jar_sha256=hashlib.sha256(jar.read_bytes()).hexdigest(),
                    environment=dict(python=sys.version, os=platform.platform(), cpu=platform.processor(), logical_cpus=os.cpu_count(),
                                     java=subprocess.run([shutil.which('java') or 'java', '-version'], capture_output=True, text=True, timeout=15).stderr.strip()),
                    runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    session_adapter_sha256=hashlib.sha256((ROOT / 'scripts/zap_session.js').read_bytes()).hexdigest())

    def run_reference(origin, credentials, fixture, ours):
        metadata['target'] = origin
        ours.update(dataset_version=manifest['dataset_version'], manifest_sha256=manifest_hash)
        write(output / 'our-scanner.json', ours)
        observed = []

        def record(response):
            rule = request.headers.get('X-ZAP-Scan-ID')
            if rule in {'40012', '40018'}:
                observed.append(dict(path=request.path, method=request.method, status=response.status_code,
                                     rule=rule, authenticated=session.get('user_id') == '1'))
            return response

        # Observation only, attached after our scan; no fixture handler is replaced.
        fixture.after_request_funcs.setdefault(None, []).append(record)

        allowed = {c['path'] for c in oracle if c['module'] in {'xss', 'sqli'}}
        bridge_key = secrets.token_urlsafe(32)
        bridge_app = Flask('zap-session-transport')
        with httpx.Client(base_url=origin, timeout=8, trust_env=False, follow_redirects=False) as target:
            def token(response):
                response.raise_for_status()
                return BeautifulSoup(response.text, 'html.parser').select_one('input[name=csrf_token]')['value']

            login_token = token(target.get('/session/login'))
            target.post('/session/login', data=dict(credentials['1'], csrf_token=login_token)).raise_for_status()
            if target.get('/session/me').json().get('user_id') != '1':
                raise RuntimeError('Fixture identity verification failed.')

            @bridge_app.get('/prepare')
            def prepare():
                path = request.args.get('path')
                if not secrets.compare_digest(request.headers.get('X-Bridge-Key', ''), bridge_key) or path not in allowed:
                    return jsonify(error='denied'), 403
                csrf = token(target.get(path)) if request.args.get('post') == '1' else ''
                return jsonify(cookie='; '.join(f'{k}={v}' for k, v in target.cookies.items()), csrf=csrf)

            bridge = make_server('127.0.0.1', 0, bridge_app, request_handler=QuietHandler)
            bridge_thread = threading.Thread(target=bridge.serve_forever, daemon=True)
            bridge_thread.start()
            process = None
            zap = None
            runtime_dir = ROOT.parent / '.tools/runs'
            runtime_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix='capstone-zap-', dir=runtime_dir) as temp:
                temp = Path(temp)
                with socket.socket() as sock:
                    sock.bind(('127.0.0.1', 0))
                    port = sock.getsockname()[1]
                key = secrets.token_urlsafe(32)
                script = (ROOT / 'scripts/zap_session.js').read_text(encoding='utf-8')
                for marker, value in [('__TARGET__', origin), ('__BRIDGE__', f'http://127.0.0.1:{bridge.server_port}'), ('__KEY__', bridge_key)]:
                    script = script.replace(marker, json.dumps(value))
                (temp / 'session.js').write_text(script, encoding='utf-8')
                try:
                    with (temp / 'process.log').open('w', encoding='utf-8') as log:
                        command = [shutil.which('java') or 'java', '-Xmx512m', '-Djava.awt.headless=true', '-jar', str(jar), '-daemon', '-silent',
                                   '-host', '127.0.0.1', '-port', str(port), '-dir', str(temp / 'home'),
                                   '-config', 'api.key=' + key, '-config', 'autoupdate.checkOnStart=false',
                                   '-config', 'autoupdate.downloadNewRelease=false', '-config', 'autoupdate.installAddonUpdates=false']
                        process = subprocess.Popen(command, cwd=jar.parent, stdout=log, stderr=subprocess.STDOUT,
                                                   creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
                        zap = Zap(f'http://127.0.0.1:{port}', key)
                        deadline = time.monotonic() + 90
                        while True:
                            try:
                                metadata['zap_version'] = zap.call('core', 'view', 'version')['version']
                                break
                            except (httpx.HTTPError, RuntimeError):
                                if process.poll() is not None or time.monotonic() > deadline:
                                    raise RuntimeError('ZAP startup failed or timed out; check Java compatibility and ZAP installation.')
                                time.sleep(.5)
                        print('ZAP ' + metadata['zap_version'] + ' started; authenticated frozen fixture comparison.', flush=True)
                        metadata['addons'] = zap.call('autoupdate', 'view', 'installedAddons')
                        context = zap.call('context', 'action', 'newContext', contextName='frozen-v2')['contextId']
                        regex = re.escape(origin) + '(?:' + '|'.join(re.escape(p) for p in sorted(allowed)) + r')(?:\?.*)?'
                        zap.call('context', 'action', 'includeInContext', contextName='frozen-v2', regex=regex)
                        zap.call('context', 'action', 'setContextInScope', contextName='frozen-v2', booleanInScope='true')
                        zap.call('core', 'action', 'setMode', mode='protect')
                        engines = zap.call('script', 'view', 'listEngines')['listEngines']
                        engines = [e if isinstance(e, str) else e['name'] for e in engines]
                        metadata['script_engines'] = engines
                        engine = next(e for e in engines if 'graal' in e.lower())
                        zap.call('script', 'action', 'load', scriptName='fixture-session', scriptType='httpsender', scriptEngine=engine, fileName=str(temp / 'session.js'))
                        zap.call('script', 'action', 'enable', scriptName='fixture-session')
                        for name, value in [('ThreadPerHost', '1'), ('DelayInMs', '50'), ('MaxScanDurationInMins', '2'), ('InjectPluginIdInHeader', 'true'), ('HandleAntiCSRFTokens', 'false'), ('TargetParamsInjectable', '3')]:
                            zap.call('ascan', 'action', 'setOption' + name, **{('Boolean' if value in ('true', 'false') else 'Integer'): value})
                        for param in ('csrf_token', 'tenant'):
                            zap.call('ascan', 'action', 'addExcludedParam', name=param)
                        coverage = dict(origin=origin, manifest_sha256=manifest_hash, zap_version=metadata['zap_version'], reviewer='Automated fixture response instrumentation; independent review pending', cases={})
                        for category, rule in [('xss', '40012'), ('sqli', '40018')]:
                            policy = 'capstone-' + category
                            zap.call('ascan', 'action', 'addScanPolicy', scanPolicyName=policy)
                            metadata['policy_names'] = zap.call('ascan', 'view', 'scanPolicyNames')
                            zap.call('ascan', 'action', 'disableAllScanners', scanPolicyName=policy)
                            zap.call('ascan', 'action', 'enableScanners', ids=rule, scanPolicyName=policy)
                            configured = zap.call('ascan', 'view', 'scanners', scanPolicyName=policy)['scanners']
                            enabled = [r for r in configured if str(r['enabled']).lower() == 'true']
                            if [str(r['id']) for r in enabled] != [rule]:
                                raise RuntimeError('Unexpected enabled ZAP rules; refusing to scan.')
                            metadata['configuration'][policy] = enabled
                            for case in [c for c in oracle if c['module'] == category]:
                                before = len(observed)
                                method = 'GET' if category == 'xss' else 'POST'
                                url = origin + case['path'] + ('?q=book' if method == 'GET' else '')
                                body = '' if method == 'GET' else 'q=book&tenant=lab-tenant&csrf_token=refresh'
                                raw = f'{method} {url} HTTP/1.1\r\nHost: 127.0.0.1:{origin.rsplit(":", 1)[1]}\r\n'
                                if body:
                                    raw += 'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: ' + str(len(body)) + '\r\n'
                                raw += '\r\n' + body
                                zap.call('core', 'action', 'sendRequest', request=raw, followRedirects='false')
                                # ZAP adds sent messages to its scan tree asynchronously.
                                tree_deadline = time.monotonic() + 10
                                while url not in zap.call('core', 'view', 'urls', baseurl=origin)['urls']:
                                    if time.monotonic() >= tree_deadline:
                                        raise RuntimeError('Seed request was not added to the ZAP scan tree.')
                                    time.sleep(.1)
                                scan = zap.call('ascan', 'action', 'scan', url=url, recurse='false', inScopeOnly='true', scanPolicyName=policy, method=method, postData=body, contextId=context)['scan']
                                deadline = time.monotonic() + 120
                                finished = False
                                while time.monotonic() < deadline and len(observed) < 5000:
                                    if zap.call('ascan', 'view', 'status', scanId=scan)['status'] == '100':
                                        finished = True
                                        break
                                    time.sleep(.5)
                                if not finished:
                                    zap.call('ascan', 'action', 'stop', scanId=scan)
                                state = coverage_result([r for r in observed[before:] if r['path'] == case['path']], finished, rule)
                                state['scan_id'] = scan
                                state['progress'] = zap.call('ascan', 'view', 'scanProgress', scanId=scan)
                                if not rule_completed(state['progress'], rule, state['active_requests']):
                                    state['status'] = 'INCOMPLETE'
                                coverage['cases'][case['case_id']] = state
                                print(case['case_id'] + ': ' + state['status'] + f' ({state["accepted_requests"]}/{state["active_requests"]} accepted)', flush=True)
                                write(output / 'coverage.json', coverage)
                                if len(observed) >= 5000:
                                    raise RuntimeError('Benchmark request ceiling reached.')
                        scripts = zap.call('script', 'view', 'listScripts')
                        write(output / 'script-status.json', scripts)
                        adapter = next((s for s in scripts['listScripts'] if s['name'] == 'fixture-session'), {})
                        if adapter.get('error') != 'false' or adapter.get('enabled') != 'true':
                            raise RuntimeError('Session adapter did not stay enabled without errors.')
                        report_response = zap.client.get('/OTHER/core/other/jsonreport/', params={'apikey': key})
                        report_response.raise_for_status()
                        report = report_response.json()
                        write(output / 'zap-report.json', report)
                        write(output / 'traffic-summary.json', dict(requests=observed, note='Only method/path/status/rule/authenticated retained. Cookies, credentials, bodies and tokens omitted.'))
                        result = compare(report, coverage, oracle, ours, manifest_hash)
                        result['source_report_sha256'] = hashlib.sha256((output / 'zap-report.json').read_bytes()).hexdigest()
                        result['status'] = 'COMPLETED' if not result['counts'].get('INCOMPLETE') else 'PARTIAL'
                        result['summary'] = ('Live ZAP comparison: ' + ', '.join(f'{result["counts"].get(k, 0)} {k}' for k in ['TP', 'FP', 'TN', 'FN', 'INCOMPLETE']) + '. Six access-control cases are unsupported by this protocol. Local fixtures only; no general superiority claim.')
                        metadata['status'] = result['status']
                        write(output / 'comparison.json', result)
                        write(output / 'summary.json', {k: v for k, v in result.items() if k != 'cases'})
                finally:
                    if zap:
                        try:
                            zap.call('core', 'action', 'shutdown')
                        except Exception:
                            pass
                        zap.client.close()
                    if process:
                        try:
                            process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            process.terminate()
                            try:
                                process.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                process.kill(); process.wait()
                    zap_log = temp / 'home/zap.log'
                    if zap_log.exists():
                        diagnostics = [line for line in zap_log.read_text(encoding='utf-8', errors='replace').splitlines()
                                       if re.search(r'\] (?:WARN|ERROR) ', line)]
                        for secret in [key, bridge_key] + [v for c in credentials.values() for v in c.values()]:
                            diagnostics = [line.replace(secret, '[REDACTED]') for line in diagnostics]
                        metadata['zap_diagnostics'] = diagnostics
                    bridge.shutdown(); bridge.server_close(); bridge_thread.join(timeout=5)
    try:
        run_validation(expanded=True, reference_runner=run_reference)
    except Exception as exc:
        metadata.update(status='FAILED', error=str(exc))
        prior = json.loads((output / 'our-scanner.json').read_text()) if (output / 'our-scanner.json').exists() else json.loads((ROOT / 'validation/o5/frozen-evaluation.json').read_text())
        failed = compare({'site': []}, dict(origin=metadata['target'] or 'http://127.0.0.1', manifest_sha256=manifest_hash, cases={}), oracle, prior, manifest_hash)
        failed.update(status='FAILED', summary='This benchmark attempt failed. No cases are scored as safe; see run-metadata.json.')
        write(output / 'comparison.json', failed)
        write(output / 'summary.json', {k: v for k, v in failed.items() if k != 'cases'})
        raise
    finally:
        metadata.update(finished_at=datetime.now(timezone.utc).isoformat(), runtime_seconds=round(time.monotonic() - start, 3), temporary_services_stopped=True)
        write(output / 'run-metadata.json', metadata)
    return metadata['status']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--zap-home', type=Path)
    parser.add_argument('--output', type=Path, default=ROOT / 'validation/zap')
    args = parser.parse_args()
    manifest, manifest_hash = verify_frozen()
    jar = find_jar(args.zap_home)
    # Preserve previous results before a rerun, including failures; never show stale success.
    previous = list(args.output.glob('*.json')) if args.output.exists() else []
    if previous:
        archive = args.output / 'history' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        archive.mkdir(parents=True)
        for path in previous:
            if path.name != 'coverage-template.json':
                shutil.copy2(path, archive / path.name)
    status = benchmark(jar, args.output, manifest, manifest_hash)
    print('Comparison: ' + status)
    return 0 if status == 'COMPLETED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
