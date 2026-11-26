"""Temporary end-to-end UI lab; closes processes and removes its temporary database on exit."""
import json,os,secrets,socket,subprocess,sys,tempfile,threading,time
from pathlib import Path
import httpx
from werkzeug.serving import make_server
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from lab.fixtures import create_fixture_app
from scripts.validate_capstone import QuietHandler

def port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]

def main():
 with tempfile.TemporaryDirectory(prefix='cyber19-ui-') as temp:
  folder=Path(temp);processes=[];logs=[]
  credentials={i:{'username':secrets.token_hex(8),'password':secrets.token_urlsafe(24)} for i in ['1','2']}
  fixture=create_fixture_app(credentials,expanded=True)
  server=make_server('127.0.0.1',0,fixture,request_handler=QuietHandler)
  thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  origin=f'http://127.0.0.1:{server.server_port}'
  api_port=port();ui_port=port()
  profiles=json.loads((ROOT/'lab/target_profiles.example.json').read_text());profiles['capstone']['origin']=origin
  for ident,variant in [('03','redirect'),('04','redacted'),('05','details'),('06','notfound')]:
   profiles['capstone']['access_checks'].append(dict(profiles['capstone']['access_checks'][0],case_id='TEST-AC-'+ident,own_path=f'/ac/{variant}/1',resource_path=f'/ac/{variant}/2'))
  (folder/'profiles.json').write_text(json.dumps(profiles))
  env=dict(os.environ,DATABASE_URL='sqlite:///'+(folder/'ui.db').as_posix(),REPORTS_DIR=str(folder/'reports'),AUTHORIZED_TARGETS='127.0.0.1',TARGET_PROFILES_FILE=str(folder/'profiles.json'),JWT_SECRET_KEY=secrets.token_urlsafe(48),VITE_API_PROXY_TARGET=f'http://127.0.0.1:{api_port}')
  for ident,suffix in [('1','A'),('2','B')]:
   env['LAB_USER_'+suffix]=credentials[ident]['username'];env['LAB_PASSWORD_'+suffix]=credentials[ident]['password']
  try:
   for name,command,cwd in [('backend',[sys.executable,'-m','uvicorn','app.main:app','--host','127.0.0.1','--port',str(api_port)],ROOT),('frontend',['node',str(ROOT.parent/'frontend/node_modules/vite/bin/vite.js'),'--host','127.0.0.1','--port',str(ui_port),'--strictPort'],ROOT.parent/'frontend')]:
    log=(folder/(name+'.log')).open('w');logs.append(log)
    processes.append(subprocess.Popen(command,cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0))
   with httpx.Client(trust_env=False) as client:
    for _ in range(100):
     try:
      client.get(f'http://127.0.0.1:{api_port}/api/health').raise_for_status();client.get(f'http://127.0.0.1:{ui_port}/').raise_for_status();break
     except httpx.HTTPError:time.sleep(.2)
    password=secrets.token_urlsafe(18)
    r=client.post(f'http://127.0.0.1:{api_port}/api/auth/register',json={'name':'Capstone reviewer','email':'reviewer@example.com','password':password});r.raise_for_status()
   print(json.dumps({'url':f'http://127.0.0.1:{ui_port}','target':origin,'email':'reviewer@example.com','password':password}),flush=True)
   stop=ROOT/'validation/.stop-ui'
   stop.unlink(missing_ok=True)
   while not stop.exists():time.sleep(.5)
   stop.unlink(missing_ok=True)
  except KeyboardInterrupt:pass
  finally:
   for process in processes:
    process.terminate()
    try:process.wait(timeout=10)
    except subprocess.TimeoutExpired:process.kill();process.wait()
   server.shutdown();server.server_close();thread.join(timeout=5)
   for log in logs:log.close()
   print('Temporary UI, API, and fixture services stopped.',flush=True)
if __name__=='__main__':main()
