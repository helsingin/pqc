#!/usr/bin/env python3
"""Experimental MTC acceptance/rejection in a disposable Chromium container.
Fresh test-only CA/mirror, real signature/proof/name/time/mirror checks; no bypass.
"""
import argparse
import hashlib
import http.server
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

REVISION = 'f99228887d21c084b004465ef4c6cabbf6c4b968'
REPOSITORY = 'https://github.com/ietf-plants-wg/merkle-tree-certs.git'
ROOT = pathlib.Path(__file__).resolve().parent.parent

def run(args, **kw):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=300, **kw)
    if p.returncode:
        raise RuntimeError(f'{args[:3]} failed: {p.stderr.decode(errors="replace")[:2000]}')
    return p.stdout

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def inside(fixture):
    if not pathlib.Path('/etc/debian_version').exists():
        raise RuntimeError('Use the disposable Linux container')
    metadata = json.loads((fixture/'metadata.json').read_text())
    results = []
    cases = [('accepted','cert_0_0.pem','mtc.example.com',True,True),
             ('wrong-name','cert_0_0.pem','wrong.example.com',True,False),
             ('expired','cert_1_0.pem','mtc.example.com',True,False),
             ('corrupt-proof','cert_0_1.pem','mtc.example.com',True,False),
             ('missing-mirror','cert_0_2.pem','mtc.example.com',True,False),
             ('untrusted-issuer','cert_0_0.pem','mtc.example.com',False,False)]
    for case,cert,host,trusted,accepted in cases:
        with tempfile.TemporaryDirectory(prefix='pqc-mtc-browser-') as name:
            tmp=pathlib.Path(name);profile=tmp/'profile'
            if trusted:
                component=profile/'PKIMetadata/99999.0.0.0';component.mkdir(parents=True)
                (component/'manifest.json').write_text(json.dumps({'manifest_version':2,'name':'PKI Metadata','version':'99999.0.0.0'}))
                shutil.copyfile(fixture/'mtc_config.pb',component/'mtc_config.pb')
                # Trigger the component's paired update. Version 1 is older than
                # the compiled CRS and leaves its ordinary X.509 roots unchanged.
                (component/'crs.pb').write_bytes(bytes([16,1]))
            marker='pqc-mtc-authenticated-'+case
            (tmp/'index.html').write_text('<html><body>'+marker+'</body></html>')
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            server=subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}','-cert',str(fixture/'certs'/cert),'-key',str(fixture/'leaf.key'),'-tls1_3','-groups','X25519MLKEM768','-sigalgs','mldsa65','-WWW','-quiet'],cwd=tmp,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            class Redirect(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    # Component loading is asynchronous. Wait before the TLS
                    # navigation; assert the actual loaded timestamp below.
                    time.sleep(8)
                    self.send_response(302);self.send_header('Location',f'https://{host}:{port}/index.html');self.end_headers()
                def log_message(self,*args):pass
            redirect=http.server.ThreadingHTTPServer(('127.0.0.1',0),Redirect)
            threading.Thread(target=redirect.serve_forever,daemon=True).start()
            try:
                deadline=time.monotonic()+10
                while True:
                    if server.poll() is not None:raise RuntimeError('TLS server exited')
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.2):break
                    except OSError:
                        if time.monotonic()>deadline:raise RuntimeError('TLS server readiness timeout')
                        time.sleep(.05)
                netlog=tmp/'netlog.json'
                command=['chromium','--headless=new','--no-sandbox','--disable-gpu','--disable-dev-shm-usage','--no-proxy-server','--no-first-run','--host-resolver-rules=MAP mtc.example.com 127.0.0.1, MAP wrong.example.com 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE localhost','--enable-features=VerifyMTCs,TestRootStore',f'--user-data-dir={profile}',f'--log-net-log={netlog}','--net-log-capture-mode=Everything','--enable-logging=stderr','--dump-dom',f'http://localhost:{redirect.server_port}/']
                p=subprocess.run(command,capture_output=True,timeout=60)
                text=p.stderr.decode(errors='replace')
                log=json.loads(netlog.read_text());types={v:k for k,v in log['constants']['logEventTypes'].items()}
                events=[(types.get(e['type']),e.get('params',{})) for e in log['events']]
                policies=[p for t,p in events if t=='CERT_MTC_COSIGNER_POLICY_CHECKED']
                loaded=[p.get('signer_set_timestamp') for t,p in events if t=='CERT_VERIFY_PROC_CHROME_ROOT_STORE_VERSION']
                if trusted and metadata['signer_set_timestamp'] not in loaded:raise RuntimeError(case+': test signer set did not load')
                if (marker.encode() in p.stdout)!=accepted or p.returncode:raise RuntimeError(case+': unexpected browser result '+text[-1000:])
                if accepted and not any(p.get('is_valid') and p.get('reason')=='mirror policy satisfied' for p in policies):raise RuntimeError('Acceptance did not enforce mirror policy')
                expected={'wrong-name':'ERR_CERT_COMMON_NAME_INVALID','expired':'ERR_CERT_DATE_INVALID','corrupt-proof':'ERR_CERT_AUTHORITY_INVALID','missing-mirror':'ERR_CERT_AUTHORITY_INVALID','untrusted-issuer':'ERR_CERT_AUTHORITY_INVALID'}.get(case)
                if expected and expected not in text:raise RuntimeError(case+': wrong rejection reason '+text[-1000:])
                if case=='missing-mirror' and not any(p.get('is_valid') is False for p in policies):raise RuntimeError('Missing-mirror policy failure not observed')
                results.append({'case':case,'accepted':accepted,'certificate_pem_sha256':digest(fixture/'certs'/cert),'error':expected,'mirror_policy':policies})
            finally:
                redirect.shutdown();redirect.server_close();server.terminate()
                try:server.wait(timeout=5)
                except subprocess.TimeoutExpired:server.kill();server.wait()
    return {'schema':'pqc.mtc-browser-interop.v1','browser':run(['chromium','--version']).decode().strip(),'openssl':run(['openssl','version']).decode().strip(),'packages':run(['dpkg-query','-W','-f=${Package}=${Version}\n','chromium','openssl']).decode().splitlines(),'source_revision':REVISION,'wire_version':metadata['wire_version'],'trust_config_sha256':digest(fixture/'mtc_config.pb'),'signer_set_timestamp':metadata['signer_set_timestamp'],'tls_version':'TLS 1.3','server_permitted_group':'X25519MLKEM768','server_permitted_signature':'mldsa65','results':results,'scope':'Experimental plants-05 MTC browser authentication with fresh test-only CA and independent mirror, explicit VerifyMTCs/TestRootStore features and local DNS mapping; no public-Web trust, newer-draft browser acceptance, external audit or certification claim'}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--runtime',choices=['docker','container'],default='docker')
    parser.add_argument('--image',default='pqc-browser-interop:local')
    parser.add_argument('--source')
    parser.add_argument('--inside-container',type=pathlib.Path)
    args=parser.parse_args()
    if args.inside_container:
        print(json.dumps(inside(args.inside_container),indent=2));return
    os.environ.setdefault('GOTOOLCHAIN','go1.27.4')
    sys.path.insert(0,str(ROOT/'scripts/interop'))
    from mtc_fixture import prepare
    with tempfile.TemporaryDirectory(prefix='pqc-mtc-browser-') as name:
        tmp=pathlib.Path(name)
        if args.source:source=pathlib.Path(args.source).resolve()
        else:
            source=tmp/'source';run(['git','init','-q',source]);run(['git','-C',source,'fetch','-q','--depth','1',REPOSITORY,REVISION]);run(['git','-C',source,'checkout','-q','--detach','FETCH_HEAD'])
        if run(['git','rev-parse','HEAD'],cwd=source).decode().strip()!=REVISION or run(['git','status','--porcelain'],cwd=source).strip():raise RuntimeError('External source must be clean at the pinned revision')
        demo=tmp/'demo';run(['go','build','-trimpath','-o',demo,'./demo'],cwd=source)
        fixture=tmp/'fixture';prepare(fixture,source,demo,ROOT/'scripts/interop/mtc-keys.go')
        command=[args.runtime,'run','--rm']
        if args.runtime=='container':command+=['--arch','amd64','--cpus','4','--memory','4G']
        else:command+=['--platform','linux/amd64','--shm-size=1g']
        command+=['--volume',f'{ROOT}:/sources:ro','--volume',f'{fixture}:/fixture:ro','--entrypoint','python3',args.image,'/sources/scripts/test-mtc-browser.py','--inside-container','/fixture']
        result=json.loads(run(command));result['generator_sha256']=digest(demo);result['go_version']=run(['go','version']).decode().strip()
        print(json.dumps(result,indent=2))

if __name__=='__main__':main()
