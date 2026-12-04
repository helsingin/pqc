#!/usr/bin/env python3
"""Private-PKI browser test for a DISPOSABLE Linux container only.
This modifies the container's managed CA policy; never run it on a user's machine.
No certificate-verification bypass flags are used.
"""
import argparse
import base64
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import tempfile
import time


def run(args, timeout=30):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f'{args[0:3]} failed: {p.stderr.decode(errors="replace")}')
    return p


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--disposable-container', action='store_true', required=True)
    args = parser.parse_args()
    if os.name != 'posix' or not pathlib.Path('/etc/debian_version').exists():
        raise RuntimeError('Run in the supplied disposable Linux container')
    browser = shutil.which('chromium')
    if not browser:
        raise RuntimeError('Chromium is required')
    marker = 'pqc-authenticated-browser-interop'
    policy = pathlib.Path('/etc/chromium/policies/managed/pqc-interop.json')
    if policy.exists():
        raise RuntimeError('Refusing to overwrite an existing browser CA policy')
    policy.parent.mkdir(parents=True, exist_ok=True)
    results = []
    try:
        with tempfile.TemporaryDirectory(prefix='pqc-browser-') as name:
            tmp = pathlib.Path(name)
            (tmp / 'index.html').write_text(f'<html><title>{marker}</title><body>{marker}</body></html>')
            ca, ca_key, leaf, key, csr = [tmp / name for name in ('ca.pem','ca.key','leaf.pem','leaf.key','leaf.csr')]
            run(['openssl','req','-x509','-newkey','ML-DSA-65','-noenc','-keyout',ca_key,'-out',ca,'-subj','/CN=pqc browser root','-days','1','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign'])
            run(['openssl','req','-new','-newkey','ML-DSA-65','-noenc','-keyout',key,'-out',csr,'-subj','/CN=localhost'])
            ext = tmp / 'leaf.ext'; ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n')
            run(['openssl','x509','-req','-in',csr,'-CA',ca,'-CAkey',ca_key,'-set_serial','2','-days','1','-extfile',ext,'-out',leaf])
            ca_der = run(['openssl','x509','-in',ca,'-outform','DER']).stdout
            policy.write_text(json.dumps({'CACertificates': [base64.b64encode(ca_der).decode()]}))
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
            server=subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}','-cert',str(leaf),'-key',str(key),'-tls1_3','-groups','X25519MLKEM768','-sigalgs','mldsa65','-WWW','-quiet'],cwd=tmp,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                deadline=time.monotonic()+10
                while True:
                    if server.poll() is not None: raise RuntimeError('TLS server exited')
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.2): break
                    except OSError:
                        if time.monotonic()>deadline: raise RuntimeError('TLS server readiness timeout')
                        time.sleep(.05)
                def visit(host, case):
                    profile=tmp/('profile-'+case)
                    # --no-sandbox is for the isolated container process only.
                    command=[browser,'--headless=new','--no-sandbox','--disable-gpu','--disable-dev-shm-usage','--no-proxy-server','--no-first-run','--enable-logging=stderr',f'--user-data-dir={profile}','--dump-dom',f'https://{host}:{port}/index.html']
                    result = run(command,timeout=45)
                    return result.stdout.decode(errors='replace') + result.stderr.decode(errors='replace')
                good=visit('localhost','trusted')
                if marker not in good: raise RuntimeError('Browser did not authenticate the ML-DSA endpoint: '+good[:300])
                wrong_name=visit('127.0.0.1','wrong-name')
                if marker in wrong_name or not ('ERR_CERT_COMMON_NAME_INVALID' in wrong_name or re.search(r'net_error[ =:]*(-200)\b', wrong_name)): raise RuntimeError('Hostname failure not demonstrated: marker='+str(marker in wrong_name)+' errors='+str(re.findall(r'ERR_[A-Z_]+', wrong_name))+' content='+wrong_name[:500])
                policy.unlink()
                untrusted=visit('localhost','untrusted')
                if marker in untrusted or not ('ERR_CERT_AUTHORITY_INVALID' in untrusted or re.search(r'net_error[ =:]*(-202)\b', untrusted)): raise RuntimeError('Untrusted-CA failure not demonstrated')
                results=['trusted ML-DSA-65 chain authenticated','wrong hostname rejected','untrusted CA rejected']
            finally:
                server.terminate()
                try: server.wait(timeout=5)
                except subprocess.TimeoutExpired: server.kill(); server.wait()
    finally:
        policy.unlink(missing_ok=True)
    print(json.dumps({'schema':'pqc.browser-auth-interop.v1','browser':run([browser,'--version']).stdout.decode().strip(),'openssl':run(['openssl','version']).stdout.decode().strip(),'packages':run(['dpkg-query','-W','-f=${Package}=${Version}\n','chromium','openssl']).stdout.decode().splitlines(),'results':results,'scope':'Private-PKI ML-DSA-65 TLS authentication in a disposable browser profile; server permits only TLS 1.3, X25519MLKEM768 and mldsa65; no public-Web PKI or MTC browser acceptance claimed'},indent=2))


if __name__=='__main__':main()
