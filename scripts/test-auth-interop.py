#!/usr/bin/env python3
"""Disposable, loopback-only ML-DSA X.509 / TLS interoperability checks.
OpenSSL produces wire certificates; pqc/CIRCL independently verifies signatures.
No host trust store is modified. Private keys are deleted with the temp directory.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time


def run(args, ok=True, **kwargs):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=30, **kwargs)
    if ok and p.returncode:
        raise RuntimeError(f"Command failed: {args[0:3]}: {p.stderr.decode(errors='replace')}")
    if not ok and not p.returncode:
        raise RuntimeError(f"Negative check unexpectedly succeeded: {args[0:3]}")
    return p


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--pqc', required=True)
    parser.add_argument('--openssl', default='openssl')
    parser.add_argument('--observer', help='also validate integrated authentication observation and gates')
    parser.add_argument('--keep-public-fixtures', help='write public certificates only for independent verifier tests')
    args = parser.parse_args()
    pqc = pathlib.Path(args.pqc).resolve()
    openssl = shutil.which(args.openssl)
    if not openssl:
        raise RuntimeError('OpenSSL is required; absence is not a successful interop check')
    version = run([openssl, 'version']).stdout.decode().strip()
    supported = run([openssl, 'list', '-tls-signature-algorithms']).stdout.decode().lower()
    if 'mldsa65' not in supported:
        raise RuntimeError(f'{version} does not expose ML-DSA TLS signatures')
    results = []
    with tempfile.TemporaryDirectory(prefix='pqc-auth-interop-') as name:
        tmp = pathlib.Path(name)
        for alg in ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'):
            ca, ca_key, leaf, key, csr = [tmp / (alg + suffix) for suffix in ('.ca.pem', '.ca.key', '.leaf.pem', '.leaf.key', '.csr')]
            run([openssl, 'req', '-x509', '-newkey', alg, '-noenc', '-keyout', ca_key, '-out', ca, '-subj', '/CN=pqc interop root', '-days', '1', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign'])
            run([openssl, 'req', '-new', '-newkey', alg, '-noenc', '-keyout', key, '-out', csr, '-subj', '/CN=localhost'])
            ext = tmp / 'leaf.ext'
            ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n')
            run([openssl, 'x509', '-req', '-in', csr, '-CA', ca, '-CAkey', ca_key, '-set_serial', '2', '-days', '1', '-extfile', ext, '-out', leaf])
            run([openssl, 'verify', '-CAfile', ca, '-verify_hostname', 'localhost', leaf])
            result = json.loads(run([pqc, 'interop', 'mldsa-signature', '--issuer', ca, leaf]).stdout)
            if not result['signature_verified'] or result['algorithm'] != alg:
                raise RuntimeError('Independent verifier did not confirm the requested algorithm')
            der = bytearray(run([openssl, 'x509', '-in', leaf, '-outform', 'DER']).stdout)
            der[-1] ^= 1
            corrupt = tmp / 'corrupt.der'; corrupt.write_bytes(der)
            run([pqc, 'interop', 'mldsa-signature', '--issuer', ca, corrupt], ok=False)
            # A different same-family issuer must fail, not merely a different OID.
            wrong_ca = tmp / 'wrong-ca.pem'; wrong_key = tmp / 'wrong-ca.key'
            run([openssl, 'req', '-x509', '-newkey', alg, '-noenc', '-keyout', wrong_key, '-out', wrong_ca, '-subj', '/CN=wrong root', '-days', '1'])
            run([pqc, 'interop', 'mldsa-signature', '--issuer', wrong_ca, leaf], ok=False)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            sigalg = alg.lower().replace('-', '')
            server_args = [openssl, 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(leaf), '-key', str(key), '-tls1_3', '-groups', 'X25519MLKEM768:MLKEM1024:P-384', '-sigalgs', sigalg, '-www', '-quiet']
            server = subprocess.Popen(server_args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 10
                while True:
                    if server.poll() is not None:
                        raise RuntimeError('ML-DSA TLS server exited before readiness')
                    try:
                        with socket.create_connection(('127.0.0.1', port), timeout=.2):
                            break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise RuntimeError('TLS server did not start')
                        time.sleep(.05)
                base = [openssl, 's_client', '-connect', f'127.0.0.1:{port}', '-servername', 'localhost', '-tls1_3', '-groups', 'X25519MLKEM768', '-sigalgs', sigalg, '-verify_return_error', '-brief']
                good = run(base + ['-CAfile', ca, '-verify_hostname', 'localhost'], input=b'')
                transcript = (good.stdout + good.stderr).decode(errors='replace')
                if 'Verification: OK' not in transcript or 'X25519MLKEM768' not in transcript or ('Signature type: ' + sigalg) not in transcript:
                    raise RuntimeError(f'Authentication/group not evidenced: {transcript}')
                def reject(command, expected):
                    if server.poll() is not None:
                        raise RuntimeError('TLS server exited before negative check')
                    result = run(command, input=b'', ok=False)
                    diagnostic = (result.stdout + result.stderr).decode(errors='replace').lower()
                    if not any(reason in diagnostic for reason in expected):
                        raise RuntimeError('Negative check failed for an unexpected reason: ' + diagnostic)
                reject(base + ['-CAfile', wrong_ca, '-verify_hostname', 'localhost'], ['unable to get local issuer certificate', 'unable to verify the first certificate'])
                reject(base + ['-CAfile', ca, '-verify_hostname', 'wrong.invalid'], ['hostname mismatch'])
                # Go 1.27 omits ML-DSA from signature_algorithms_cert. OpenSSL
                # rejects an all-ML-DSA chain, despite Go's native primitive support.
                native = [pqc, 'tls', 'inspect', '--json', '--ca', ca,
                          '--server-name', 'localhost', '--tls-version', '1.3']
                native_full_pq = []
                for group in ('P-384', 'X25519MLKEM768', 'MLKEM1024'):
                    # Server implementations/versions differ in enforcing certificate
                    # signature offers. Record the outcome; never count a failure as
                    # authenticated support or assume it proves algorithm absence.
                    result_go = subprocess.run([str(x) for x in native + ['--group', group, f'127.0.0.1:{port}']], capture_output=True, timeout=30)
                    if result_go.returncode:
                        if result_go.returncode != 1 or b'handshake failure' not in result_go.stderr or result_go.stdout:
                            raise RuntimeError('Unexpected native all-ML-DSA probe failure')
                        native_full_pq.append({'group': group, 'outcome': 'inconclusive', 'error': result_go.stderr.decode().strip()})
                    else:
                        observed_go = json.loads(result_go.stdout)
                        expected_group = 'CurveP384' if group == 'P-384' else group
                        if (not observed_go['verified'] or observed_go['key_exchange'] != expected_group
                                or observed_go.get('handshake_signature')
                                or observed_go['hybrid_pqc_key_exchange'] != (group == 'X25519MLKEM768')
                                or len(observed_go.get('verified_chains', [])) != 1
                                or len(observed_go['verified_chains'][0]) != 2
                                or any(c['public_key_oid'] != observed_go['leaf']['public_key_oid'] for c in observed_go['verified_chains'][0])):
                            raise RuntimeError('Unexpected native all-ML-DSA observation')
                        native_full_pq.append({'group': group, 'outcome': 'observed', 'verified': True, 'handshake_signature': 'unknown'})
                native_plan = run([pqc, 'migration', 'plan', '--target', f'localhost:{port}', '--ca', ca,
                                   '--profile', 'classical:P-384:1.3', '--profile', 'hybrid:X25519MLKEM768:1.3',
                                   '--profile', 'pure:MLKEM1024:1.3']).stdout
                native_plan_path = tmp / 'native-plan.json'; native_plan_path.write_bytes(native_plan)
                native_matrix_path = tmp / 'native-matrix.json'
                native_matrix_path.write_bytes(run([pqc, 'migration', 'scan', native_plan_path]).stdout)
                native_matrix = json.loads(native_matrix_path.read_bytes())
                if not native_matrix['complete'] or len(native_matrix['probes']) != 3:
                    raise RuntimeError('Native all-ML-DSA matrix is incomplete')
                for probe, direct in zip(native_matrix['probes'], native_full_pq):
                    if probe['outcome'] != direct['outcome']:
                        raise RuntimeError('Native all-ML-DSA matrix differs from the direct probe')
                    if probe['outcome'] == 'inconclusive':
                        if probe.get('report') or 'handshake failure' not in probe['error']:
                            raise RuntimeError('Native failure was not retained as inconclusive')
                    elif not probe['report']['verified'] or probe['report'].get('handshake_signature'):
                        raise RuntimeError('Native observation lost its verification scope')
                rejected = run([pqc, 'migration', 'gate', '--require-profile', 'pure', '--require-pq-authentication', native_matrix_path], ok=False)
                if rejected.returncode != 3:
                    raise RuntimeError('Native observation with unobserved handshake signature passed authentication gate')
                if args.observer:
                    helper = pathlib.Path(args.observer).resolve()
                    helper_hash = hashlib.sha256(helper.read_bytes()).hexdigest()
                    inspect = [pqc,'tls','inspect','--json','--openssl-helper',helper,'--openssl-sha256',helper_hash,'--signature-algorithm',sigalg,'--ca',ca,'--server-name','localhost']
                    standalone = json.loads(run(inspect + ['--group', 'MLKEM1024', '--tls-version', '1.3', f'127.0.0.1:{port}']).stdout)
                    if (not standalone['verified'] or standalone['key_exchange'] != 'MLKEM1024'
                            or standalone['hybrid_pqc_key_exchange'] or standalone['handshake_signature'] != sigalg
                            or standalone['authentication']['status'] != 'post_quantum'):
                        raise RuntimeError('OpenSSL standalone observation is inconsistent')
                    observed = json.loads(run(inspect + [f'127.0.0.1:{port}']).stdout)
                    if observed['handshake_signature'] != sigalg or observed['authentication']['status'] != 'post_quantum' or not observed['verified']:
                        raise RuntimeError('PQ authentication was not observed on the real connection: '+json.dumps(observed))
                    plan = json.loads(run([pqc,'migration','plan','--target',f'localhost:{port}','--ca',ca,'--observer','openssl','--helper-sha256',helper_hash,'--signature-algorithm',sigalg,'--profile','hybrid-768:X25519MLKEM768:1.3','--profile','pure:MLKEM1024:1.3']).stdout)
                    plan['targets'][0]['dial_address'] = f'127.0.0.1:{port}'
                    plan_path=tmp/'plan.json';plan_path.write_text(json.dumps(plan))
                    matrix=run([pqc,'migration','scan','--openssl-helper',helper,'--openssl-sha256',helper_hash,plan_path]).stdout
                    matrix_path=tmp/'matrix.json';matrix_path.write_bytes(matrix)
                    run([pqc,'migration','gate','--require-profile','hybrid-768','--require-hybrid','--require-pq-authentication',matrix_path])
                    run([pqc,'migration','gate','--require-profile','pure','--require-pq-authentication',matrix_path])
                    run([pqc,'migration','diff',matrix_path,matrix_path])
                    run([pqc,'migration','impact','--from','pqc-v1','--to','cnsa2-2026-v1',matrix_path])
                    # Sign the exact observed bytes, then verify using only public material.
                    store=tmp/('store-'+sigalg)
                    run([pqc,'keys','create','--store',store,'--id','observer','--type','ml-dsa-65'])
                    public=tmp/'public.json';public.write_bytes(run([pqc,'keys','public','--store',store,'--id','observer']).stdout)
                    now=datetime.datetime.now(datetime.timezone.utc)
                    stamp=lambda d:d.isoformat(timespec='seconds').replace('+00:00','Z')
                    policy=tmp/'policy.json';policy.write_bytes(run([pqc,'evidence','policy','--id','observed-auth','--purpose','deployment-observation','--context','loopback-test','--not-before',stamp(now-datetime.timedelta(hours=1)),'--not-after',stamp(now+datetime.timedelta(hours=1)),'--public-key',public]).stdout)
                    signed=tmp/'evidence.json';signed.write_bytes(run([pqc,'evidence','sign','--store',store,'--policy',policy,'--payload',matrix_path]).stdout)
                    verify=[pqc,'evidence','verify','--policy',policy,'--payload',matrix_path,'--public-key',public,signed]
                    run(verify)
                    matrix_path.write_bytes(matrix+b' ');run(verify,ok=False);matrix_path.write_bytes(matrix)
                    cbom=json.loads(run([pqc,'migration','cbom',matrix_path]).stdout)
                    if not any(c['name']==sigalg for c in cbom['components']):raise RuntimeError('CBOM omitted observed handshake signature')
                    wrong_name=list(inspect);wrong_name[wrong_name.index('--server-name')+1]='wrong.invalid'
                    rejected=json.loads(run(wrong_name+[f'127.0.0.1:{port}']).stdout)
                    if rejected['verified'] or rejected['authentication']['status']!='unverified':raise RuntimeError('Wrong hostname authenticated')
                    wrong_trust=list(inspect);wrong_trust[wrong_trust.index('--ca')+1]=wrong_ca
                    rejected=json.loads(run(wrong_trust+[f'127.0.0.1:{port}']).stdout)
                    if rejected['verified']:raise RuntimeError('Untrusted root authenticated')
                    wrong_digest=list(inspect);wrong_digest[wrong_digest.index('--openssl-sha256')+1]='0'*64
                    run(wrong_digest+[f'127.0.0.1:{port}'],ok=False)
                # Classical-only signature negotiation must not silently downgrade.
                classical = [x if x != sigalg else 'ecdsa_secp256r1_sha256' for x in base]
                reject(classical + ['-CAfile', ca, '-verify_hostname', 'localhost'], ['alert handshake failure', 'no suitable signature algorithm', 'no shared signature algorithms'])
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill(); server.wait()
            results.append({'algorithm': alg, 'independent_signature_verifier': 'pqc/CIRCL', 'certificate_sha256': result['certificate_sha256'], 'tls_client_and_server': version, 'tls_version': 'TLS 1.3', 'group': 'X25519MLKEM768', 'certificate_authentication': alg, 'integrated_observer_tested': bool(args.observer), 'native_go_full_pq_path': {'probes': native_full_pq, 'limitation': 'Go 1.27 omits ML-DSA certificate-signature offers; some servers reject these handshakes', 'pq_authentication_gate_rejected': True}, 'openssl_standalone_tested': bool(args.observer), 'positive': True, 'negative_checks': ['corrupt signature', 'wrong issuer', 'untrusted CA', 'wrong hostname', 'classical signature downgrade']})
            if args.keep_public_fixtures:
                output = pathlib.Path(args.keep_public_fixtures); output.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ca, output / ca.name); shutil.copyfile(leaf, output / leaf.name)
        if args.observer:
            # Same ML-DSA leaf key, signed by a classical CA: authentication is mixed.
            classical_ca=tmp/'ec-ca.pem';classical_key=tmp/'ec-ca.key';mixed=tmp/'mixed.pem'
            run([openssl,'req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:secp384r1','-noenc','-keyout',classical_key,'-out',classical_ca,'-subj','/CN=classical root','-days','1','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign'])
            run([openssl,'x509','-req','-in',csr,'-CA',classical_ca,'-CAkey',classical_key,'-set_serial','3','-days','1','-extfile',ext,'-out',mixed])
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            server=subprocess.Popen([openssl,'s_server','-accept',f'127.0.0.1:{port}','-cert',str(mixed),'-key',str(key),'-tls1_3','-groups','X25519MLKEM768:MLKEM1024:P-384','-www','-quiet'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                deadline=time.monotonic()+10
                while True:
                    if server.poll() is not None:raise RuntimeError('Mixed-chain server exited')
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.2):break
                    except OSError:
                        if time.monotonic()>deadline:raise RuntimeError('Mixed-chain server readiness timeout')
                        time.sleep(.05)
                native = [pqc, 'tls', 'inspect', '--json', '--ca', classical_ca,
                          '--server-name', 'localhost', '--tls-version', '1.3']
                for group in ('P-384', 'X25519MLKEM768', 'MLKEM1024'):
                    probe = native + ['--group', group, f'127.0.0.1:{port}']
                    native_report = json.loads(run(probe).stdout)
                    expected_group = 'CurveP384' if group == 'P-384' else group
                    if (not native_report['verified'] or native_report['key_exchange'] != expected_group
                            or native_report.get('handshake_signature')
                            or native_report['hybrid_pqc_key_exchange'] != (group == 'X25519MLKEM768')
                            or len(native_report.get('verified_chains', [])) != 1
                            or native_report['leaf']['public_key_oid'] != '2.16.840.1.101.3.4.3.19'):
                        raise RuntimeError('Native Go mixed-chain probe lost trust/group/signature scope')
                    for flag, value in (('--server-name', 'wrong.invalid'), ('--ca', wrong_ca)):
                        bad = list(probe); bad[bad.index(flag) + 1] = value
                        rejected = json.loads(run(bad).stdout)
                        if rejected['verified'] or not rejected.get('verification_error') or rejected.get('verified_chains'):
                            raise RuntimeError('Native Go probe accepted invalid identity/trust')
                native_plan = run([pqc, 'migration', 'plan', '--target', f'localhost:{port}', '--ca', classical_ca,
                                   '--profile', 'classical:P-384:1.3', '--profile', 'hybrid:X25519MLKEM768:1.3',
                                   '--profile', 'pure:MLKEM1024:1.3']).stdout
                native_plan_path.write_bytes(native_plan)
                native_matrix_path.write_bytes(run([pqc, 'migration', 'scan', native_plan_path]).stdout)
                native_matrix = json.loads(native_matrix_path.read_bytes())
                if any(p['outcome'] != 'observed' or not p['report']['verified'] for p in native_matrix['probes']):
                    raise RuntimeError('Native mixed-path migration observations missing')
                run([pqc, 'migration', 'gate', '--require-profile', 'pure', native_matrix_path])
                for requirement in ('--require-hybrid', '--require-pq-authentication'):
                    rejection = run([pqc, 'migration', 'gate', '--require-profile', 'pure', requirement, native_matrix_path], ok=False)
                    if rejection.returncode != 3: raise RuntimeError('Expected native evidence gate failure')
                native_cbom = json.loads(run([pqc, 'migration', 'cbom', native_matrix_path]).stdout)
                if not any(c['name'] == 'MLKEM1024' and c['cryptoProperties']['algorithmProperties']['primitive'] == 'kem'
                           for c in native_cbom['components']):
                    raise RuntimeError('Native CBOM lost standalone KEM')
                report=json.loads(run([pqc,'tls','inspect','--json','--openssl-helper',helper,'--openssl-sha256',helper_hash,'--ca',classical_ca,'--server-name','localhost',f'127.0.0.1:{port}']).stdout)
                if not report['verified'] or report['authentication']['status']!='mixed' or report['handshake_signature']!='mldsa87':raise RuntimeError('Mixed authentication misclassified')
                results.append({'algorithm':'ML-DSA-87 leaf / P-384 issuer','positive':True,'authentication':'mixed','integrated_observer_tested':True,'native_go_groups':['P-384','X25519MLKEM768','MLKEM1024'],'native_go_handshake_signature':'unknown','native_go_negative_checks':['wrong hostname','untrusted CA','hybrid requirement on standalone','PQ authentication gate without handshake signature observation']})
            finally:
                server.terminate()
                try:server.wait(timeout=5)
                except subprocess.TimeoutExpired:server.kill();server.wait()
    print(json.dumps({'schema': 'pqc.auth-interop-run.v1', 'openssl': version, 'go_version': native_matrix['tool']['go_version'], 'pqc_binary_sha256': hashlib.sha256(pqc.read_bytes()).hexdigest(), 'results': results, 'scope': 'Loopback native Go and OpenSSL TLS plus CIRCL certificate-signature verification. Native Go reports certificate paths, not the selected handshake signature. No browser acceptance or hardware certification claimed'}, indent=2))


if __name__ == '__main__':
    main()
