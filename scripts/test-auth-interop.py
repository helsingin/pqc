#!/usr/bin/env python3
"""Disposable, loopback-only ML-DSA X.509 / TLS interoperability checks.
OpenSSL produces wire certificates; pqc/CIRCL independently verifies signatures.
No host trust store is modified. Private keys are deleted with the temp directory.
"""
import argparse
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
            server_args = [openssl, 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(leaf), '-key', str(key), '-tls1_3', '-groups', 'X25519MLKEM768', '-sigalgs', sigalg, '-www', '-quiet']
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
                # Classical-only signature negotiation must not silently downgrade.
                classical = [x if x != sigalg else 'ecdsa_secp256r1_sha256' for x in base]
                reject(classical + ['-CAfile', ca, '-verify_hostname', 'localhost'], ['alert handshake failure', 'no suitable signature algorithm', 'no shared signature algorithms'])
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill(); server.wait()
            results.append({'algorithm': alg, 'independent_signature_verifier': 'pqc/CIRCL', 'certificate_sha256': result['certificate_sha256'], 'tls_client_and_server': version, 'tls_version': 'TLS 1.3', 'group': 'X25519MLKEM768', 'certificate_authentication': alg, 'positive': True, 'negative_checks': ['corrupt signature', 'wrong issuer', 'untrusted CA', 'wrong hostname', 'classical signature downgrade']})
            if args.keep_public_fixtures:
                output = pathlib.Path(args.keep_public_fixtures); output.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ca, output / ca.name); shutil.copyfile(leaf, output / leaf.name)
    print(json.dumps({'schema': 'pqc.auth-interop-run.v1', 'openssl': version, 'pqc_binary_sha256': hashlib.sha256(pqc.read_bytes()).hexdigest(), 'results': results, 'scope': 'Loopback OpenSSL TLS plus independent CIRCL certificate-signature verification; no browser acceptance or hardware certification claimed'}, indent=2))


if __name__ == '__main__':
    main()
