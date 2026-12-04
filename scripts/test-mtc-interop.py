#!/usr/bin/env python3
"""Pinned external MTC wire-proof checks. Does not claim browser/PKIX acceptance."""
import argparse
import copy
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile

REPOSITORY = 'https://github.com/ietf-plants-wg/merkle-tree-certs.git'
REVISIONS = {
    'plants-07': '6c5896d587c4ba19a229231a7a7d59d61b29ec14',
    'plants-09': 'f99228887d21c084b004465ef4c6cabbf6c4b968',
}


def run(args, cwd=None, ok=True):
    p = subprocess.run([str(x) for x in args], cwd=cwd, capture_output=True, timeout=300)
    if ok and p.returncode:
        raise RuntimeError(f'{args[0:3]} failed: {p.stderr.decode(errors="replace")} {p.stdout.decode(errors="replace")}')
    if not ok and not p.returncode:
        raise RuntimeError(f'Negative check unexpectedly succeeded: {args[0:3]}')
    return p


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--pqc', required=True)
    parser.add_argument('--draft', choices=REVISIONS, default='plants-07')
    parser.add_argument('--source', help='existing checkout at the exact pinned revision')
    parser.add_argument('--keep-public-fixtures')
    args = parser.parse_args()
    # Avoid an upstream go.mod selecting an older, vulnerable Go 1.27 patch.
    os.environ.setdefault('GOTOOLCHAIN', 'go1.27.4')
    pqc = pathlib.Path(args.pqc).resolve()
    revision = REVISIONS[args.draft]
    with tempfile.TemporaryDirectory(prefix='pqc-mtc-interop-') as name:
        tmp = pathlib.Path(name)
        if args.source:
            source = pathlib.Path(args.source).resolve()
        else:
            source = tmp / 'source'
            run(['git', 'init', '-q', source])
            run(['git', '-C', source, 'fetch', '-q', '--depth', '1', REPOSITORY, revision])
            run(['git', '-C', source, 'checkout', '-q', '--detach', 'FETCH_HEAD'])
        if run(['git', 'rev-parse', 'HEAD'], cwd=source).stdout.decode().strip() != revision:
            raise RuntimeError('External implementation revision does not match the pinned target')
        if run(['git', 'status', '--porcelain'], cwd=source).stdout.strip():
            raise RuntimeError('External implementation source must be clean')
        demo = tmp / 'mtc-demo'
        run(['go', 'build', '-trimpath', '-o', demo, './demo'], cwd=source)
        go_version = run(['go', 'version'], cwd=source).stdout.decode().strip()
        digest = hashlib.sha256(demo.read_bytes()).hexdigest()
        config = json.loads((source / 'demo/mtc.json').read_text())
        # The pinned -09 demo still names the compatible wire mode plants-07.
        wire_version = 'plants-07'
        config['Version'] = wire_version
        entry = copy.deepcopy(config['Entries'][0]); entry.pop('Repeat', None)
        good = {'SubtreeStart': 0, 'SubtreeEnd': 2, 'Cosigners': ['32473.1', '32473.2.2']}
        entry['Certificates'] = [good, dict(good, Cosigners=[]), dict(good, BitFlipProof=True), dict(good, Cosigners=['32473.1'])]
        config['Entries'] = [entry, {'Null': True}]
        config_file = tmp / 'config.json'; config_file.write_text(json.dumps(config))
        output = tmp / 'certs'
        run([demo, 'generate', '-config', config_file, '-out', output])
        # The demo prepends optional TLS certificate-properties PEM blocks.
        # This command verifies certificate proofs only; preserve the DER while
        # excluding negotiation hints from the single-certificate input.
        for file in output.glob('cert_*.pem'):
            blocks = re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', file.read_bytes(), re.S)
            if len(blocks) != 1:
                raise RuntimeError('Expected exactly one generated certificate')
            file.write_bytes(blocks[0] + b'\n')
        # Explicitly require the CA plus an independent ML-DSA-65 mirror.
        mirror = next(line for line in (source / 'demo/policy.txt').read_text().splitlines() if line.startswith('cosigner 32473.2.2 '))
        policy = tmp / 'policy.txt'; policy.write_text(mirror + '\nrequire-cosigners all 32473.2.2\n')
        base = [pqc, 'interop', 'mtc-proof', '--verifier', demo, '--verifier-sha256', digest, '--draft', wire_version, '--ca', output / 'ca_cert.pem', '--cosigner-policy', policy]
        valid = json.loads(run(base + [output / 'cert_0_0.pem']).stdout)
        if not valid['proof_verified']:
            raise RuntimeError('No verified proof result')
        for suffix in ('1', '2', '3'):
            run(base + [output / f'cert_0_{suffix}.pem'], ok=False)
        wrong_hash = list(base); wrong_hash[wrong_hash.index('--verifier-sha256') + 1] = '0' * 64
        run(wrong_hash + [output / 'cert_0_0.pem'], ok=False)
        if args.keep_public_fixtures:
            dest = pathlib.Path(args.keep_public_fixtures); dest.mkdir(parents=True, exist_ok=True)
            for file in output.glob('*.pem'):
                shutil.copyfile(file, dest / file.name)
            shutil.copyfile(policy, dest / 'policy.txt')
        print(json.dumps({'schema': 'pqc.mtc-interop-run.v1', 'source_draft': args.draft, 'wire_version': wire_version, 'repository': REPOSITORY, 'revision': revision, 'go_version': go_version, 'verifier_sha256': digest, 'positive': valid, 'negative_checks': ['missing CA and mirror cosignatures', 'corrupted inclusion proof', 'missing required mirror', 'wrong verifier digest'], 'browser_tested': False, 'scope': 'External wire MTC proof/cosigner-policy verification; not complete X.509 validation or a browser acceptance result'}, indent=2))


if __name__ == '__main__':
    main()
