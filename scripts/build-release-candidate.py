#!/usr/bin/env python3
"""Build checksummed candidates from a clean checkout. Does not publish a release."""
import hashlib
import json
import os
import pathlib
import subprocess


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def main():
    if output('git', 'status', '--porcelain'):
        raise SystemExit('Release candidates require a clean checkout')
    dest=pathlib.Path('dist/release'); dest.mkdir(parents=True,exist_ok=True)
    if any(dest.iterdir()):
        raise SystemExit('Release output directory must be empty')
    builds=[]
    for system,architecture in [('linux','amd64'),('linux','arm64'),('darwin','arm64'),('windows','amd64')]:
        for command in ['pqc','pqcd']:
            name=f'{command}-{system}-{architecture}'+('.exe' if system=='windows' else '')
            env=dict(os.environ,GOOS=system,GOARCH=architecture,CGO_ENABLED='0')
            subprocess.run(['go','build','-trimpath','-buildvcs=true','-mod=readonly','-o',str(dest/name),f'./cmd/{command}'],env=env,check=True)
            builds.append({'file':name,'sha256':hashlib.sha256((dest/name).read_bytes()).hexdigest(),'os':system,'arch':architecture})
    if output('git', 'status', '--porcelain'):
        raise SystemExit('Source changed while building release candidates')
    manifest={'schema':'pqc.release-build.v1','revision':output('git','rev-parse','HEAD'),'go':output('go','version'),'modules':output('go','list','-m','all').splitlines(),'builds':builds,'scope':'Local build manifest; authenticated provenance is supplied separately by the CI attestation'}
    (dest/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    files=sorted(p for p in dest.iterdir() if p.is_file())
    (dest/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in files))


if __name__=='__main__':main()
