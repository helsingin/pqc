#!/usr/bin/env python3
"""Validate exported CBOM against pinned upstream CycloneDX schema (network read)."""
import argparse
import hashlib
import json
import pathlib
import urllib.request

import jsonschema

REVISION = '55343ba19dee1785acf1ce9191540d5fd7b590db'
SCHEMA_SHA256 = '3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93'
URL = f'https://raw.githubusercontent.com/CycloneDX/specification/{REVISION}/schema/bom-1.6.schema.json'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('cbom')
    parser.add_argument('--schema', help='offline copy of the exact pinned schema')
    args = parser.parse_args()
    if args.schema:
        data = pathlib.Path(args.schema).read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=30) as response:
            data = response.read(2 << 20)
    if hashlib.sha256(data).hexdigest() != SCHEMA_SHA256:
        raise SystemExit('CycloneDX schema digest mismatch')
    # Reject unexpected external resolution; this exporter uses no fields which
    # need the upstream SPDX/JSF schemas. Future additions must pin those too.
    import referencing
    registry = referencing.Registry(retrieve=lambda uri: (_ for _ in ()).throw(ValueError(f'unpinned schema reference: {uri}')))
    validator = jsonschema.Draft7Validator(json.loads(data), registry=registry, format_checker=jsonschema.FormatChecker())
    validator.validate(json.loads(pathlib.Path(args.cbom).read_text()))
    print('PASS: exported CBOM validates against pinned CycloneDX 1.6 schema')


if __name__ == '__main__':
    main()
