#!/usr/bin/env python3
"""Validate a CycloneDX 1.5 JSON SBOM against the official schema.

    python3 tools/sbom-validate.py gedik-<version>.cdx.json

Needs `pip install "jsonschema>=4.18" referencing` (the registry API). The
schema files are fetched from CycloneDX/specification at a pinned commit and
checked against their SHA-256 before use. Used by the release workflow after tools/sbom.py.
"""
import hashlib
import json
import sys
import urllib.request

BASE = "https://raw.githubusercontent.com/CycloneDX/specification/c320fc0f0b46873864927d9d5684eea7ba439728/schema/"
FILES = {
    "bom-1.5.schema.json": "067f7824b08653839ea050ae9e09ca48375eadc2652b0e2a299476e7db90335b",
    "spdx.schema.json": "4f6e2b05c05d26a4f2dc5879fbc2fca94b0a28db46289d0c51345621b71cfbfc",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}


def fetch(name):
    data = urllib.request.urlopen(BASE + name, timeout=60).read()
    got = hashlib.sha256(data).hexdigest()
    if got != FILES[name]:
        sys.exit(f"sbom-validate: {name} has SHA-256 {got}, expected {FILES[name]}")
    return json.loads(data)


def main():
    from importlib.metadata import version

    have = version("jsonschema")
    if tuple(int(x) for x in have.split(".")[:2]) < (4, 18):
        sys.exit(f"sbom-validate: jsonschema {have} is too old; pip install --upgrade 'jsonschema>=4.18' referencing")
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    schemas = {n: fetch(n) for n in FILES}
    reg = Registry()
    for n, s in schemas.items():
        reg = reg.with_resource(n, Resource.from_contents(s))
    v = Draft7Validator(schemas["bom-1.5.schema.json"], registry=reg, format_checker=Draft7Validator.FORMAT_CHECKER)
    bad = 0
    for path in sys.argv[1:]:
        bom = json.load(open(path, encoding="utf-8"))
        errs = list(v.iter_errors(bom))
        for e in errs[:20]:
            print(f"{path}: {'/'.join(map(str, e.absolute_path))}: {e.message[:200]}", file=sys.stderr)
        print(f"{path}: {'valid' if not errs else f'{len(errs)} errors'} (CycloneDX 1.5, {len(bom.get('components', []))} components)")
        bad += bool(errs)
    sys.exit(1 if bad or len(sys.argv) < 2 else 0)


if __name__ == "__main__":
    main()
