"""Validate CycloneDX threat models against the bundled TM-BOM profile schema.

Uses the JSON Schema 2020-12 validator from the `jsonschema` package, which ignores annotation
keywords such as CycloneDX's `meta:enum`, as the standard says. Strict-mode validators reject them.

Usage: python3 scripts/validate_cyclonedx.py [files...]   (default: cyclonedx/*-cyclonedx-2.0.json)
"""
import glob
import json
import sys

from jsonschema import Draft202012Validator

SCHEMA = "cyclonedx/cyclonedx-threat-model-2.0-bundled.schema.json"

with open(SCHEMA) as f:
    validator = Draft202012Validator(json.load(f))
files = sys.argv[1:] or sorted(glob.glob("cyclonedx/*-cyclonedx-2.0.json"))
failed = 0
for path in files:
    with open(path) as f:
        errors = sorted(validator.iter_errors(json.load(f)), key=lambda e: list(e.absolute_path))
    print(f"{'ok  ' if not errors else 'FAIL'} {path}")
    for e in errors[:20]:
        print(f"      /{'/'.join(map(str, e.absolute_path))}: {e.message[:300]}")
    failed += bool(errors)
sys.exit(1 if failed else 0)
