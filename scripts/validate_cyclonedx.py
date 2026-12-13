"""Validate CycloneDX threat models against the bundled TM-BOM profile schema.

Uses the JSON Schema 2020-12 validator from the `jsonschema` package, which ignores annotation
keywords such as CycloneDX's `meta:enum`, as the standard says. Strict-mode validators reject them.

JSON Schema can't compare two lists, so this script also checks that each threat scenario's
`affects` stays within the `affects` of the threats it lists (decision 29). It can't follow links
either, so this script checks that every control addresses at least one threat (through
`threat.mitigations` or a `mitigates` or `supports` relationship), and that each control in a
risk's `responses[].controls` addresses at least one of that risk's `relatedThreats` (decision 20).

Usage: python3 scripts/validate_cyclonedx.py [files...]   (default: cyclonedx/*-cyclonedx-2.0.json)
"""
import glob
import json
import sys

from jsonschema import Draft202012Validator

SCHEMA = "cyclonedx/cyclonedx-threat-model-2.0-bundled.schema.json"


def scenario_target_errors(bom):
    """Each scenario's affects must be within the union of its threats' affects."""
    section = bom.get("threats") if isinstance(bom, dict) else None
    if not isinstance(section, dict):
        return []
    affects = {t.get("refId"): t.get("affects", []) for t in section.get("threats", []) if isinstance(t, dict)}
    errors = []
    for i, s in enumerate(section.get("threatScenarios", [])):
        if not isinstance(s, dict) or "affects" not in s:
            continue
        refs = s.get("threats", [])
        allowed = {a for r in refs for a in affects.get(r, [])}
        extra = [a for a in s["affects"] if a not in allowed]
        if extra:
            errors.append(f"/threats/threatScenarios/{i}/affects: {extra} not in the affects of threats {refs}")
    return errors


def control_link_errors(bom):
    """Every control addresses a threat; a risk's response controls address one of its threats."""
    if not isinstance(bom, dict):
        return []
    addressed = {}  # control refId -> threat refIds it mitigates or supports
    section = bom.get("threats")
    for t in section.get("threats", []) if isinstance(section, dict) else []:
        for c in t.get("mitigations", []) if isinstance(t, dict) else []:
            addressed.setdefault(c, set()).add(t.get("refId"))
    for bp in bom.get("blueprints", []):
        for rel in bp.get("relationships", []) if isinstance(bp, dict) else []:
            for link in rel.get("custom", []) if isinstance(rel, dict) else []:
                if isinstance(link, dict) and link.get("type") in ("mitigates", "supports"):
                    addressed.setdefault(rel.get("ref"), set()).update(link.get("targets", []))
    errors = []
    for i, c in enumerate(bom.get("controls", [])):
        if isinstance(c, dict) and not addressed.get(c.get("refId")):
            errors.append(f"/controls/{i}: {c.get('refId')!r} addresses no threat (mitigations, mitigates or supports)")
    section = bom.get("risks")
    for i, r in enumerate(section.get("risks", []) if isinstance(section, dict) else []):
        if not isinstance(r, dict):
            continue
        threats = r.get("relatedThreats", [])
        for j, resp in enumerate(r.get("responses", [])):
            if not isinstance(resp, dict):
                continue
            unlinked = [c for c in resp.get("controls", []) if not addressed.get(c, set()) & set(threats)]
            if unlinked:
                errors.append(f"/risks/risks/{i}/responses/{j}/controls: {unlinked} address none of the risk's threats {threats}")
    return errors


with open(SCHEMA) as f:
    validator = Draft202012Validator(json.load(f))
files = sys.argv[1:] or sorted(glob.glob("cyclonedx/*-cyclonedx-2.0.json"))
failed = 0
for path in files:
    with open(path) as f:
        bom = json.load(f)
    errors = sorted(validator.iter_errors(bom), key=lambda e: list(e.absolute_path))
    messages = [f"/{'/'.join(map(str, e.absolute_path))}: {e.message[:300]}" for e in errors]
    messages += scenario_target_errors(bom) + control_link_errors(bom)
    print(f"{'ok  ' if not messages else 'FAIL'} {path}")
    for m in messages[:20]:
        print(f"      {m}")
    failed += bool(messages)
sys.exit(1 if failed else 0)
