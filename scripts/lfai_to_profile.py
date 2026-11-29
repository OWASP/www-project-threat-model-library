"""Bring an LF AI & Data use-case TM-BOM in line with the OWASP TML CycloneDX profile conventions.
Usage: lfai_to_profile.py <in.json> <out.json> <catalogue dir>"""
import csv, json, re, sys
src, dst, cat_dir = sys.argv[1:4]
d = json.load(open(src))
log = {}
def count(k, n=1): log[k] = log.get(k, 0) + n

# 1. refIds: CycloneDX example style <kind>-<name> instead of <kind>:<name>.
KINDS = sorted(["component", "req", "control", "flow", "threat", "weakness", "damage-scenario", "threat-scenario",
                "actor", "attack-pattern", "asset", "party", "boundary", "assumption", "zone", "risk",
                "risk-response", "usecase", "standard", "attack-path", "trust-boundary", "blueprint"], key=len, reverse=True)
TOKEN = re.compile(r"(?<![\w/.:-])(" + "|".join(map(re.escape, KINDS)) + r"):([A-Za-z0-9._:-]*[A-Za-z0-9])")
def restyle(o):
    if isinstance(o, dict): return {k: restyle(v) for k, v in o.items()}
    if isinstance(o, list): return [restyle(x) for x in o]
    if isinstance(o, str):
        if o.startswith(("urn:", "http")): return o
        return TOKEN.sub(lambda m: (count("refId tokens restyled") or "") + m.group(1) + "-" + m.group(2).replace(":", "-"), o)
    return o
d = restyle(d)

def pop_props(obj, name):
    vals = [p["value"] for p in obj.get("properties", []) if p["name"] == name]
    if vals:
        obj["properties"] = [p for p in obj["properties"] if p["name"] != name]
        if not obj["properties"]: del obj["properties"]
    return vals

# 2. OWASP Top 10 catalogue items -> weakness categories (decision 25).
TAX = {"owasp-top10-web": ("OWASP Top 10", "https://owasp.org/Top10/2025/"),
       "owasp-api-top10": ("OWASP API Security Top 10", "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"),
       "owasp-llm-top10": ("OWASP Top 10 for LLM Applications", "https://genai.owasp.org/llm-top-10/"),
       "owasp-agentic-top10": ("OWASP Top 10 for Agentic Applications",
                               "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/")}
titles = {}
for key in TAX:
    with open(f"{cat_dir}/{key}.csv") as f:
        rows = [l for l in f if not l.startswith("#")]
    for r in csv.DictReader(rows): titles[(key, r["id"])] = r["title"]
threats = {t["refId"]: t for t in d["threats"]["threats"]}
for t in d["threats"]["threats"]:
    for v in pop_props(t, "lfai:catalogue-item"):
        key, item = v.split(":", 1)
        if key not in TAX:
            t.setdefault("properties", []).append({"name": "lfai:catalogue-item", "value": v}); count("catalogue items kept (unknown catalogue)"); continue
        name, url = TAX[key]
        t.setdefault("weaknesses", []).append({"name": titles[(key, item)],
            "categories": [{"taxonomy": {"name": name, "url": url}, "category": item}]})
        count("Top 10 items -> weakness categories")

# 3. NIST SP 800-30 (decision 26): source -> threat profile on sourceless scenarios; event -> scenario.event;
#    adverse impact -> custom impact category on the scenario's damage scenarios.
ds_by_ref = {x["refId"]: x for x in d["risks"]["damageScenarios"]}
profiles = {}
def slug(s): return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
for sc in d["threats"]["threatScenarios"]:
    t = threats[sc["threats"][0]]
    sources = pop_props(t, "lfai:nist-800-30:threat-source")
    events = pop_props(t, "lfai:nist-800-30:threat-event")
    impacts = pop_props(t, "lfai:nist-800-30:adverse-impact")
    if "actor" not in sc and "threatProfile" not in sc:
        assert len(sources) == 1, (sc["refId"], sources)
        ref = "tp-" + slug(sources[0].split(" ", 1)[0])
        profiles.setdefault(ref, {"refId": ref, "name": sources[0],
                                  "description": "NIST SP 800-30 threat source (Table D-2)."})
        sc["threatProfile"] = ref; count("scenarios given a NIST threat-source profile")
    elif sources:
        sc.setdefault("properties", []).extend({"name": "lfai:nist-800-30:threat-source", "value": s} for s in sources)
    if events:
        sc["event"] = sc["event"].rstrip() + " NIST SP 800-30: " + "; ".join(events) + "."; count("scenario events given NIST threat events")
    for ref in sc.get("damageScenarios", []):
        for imp in ds_by_ref[ref]["impacts"]:
            cats = imp.setdefault("categories", [])
            for a in impacts:
                if {"name": a} not in cats: cats.append({"name": a}); count("NIST adverse impacts -> damage-scenario categories")
if profiles:
    d.setdefault("profiles", {}).setdefault("threatProfiles", []).extend(profiles.values())

# 4. Control tier per link (decision 26): tier 2 controls leave threat.mitigations and become 'supports'.
tier = {c["refId"]: (pop_props(c, "lfai:control-tier") or ["1"])[0] for c in d["controls"]}
supports = {}
for t in d["threats"]["threats"]:
    keep = []
    for c in t.get("mitigations", []):
        if tier.get(c) == "2": supports.setdefault(c, []).append(t["refId"]); count("tier 2 links -> supports")
        else: keep.append(c)
    if keep: t["mitigations"] = keep
    else: t.pop("mitigations", None)
rels = d["blueprints"][0].setdefault("relationships", [])
for c, targets in supports.items():
    rels.append({"ref": c, "custom": [{"type": "supports", "targets": targets}]})

# 5. CAPEC a control mitigates -> attackPattern.mitigations when the pattern is in the model.
by_capec = {p.get("capecId"): p for p in d["threats"].get("attackPatterns", []) if "capecId" in p}
for c in d["controls"]:
    rest = []
    for v in pop_props(c, "lfai:mitigates"):
        m = re.fullmatch(r"CAPEC-(\d+)", v)
        if m and int(m.group(1)) in by_capec:
            ms = by_capec[int(m.group(1))].setdefault("mitigations", [])
            if c["refId"] not in ms: ms.append(c["refId"])
            count("CAPEC mitigations -> attackPattern.mitigations")
        else: rest.append(v)
    if rest:
        c.setdefault("properties", []).extend({"name": "lfai:mitigates", "value": v} for v in rest); count("CAPEC mitigations kept (pattern not modelled)", len(rest))

ids = re.findall(r'"refId": "([^"]+)"', json.dumps(d)); assert len(ids) == len(set(ids)), "refId collision"
json.dump(d, open(dst, "w"), indent=2, ensure_ascii=False); open(dst, "a").write("\n")
for k, v in log.items(): print(f"{v:5} {k}")
