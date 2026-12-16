#!/usr/bin/env python3
"""Cut the feed test fixtures out of a real sync cache.

    python3 tools/make-fixtures.py [CACHE_DIR]

CACHE_DIR defaults to the app's cache (macOS path). Every fixture keeps the
exact file name the cache uses, so the tests feed them to the real parsers
through Ctx::fetch unchanged. Only records about a few well-known CVEs (and
the catalog entries they point to) are kept, so the files stay small.
Re-run after a feed changes format, then commit the result.
"""
import csv, gzip, io, json, os, re, sys, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "src-tauri" / "tests" / "fixtures" / "feeds"
CACHE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / "Library/Application Support/io.github.zencefilefendi.gedik/cache"

IDS = ["CVE-2021-44228", "CVE-2014-0160", "CVE-2017-5638"]
ID_RE = re.compile("|".join(map(re.escape, IDS)))
csv.field_size_limit(1 << 30)


def src(name):
    p = CACHE / name
    if not p.exists():
        sys.exit(f"missing in cache: {name} (run a full sync first)")
    return p


def write(name, data):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_bytes(data if isinstance(data, bytes) else data.encode())
    print(f"{len(data) if isinstance(data, bytes) else len(data.encode()):>8}  {name}")


# NVD: the three CVEs, from their yearly files, served as the "modified" feed.
nvd_items, cwe_used = [], set()
for year in sorted({i.split("-")[1] for i in IDS}):
    with gzip.open(src(f"nvd.nist.gov_feeds_json_cve_2.0_nvdcve-2.0-{year}.json.gz")) as f:
        doc = json.load(f)
    for v in doc["vulnerabilities"]:
        if v["cve"]["id"] in IDS:
            nvd_items.append(v)
            for w in v["cve"].get("weaknesses", []):
                for d in w.get("description", []):
                    cwe_used.add(d["value"])
assert len(nvd_items) == len(IDS), "an NVD record is missing"
env = {k: doc[k] for k in ("format", "version", "timestamp")}
env.update(resultsPerPage=len(nvd_items), startIndex=0, totalResults=len(nvd_items), vulnerabilities=nvd_items)
buf = io.BytesIO()
with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as g:
    g.write(json.dumps(env, indent=1).encode())
write("nvd.nist.gov_feeds_json_cve_2.0_nvdcve-2.0-modified.json.gz", buf.getvalue())

# CISA KEV (GitHub mirror name: what the sync uses when cisa.gov refuses).
kev = json.loads(src("raw.githubusercontent.com_cisagov_kev-data_main_known_exploited_vulnerabilities.json").read_text())
kev["vulnerabilities"] = [v for v in kev["vulnerabilities"] if v["cveID"] in IDS]
kev["count"] = len(kev["vulnerabilities"])
write("www.cisa.gov_sites_default_files_feeds_known_exploited_vulnerabilities.json", json.dumps(kev, indent=1))

# EPSS
with gzip.open(src("epss.empiricalsecurity.com_epss_scores-current.csv.gz"), "rt") as f:
    lines = f.read().splitlines()
keep = [l for l in lines if l.startswith("#") or l.startswith("cve,") or l.split(",")[0] in IDS]
buf = io.BytesIO()
with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as g:
    g.write(("\n".join(keep) + "\n").encode())
write("epss.empiricalsecurity.com_epss_scores-current.csv.gz", buf.getvalue())

# Exploit-DB
name = "gitlab.com_exploit-database_exploitdb_-_raw_main_files_exploits.csv"
with open(src(name), newline="", encoding="utf-8") as f:
    rows = list(csv.reader(f))
out = io.StringIO()
w = csv.writer(out, lineterminator="\n")
w.writerow(rows[0])
for r in rows[1:]:
    if ID_RE.search(",".join(r)):
        w.writerow(r)
write(name, out.getvalue())

# Metasploit
name = "raw.githubusercontent.com_rapid7_metasploit-framework_master_db_modules_metadata_base.json"
msf = json.loads(src(name).read_text())
write(name, json.dumps({k: m for k, m in msf.items() if ID_RE.search(json.dumps(m.get("references", [])))}, indent=1))

# nuclei (JSON lines)
name = "raw.githubusercontent.com_projectdiscovery_nuclei-templates_main_cves.json"
write(name, "".join(l for l in src(name).read_text().splitlines(True) if json.loads(l).get("ID", "").upper() in IDS))

# PoC-in-GitHub README: the "### CVE-…" sections for our ids, at most 3 repos each.
name = "raw.githubusercontent.com_nomi-sec_PoC-in-GitHub_master_README.md"
out, cur, repos = ["# PoC in GitHub (fixture)\n"], None, 0
for l in src(name).read_text().splitlines(True):
    if l.startswith("### "):
        cur = l.split()[1].upper() if l.split()[1:] else None
        repos = 0
        if cur in IDS:
            out.append("\n" + l)
        continue
    if cur in IDS and (not l.startswith("- [") or repos < 3):
        repos += l.startswith("- [")
        out.append(l)
write(name, "".join(out))

# Vulhub tree: lab directories whose name holds one of our ids, and their READMEs.
name = "api.github.com_repos_vulhub_vulhub_git_trees_master_recursive_1"
tree = json.loads(src(name).read_text())
labs = {t["path"] for t in tree["tree"] if t["type"] == "tree" and t["path"].count("/") == 1 and ID_RE.search(t["path"])}
tree["tree"] = [t for t in tree["tree"] if t["path"] in labs or t["path"] in {f"{p}/README.md" for p in labs}]
tree["truncated"] = False
write(name, json.dumps(tree, indent=1))

# MITRE CWE: the weaknesses NVD points at; CAPEC: patterns related to them.
def cut_zip(name, keep_row, limit=None):
    with zipfile.ZipFile(src(name)) as z:
        inner = z.namelist()[0]
        text = z.read(inner).decode("utf-8")
    rows = list(csv.reader(io.StringIO(text)))
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(rows[0])
    kept = [r for r in rows[1:] if keep_row(r)][:limit]
    w.writerows(kept)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo(inner, (1980, 1, 1, 0, 0, 0)), out.getvalue())
    write(name, buf.getvalue())
    return kept

cwe_nums = {c.split("-")[1] for c in cwe_used if c.startswith("CWE-")}
cut_zip("cwe.mitre.org_data_csv_1000.csv.zip", lambda r: r[0] in cwe_nums)
# CAPEC column 17 is "Related Weaknesses", e.g. "::20::74::".
cut_zip("capec.mitre.org_data_csv_1000.csv.zip", lambda r: len(r) > 17 and any(f"::{n}::" in r[17] for n in cwe_nums), limit=5)

# ATT&CK enterprise: T1190 (exploit public-facing application), its mitigations
# and the relationships between them; plus CTID KEV mappings for our ids.
name = "raw.githubusercontent.com_mitre-attack_attack-stix-data_master_enterprise-attack_enterprise-attack.json"
stix = json.loads(src(name).read_text())
tech = [o for o in stix["objects"] if o["type"] == "attack-pattern" and any(e.get("external_id") in ("T1190", "T1203") for e in o.get("external_references", []))]
tids = {o["id"] for o in tech}
rels = [o for o in stix["objects"] if o["type"] == "relationship" and o.get("relationship_type") == "mitigates" and o.get("target_ref") in tids]
mids = {r["source_ref"] for r in rels}
coas = [o for o in stix["objects"] if o["type"] == "course-of-action" and o["id"] in mids]
stix["objects"] = tech + coas + rels
write(name, json.dumps(stix, indent=1))

name = "raw.githubusercontent.com_center-for-threat-informed-defense_mappings-explorer_main_mappings_kev_attack-16.1_kev-07.28.2025_enterprise_kev-07.28.2025_attack-16.1-enterprise.json"
maps = json.loads(src(name).read_text())
maps["mapping_objects"] = [m for m in maps["mapping_objects"] if m.get("capability_id") in IDS]
write(name, json.dumps(maps, indent=1))

# OSV Maven: the advisories that alias our ids.
name = "osv-vulnerabilities.storage.googleapis.com_Maven_all.zip"
buf = io.BytesIO()
with zipfile.ZipFile(src(name)) as z, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as out:
    for n in z.namelist():
        data = z.read(n)
        if ID_RE.search(json.dumps(json.loads(data).get("aliases", []))):
            out.writestr(zipfile.ZipInfo(n, (1980, 1, 1, 0, 0, 0)), data)
write(name, buf.getvalue())
