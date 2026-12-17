#!/usr/bin/env python3
"""Write stubdata.js for the UI preview from a real Gedik library (read-only).

    python3 tools/ui-preview/stubdata.py [DB] [OUT]

DB defaults to the macOS library path. Only aggregate stats, category counts and
a few public vulnerability cards are read: nothing personal (keys, notes,
history) is copied.
"""
import json, os, re, sqlite3, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DB = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/Library/Application Support/io.github.zencefilefendi.gedik/gedik.db")
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).with_name("stubdata.js")
c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
one = lambda q: c.execute(q).fetchone()[0]

def cards(where, n=12):
    keys = "id title vendor product published cvss severity epss epss_pct kev kev_added ransomware n_edb n_msf n_nuclei n_poc cats summary".split()
    rows = c.execute(f"""SELECT v.id, v.title, v.vendor, v.product, v.published, v.cvss, v.severity, v.epss, v.epss_pct, v.kev, v.kev_added,
        v.kev_ransomware, v.n_edb, v.n_msf, v.n_nuclei, v.n_poc, v.cats, substr(v.description, 1, 260) FROM vulns v {where} LIMIT {n}""").fetchall()
    out = []
    for r in rows:
        d = dict(zip(keys, r))
        d.update(kev=bool(d["kev"]), ransomware=bool(d["ransomware"]), cats=(d["cats"] or "").split())
        out.append(d)
    return out

stats = dict(total=one("SELECT count(*) FROM vulns"), kev=one("SELECT count(*) FROM vulns WHERE kev = 1"),
             with_exploit=one("SELECT count(*) FROM vulns WHERE n_edb + n_msf + n_nuclei + n_poc > 0"),
             msf=one("SELECT count(*) FROM vulns WHERE n_msf > 0"), nuclei=one("SELECT count(*) FROM vulns WHERE n_nuclei > 0"),
             poc=one("SELECT count(*) FROM vulns WHERE n_poc > 0"), edb=one("SELECT count(*) FROM vulns WHERE n_edb > 0"),
             critical=one("SELECT count(*) FROM vulns WHERE severity = 'CRITICAL'"), packages=one("SELECT count(*) FROM packages"),
             cwe=one("SELECT count(*) FROM cwe"), capec=one("SELECT count(*) FROM capec"),
             last_sync=one("SELECT value FROM settings WHERE key = 'last_sync'") or "", newest=one("SELECT max(published) FROM vulns")[:10],
             db_bytes=os.path.getsize(DB))
counts = {s: (n, k or 0) for s, n, k in c.execute("SELECT vc.slug, count(*), sum(v.kev) FROM vuln_cats vc JOIN vulns v ON v.id = vc.vuln_id GROUP BY vc.slug")}
tax = (ROOT / "src-tauri/src/taxonomy.rs").read_text()
cats = [dict(slug=s, name=n, group=g, tagline=tg, icon=i, hue=int(h), description="", count=counts.get(s, (0, 0))[0], kev=counts.get(s, (0, 0))[1])
        for s, n, g, tg, i, h in re.findall(r'cat!\(\s*"([^"]+)",\s*"([^"]+)",\s*"([^"]+)",\s*"([^"]+)",\s*"([^"]+)",\s*(\d+)', tax)]
lib = (ROOT / "src-tauri/src/app.rs").read_text()
titles = {k: (t, s) for k, t, s in re.findall(r'shelf\(\s*conn,\s*"([a-z]+)",\s*"([^"]+)",\s*"([^"]+)"', lib)}
shelf = lambda key, where: dict(key=key, title=titles[key][0], subtitle=titles[key][1], style="cards", filters={}, items=cards(where))
home = dict(stats=stats, ticker=cards("ORDER BY published DESC", 10), history=[], shelves=[
    shelf("kev", "WHERE kev = 1 ORDER BY kev_added DESC"),
    shelf("trending", "WHERE published > date('now', '-120 day') ORDER BY epss DESC"),
    shelf("classics", "WHERE published < date('now', '-2 year') ORDER BY heat DESC")])
data = dict(
    get_settings=dict(ui_lang="en", update_check=True, osv_all=["PyPI", "npm", "Maven", "Go", "crates.io", "NuGet", "Packagist", "RubyGems"], osv_ecosystems=["PyPI", "Maven", "Go", "crates.io"],
                      ai_provider="anthropic", ai_model="", ai_key_set=False, github_token_set=False, vt_key_set=False, cvedetails_key_set=False,
                      ai_auto=True, ai_auto_count=12, auto_sync_hours=12, data_dir="~/Library/Application Support/io.github.zencefilefendi.gedik"),
    categories=cats, stats=stats, home=home, sync_status=dict(running=False, log=[], errors=[]), library=dict(saved=[], notes=[], history=[]))
# Category page for previews of #/c/<slug>: SQL injection, with its primer
# read from playbook.rs (the stub serves the same page for any slug).
pb = (ROOT / "src-tauri/src/playbook.rs").read_text()
m = re.search(r'primer!\("sqli",\s*"((?:[^"\\]|\\.)*)",\s*"((?:[^"\\]|\\.)*)",\s*"((?:[^"\\]|\\.)*)",\s*"((?:[^"\\]|\\.)*)",\s*"((?:[^"\\]|\\.)*)"\)', pb)
un = lambda t: json.loads('"' + t + '"')
primer = dict(slug="sqli", root_cause=un(m[1]), exploitation=un(m[2]), example=un(m[3]), detection=un(m[4]), ctf_tips=un(m[5]))
sqli = next(c for c in cats if c["slug"] == "sqli")
data["category"] = dict(category=sqli, stats=dict(total=sqli["count"], kev=sqli["kev"], exploits=0, msf=0, this_year=0),
                        primer=primer, products=[], featured=home["shelves"][2]["items"][:8])
data["list"] = dict(rows=home["shelves"][0]["items"], total=len(home["shelves"][0]["items"]))

# Vulnerability page: VULN_JSON is `gedik show <id> --page-json` output, the
# same data the app's `vuln` command returns.
vuln_json = os.environ.get("VULN_JSON")
if vuln_json and os.path.exists(vuln_json) and os.path.getsize(vuln_json) > 0:
    data["vuln"] = json.load(open(vuln_json))

# Live sources of that page (the `enrich` command): ENRICH_JSON, e.g.
# {"fixfn": <gedik fix-functions <id> --json>, "errors": []}.
enrich_json = os.environ.get("ENRICH_JSON")
if enrich_json and os.path.exists(enrich_json):
    data["enrich"] = json.load(open(enrich_json))

# Optional demo project: SCAN_JSON is `gedik scan <file> --json` output.
scan_json = os.environ.get("SCAN_JSON")
if scan_json and os.path.exists(scan_json):
    sj = json.load(open(scan_json))
    stack = dict(id=1, name=os.environ.get("SCAN_NAME", "demo"), kind=sj["kind"], filename=os.path.basename(sj["file"]),
                 created=stats["last_sync"], updated=stats["last_sync"], deps=sj["report"]["summary"]["deps"])
    data["stacks"] = [dict(stack, summary=sj["report"]["summary"])]
    data["stack_report"] = dict(stack=stack, report=sj["report"], deps=[])
OUT.write_text("window.__STUB = " + json.dumps(data) + ";")
print(f"{OUT}: {stats['total']} vulns, {len(cats)} categories")
