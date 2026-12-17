#!/usr/bin/env python3
"""CycloneDX 1.5 JSON SBOM of what ships inside Gedik.

    python3 tools/sbom.py [OUT]        (default: gedik-<version>.cdx.json)

Components:
  - every Rust crate compiled into the app on any release platform (Linux
    x86_64, Windows x86_64, macOS arm64 + x86_64): `cargo metadata
    --filter-platform` per target, walked from the gedik package over normal
    and build dependencies (dev-dependencies are not shipped), with the
    crates.io SHA-256 from Cargo.lock and the declared license;
  - the JavaScript libraries vendored in src/vendor (marked, DOMPurify,
    highlight.js and its grammars), version read from their headers;
  - the bundled fonts, as files with their hash.
The dependency graph goes in `dependencies`. Output is reproducible: the
timestamp is the last commit's (or SOURCE_DATE_EPOCH) and the serial number
is derived from the version and the content. No tool beyond cargo is needed.
`gedik scan gedik-<version>.cdx.json` checks the SBOM against the library.
"""
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
TAURI = ROOT / "src-tauri"
VENDOR = ROOT / "src" / "vendor"
TARGETS = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc", "aarch64-apple-darwin", "x86_64-apple-darwin"]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def metadata(target):
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
        cwd=TAURI, check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def lock_checksums():
    sums, cur = {}, {}
    for line in (TAURI / "Cargo.lock").read_text().splitlines():
        if line == "[[package]]":
            cur = {}
        m = re.match(r'(name|version|checksum) = "(.*)"', line)
        if m:
            cur[m[1]] = m[2]
            if m[1] == "checksum":
                sums[(cur["name"], cur["version"])] = m[2]
    return sums


def crates():
    """(packages by id, edges id -> set(id), root id, platforms per id)"""
    pkgs, edges, platforms, root = {}, {}, {}, None
    for target in TARGETS:
        md = metadata(target)
        root = md["resolve"]["root"]
        nodes = {n["id"]: n for n in md["resolve"]["nodes"]}
        for p in md["packages"]:
            pkgs[p["id"]] = p
        seen, todo = set(), [root]
        while todo:
            cur = todo.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for d in nodes[cur]["deps"]:
                if any(k["kind"] in (None, "build") for k in d["dep_kinds"]):
                    edges.setdefault(cur, set()).add(d["pkg"])
                    todo.append(d["pkg"])
        for i in seen:
            platforms.setdefault(i, set()).add(target)
    return pkgs, edges, root, platforms


def license_of(expr):
    if not expr:
        return []
    # Cargo still accepts the old "MIT/Apache-2.0" spelling.
    return [{"expression": expr.replace("/", " OR ")}]


def vendored():
    out = []
    head = lambda f: f.read_text(errors="replace")[:400]
    libs = [
        ("marked", VENDOR / "marked.js", r"marked v(\d[\w.\-]*)", "MIT", "pkg:npm/marked@{v}"),
        ("dompurify", VENDOR / "purify.js", r"DOMPurify (\d[\w.\-]*)", "MPL-2.0 OR Apache-2.0", "pkg:npm/dompurify@{v}"),
        ("highlight.js", VENDOR / "hljs" / "highlight.min.js", r"Highlight\.js v?(\d[\w.\-]*)", "BSD-3-Clause", "pkg:npm/highlight.js@{v}"),
    ]
    for name, path, rx, lic, purl in libs:
        m = re.search(rx, head(path))
        if not m:
            sys.exit(f"sbom: no version in the header of {path.relative_to(ROOT)}")
        v = m[1]
        files = [path] if name != "highlight.js" else sorted((VENDOR / "hljs").glob("*.js"))
        comp = {
            "type": "library", "bom-ref": purl.format(v=v), "name": name, "version": v,
            "purl": purl.format(v=v), "licenses": [{"expression": lic}],
            "properties": [{"name": "gedik:vendored", "value": str(f.relative_to(ROOT))} for f in files],
        }
        if len(files) == 1:
            comp["hashes"] = [{"alg": "SHA-256", "content": sha256(files[0])}]
        else:
            comp["components"] = [
                {"type": "file", "bom-ref": f"file:{f.relative_to(ROOT)}", "name": f.name, "hashes": [{"alg": "SHA-256", "content": sha256(f)}]}
                for f in files
            ]
        out.append(comp)
    for f, lic in [("inter.woff2", "OFL-1.1"), ("inter-ext.woff2", "OFL-1.1"), ("jetbrains-mono.woff2", "OFL-1.1")]:
        p = VENDOR / "fonts" / f
        out.append({"type": "file", "bom-ref": f"file:{p.relative_to(ROOT)}", "name": f, "licenses": [{"license": {"id": lic}}],
                    "hashes": [{"alg": "SHA-256", "content": sha256(p)}]})
    return out


def timestamp():
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if not epoch:
        epoch = subprocess.run(["git", "log", "-1", "--format=%ct"], cwd=ROOT, capture_output=True, text=True).stdout.strip() or "0"
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    pkgs, edges, root, platforms = crates()
    sums = lock_checksums()
    me = pkgs[root]
    version = me["version"]
    ref = lambda i: f"pkg:cargo/{pkgs[i]['name']}@{pkgs[i]['version']}"
    components = []
    for i in sorted(platforms, key=lambda i: (pkgs[i]["name"], pkgs[i]["version"])):
        if i == root:
            continue
        p = pkgs[i]
        if p.get("source") != CRATES_IO:
            sys.exit(f"sbom: {p['name']} {p['version']} does not come from crates.io ({p.get('source')}); describe it first")
        c = {"type": "library", "bom-ref": ref(i), "name": p["name"], "version": p["version"], "purl": ref(i)}
        if p.get("description"):
            c["description"] = " ".join(p["description"].split())
        c["licenses"] = license_of(p.get("license"))
        if not c["licenses"]:
            del c["licenses"]
        s = sums.get((p["name"], p["version"]))
        if not s:
            sys.exit(f"sbom: no checksum in Cargo.lock for {p['name']} {p['version']}")
        c["hashes"] = [{"alg": "SHA-256", "content": s}]
        links = []
        if p.get("repository"):
            links.append({"type": "vcs", "url": p["repository"]})
        links.append({"type": "distribution", "url": f"https://crates.io/crates/{quote(p['name'])}/{p['version']}"})
        c["externalReferences"] = links
        if len(platforms[i]) < len(TARGETS):
            c["properties"] = [{"name": "gedik:platforms", "value": " ".join(sorted(platforms[i]))}]
        components.append(c)
    js = vendored()
    components.extend(js)
    me_ref = f"pkg:github/zencefilefendi/gedik@v{version}"
    deps = [{"ref": me_ref, "dependsOn": sorted({ref(d) for d in edges.get(root, ())} | {c["bom-ref"] for c in js})}]
    for i in sorted(edges, key=ref):
        if i != root:
            deps.append({"ref": ref(i), "dependsOn": sorted({ref(d) for d in edges[i]})})
    body = {"components": components, "dependencies": deps}
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"https://github.com/zencefilefendi/gedik/{version}/" + hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest())
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp(),
            "tools": {"components": [{"type": "application", "name": "gedik tools/sbom.py", "version": version}]},
            "component": {
                "type": "application", "bom-ref": me_ref, "name": "gedik", "version": version,
                "description": me.get("description", ""), "licenses": [{"license": {"id": "MIT"}}], "purl": me_ref,
                "externalReferences": [{"type": "vcs", "url": "https://github.com/zencefilefendi/gedik"}],
            },
            "properties": [{"name": "gedik:targets", "value": " ".join(TARGETS)}],
        },
        **body,
    }
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(f"gedik-{version}.cdx.json")
    out.write_text(json.dumps(bom, indent=1, ensure_ascii=False) + "\n")
    n_rust = sum(1 for c in components if c["bom-ref"].startswith("pkg:cargo/"))
    print(f"{out}: {n_rust} crates, {len(js)} vendored components, {len(deps)} dependency entries")


if __name__ == "__main__":
    main()
