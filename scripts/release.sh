#!/usr/bin/env bash
# Cut a release:  scripts/release.sh 0.6.0
# 1. requires a clean main and a "## 0.6.0 — …" section in CHANGELOG.md
# 2. bumps the version (Cargo.toml, tauri.conf.json, Cargo.lock), runs the gate
# 3. commits "Release 0.6.0", tags v0.6.0, pushes both
# 4. creates the GitHub release with that CHANGELOG section as notes
# CI (release.yml) then builds and uploads the installers to that release.
# Step 4 is done here, with your gh login, because GitHub refuses release
# creation to the workflow token on this repo ("Resource not accessible by
# integration") while it still allows uploading assets.
# Afterwards: scripts/update-cask.sh 0.6.0 --push once the .dmg is attached.
set -euo pipefail
V="${1:?usage: release.sh <version, e.g. 0.6.0>}"
cd "$(dirname "$0")/.."

[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || { echo "not on main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "working tree not clean" >&2; exit 1; }
git fetch -q origin && [ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "main differs from origin/main" >&2; exit 1; }
! git rev-parse -q --verify "refs/tags/v$V" >/dev/null || { echo "tag v$V exists" >&2; exit 1; }

NOTES="$(mktemp)"; trap 'rm -f "$NOTES"' EXIT
awk -v h="## $V " 'index($0, "## ") == 1 { p = (index($0, h) == 1); next } p' CHANGELOG.md > "$NOTES"
[ -s "$NOTES" ] || { echo "CHANGELOG.md has no '## $V ' section" >&2; exit 1; }
cat >> "$NOTES" <<'TXT'

### Install
- macOS (Apple Silicon + Intel): `*_universal.dmg`, or `brew install --cask zencefilefendi/tap/gedik`.
- Windows: `*_x64-setup.exe` or `*.msi`
- Debian / Ubuntu: `*.deb` · Fedora: `*.rpm` · any distro: `*.AppImage` · Arch: `./install.sh`
- Verify downloads: `shasum -a 256 -c SHA256SUMS --ignore-missing`
TXT

python3 - "$V" <<'PY'
import json, re, sys
v = sys.argv[1]
p = "src-tauri/Cargo.toml"; s = open(p).read()
s, n = re.subn(r'(?m)^version = "[^"]+"', f'version = "{v}"', s, count=1)
assert n == 1, "no version line in Cargo.toml"
open(p, "w").write(s)
p = "src-tauri/tauri.conf.json"; c = json.load(open(p)); c["version"] = v
open(p, "w").write(json.dumps(c, indent=2, ensure_ascii=False) + "\n")
PY
(cd src-tauri && cargo build -q)   # refreshes Cargo.lock
LOG="$(mktemp)"
if ! ./scripts/check.sh > "$LOG" 2>&1; then tail -30 "$LOG"; echo "gate failed; nothing committed" >&2; exit 1; fi

git add src-tauri/Cargo.toml src-tauri/Cargo.lock src-tauri/tauri.conf.json
git commit -q -m "Release $V"
git tag -a "v$V" -m "Gedik $V"
git push -q origin main "v$V"
gh release create "v$V" --title "Gedik v$V" --notes-file "$NOTES" --verify-tag
echo "released v$V: CI is building the installers; then run scripts/update-cask.sh $V --push"
