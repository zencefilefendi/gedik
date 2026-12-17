#!/usr/bin/env bash
# Render the real frontend (src/) in headless Chrome with a stubbed Tauri
# backend fed from your library, and save screenshots.
#   tools/ui-preview/shoot.sh [OUT_DIR]      (default: assets/screenshots)
# Writes <view>.png for home, browse and settings, plus home-tr.png.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/assets/screenshots}"
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"; kill $SRV 2>/dev/null || true' EXIT
cp -R "$ROOT/src/." "$WORK/"
# Demo project: Gedik's own Cargo.lock as it was before the zip / rusqlite
# upgrades (public, and it has real findings).
BIN="$ROOT/src-tauri/target/debug/gedik"
if [ -x "$BIN" ]; then
  # (or your own: SCAN_JSON=<gedik scan … --json output> SCAN_NAME=… shoot.sh)
  if [ -z "${SCAN_JSON:-}" ]; then
    git -C "$ROOT" show 1ffbc10:src-tauri/Cargo.lock > "$WORK/Cargo.lock"
    "$BIN" scan "$WORK/Cargo.lock" --json > "$WORK/scan.json" || true
    export SCAN_JSON="$WORK/scan.json" SCAN_NAME="gedik 0.3.0"
  fi
  # VULN_ID=<id> (and ENRICH_JSON=<live sources>) to render another page
  "$BIN" show "${VULN_ID:=CVE-2021-44228}" --page-json > "$WORK/vuln.json" 2>/dev/null || true
  export VULN_JSON="$WORK/vuln.json"
fi
python3 "$ROOT/tools/ui-preview/stubdata.py" "${GEDIK_DB:-$HOME/Library/Application Support/io.github.zencefilefendi.gedik/gedik.db}" "$WORK/stubdata.js"
cp "$ROOT/tools/ui-preview/stub.js" "$WORK/stub.js"
sed -i.bak 's#<head>#<head><script src="stubdata.js"></script><script src="stub.js"></script>#' "$WORK/index.html"
PORT=$((20000 + RANDOM % 20000))
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$WORK" >/dev/null 2>&1 & SRV=$!
sleep 1
mkdir -p "$OUT"
shot() { "$CHROME" --headless=new --disable-gpu --hide-scrollbars --window-size=${WIN:-1440,900} --virtual-time-budget=5000 --screenshot="$OUT/$2.png" "http://127.0.0.1:$PORT/index.html?theme=${3:-dark}#/$1" 2>/dev/null; }
for v in home browse settings; do shot "$v" "$v"; done
shot home home-light light; shot settings settings-light light
shot stacks projects; shot stacks/1 project; shot stacks/1 project-light light
WIN=1440,1700 shot stacks/1 project-full
shot "v/$VULN_ID" vuln; WIN=1440,1400 shot "v/$VULN_ID?tab=patch" vuln-patch
sed -i.bak 's/"ui_lang": "en"/"ui_lang": "tr"/' "$WORK/stubdata.js"; shot home home-tr; shot c/sqli category-tr; shot learn/t/nmap tool-tr; shot learn/p/tryhackme platform-tr
WIN=1440,1500 shot "v/$VULN_ID" vuln-tr; WIN=1440,1400 shot "v/$VULN_ID?tab=patch" vuln-patch-tr; shot "v/$VULN_ID?tab=tools" vuln-tools-tr
ls -1 "$OUT"
