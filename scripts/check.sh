#!/usr/bin/env bash
# Gedik's gate: run before every commit and in CI. Exits non-zero on any failure.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }

step "frontend: JavaScript syntax"
find src/js -name '*.js' -print0 | xargs -0 -n1 node --check

step "frontend: JSON data"
for f in src/data/*.json src-tauri/tauri.conf.json src-tauri/capabilities/*.json; do
  node -e 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))' "$f"
done

step "frontend: no leftover upstream branding"
# Attribution lines ("based on CVEDeck") are required by the MIT licence.
leftover="$(grep -rIn -i 'cvedeck\|hacker2025998' --exclude-dir=vendor --exclude-dir=gen --exclude-dir=target \
     --exclude-dir=.git --exclude=LICENSE --exclude=README.md --exclude=ROADMAP.md --exclude=Cargo.lock --exclude=check.sh \
     --exclude=tauri.conf.json . | grep -vi 'based on cvedeck' || true)"
if [ -n "$leftover" ]; then
  echo "$leftover"
  echo "upstream name found outside the attribution files" >&2; exit 1
fi

step "frontend: translations (src/i18n)"
node tools/i18n-check.mjs

step "frontend: icons present in the sprite"
node tools/icons-check.mjs

step "frontend: CSP-safe markup (no inline handlers or inline scripts)"
if grep -rnE '\son[a-z]+=["'"'"'`]|javascript:' src/js src/index.html; then
  echo "inline event handlers / javascript: URLs are blocked by the CSP; use addEventListener" >&2; exit 1
fi
if grep -nE '<script(\s[^>]*)?>' src/index.html | grep -v 'src='; then
  echo "inline <script> is blocked by the CSP; put it in a file under src/js" >&2; exit 1
fi

step "release: SBOM can be generated (tools/sbom.py)"
python3 tools/sbom.py "${TMPDIR:-/tmp}/gedik-check.cdx.json"

step "rust: clippy (warnings are errors)"
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings

step "rust: command-line build without the app (no gui feature)"
cargo clippy --manifest-path src-tauri/Cargo.toml --no-default-features --all-targets --target-dir src-tauri/target/cli -- -D warnings

step "rust: tests (debug)"
cargo test --manifest-path src-tauri/Cargo.toml

printf '\n\033[1;32mall checks passed\033[0m\n'
