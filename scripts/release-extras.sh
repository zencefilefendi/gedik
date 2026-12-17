#!/usr/bin/env bash
# Add the SBOM and SHA256SUMS to a published release by hand, when the
# workflow's sbom / checksums jobs did not run (or to backfill an old tag).
#   scripts/release-extras.sh 0.8.0
# Builds the SBOM from the tagged sources with today's tools/sbom.py,
# validates it (needs python with jsonschema>=4.18 and referencing: set
# PYTHON=…/venv/bin/python), downloads every asset, and uploads the SBOM plus
# a fresh SHA256SUMS covering all of them.
set -euo pipefail
V="${1:?usage: release-extras.sh <version, e.g. 0.8.0>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3}"
REPO="zencefilefendi/gedik"
WORK="$(mktemp -d)"
trap 'git -C "$ROOT" worktree remove --force "$WORK/src" 2>/dev/null || true; rm -rf "$WORK"' EXIT

git -C "$ROOT" worktree add -q "$WORK/src" "v$V"
cp "$ROOT/tools/sbom.py" "$WORK/src/tools/sbom.py"
(cd "$WORK/src" && python3 tools/sbom.py "$WORK/gedik-$V.cdx.json")
"$PY" -I "$ROOT/tools/sbom-validate.py" "$WORK/gedik-$V.cdx.json"

mkdir "$WORK/dist"
gh release download "v$V" -R "$REPO" -D "$WORK/dist"
rm -f "$WORK/dist/SHA256SUMS"
cp "$WORK/gedik-$V.cdx.json" "$WORK/dist/"
(cd "$WORK/dist" && if command -v sha256sum >/dev/null; then sha256sum -- *; else shasum -a 256 -- *; fi) > "$WORK/SHA256SUMS"
cat "$WORK/SHA256SUMS"
gh release upload "v$V" "$WORK/gedik-$V.cdx.json" "$WORK/SHA256SUMS" -R "$REPO" --clobber
echo "v$V: SBOM and SHA256SUMS uploaded"
