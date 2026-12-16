#!/usr/bin/env bash
# Write Casks/gedik.rb in zencefilefendi/homebrew-tap for a published release.
#   scripts/update-cask.sh 0.4.0 [--push]
# Downloads the release's universal .dmg, checks it is a universal Gedik.app of
# that version, computes its SHA-256, writes the cask and runs `brew style`.
# With --push it commits and pushes the tap.
set -euo pipefail
VERSION="${1:?usage: update-cask.sh <version> [--push]}"
PUSH="${2:-}"
REPO=zencefilefendi/gedik
TAP=zencefilefendi/homebrew-tap
WORK="$(mktemp -d)"; trap 'hdiutil detach -quiet "$WORK/mnt" 2>/dev/null || true; rm -rf "$WORK"' EXIT

DMG="Gedik_${VERSION}_universal.dmg"
gh release download "v$VERSION" -R "$REPO" -p "$DMG" -D "$WORK"
SHA="$(shasum -a 256 "$WORK/$DMG" | cut -d' ' -f1)"

# Sanity: the dmg holds a universal Gedik.app of this version.
hdiutil attach -quiet -nobrowse -readonly -mountpoint "$WORK/mnt" "$WORK/$DMG"
APP="$WORK/mnt/Gedik.app"
got="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")"
[ "$got" = "$VERSION" ] || { echo "dmg holds version $got, expected $VERSION" >&2; exit 1; }
lipo -info "$APP/Contents/MacOS/gedik" | grep -q "x86_64 arm64" || { echo "not a universal binary" >&2; exit 1; }
hdiutil detach -quiet "$WORK/mnt"

gh repo clone "$TAP" "$WORK/tap" -- -q
mkdir -p "$WORK/tap/Casks"
cat > "$WORK/tap/Casks/gedik.rb" <<CASK
cask "gedik" do
  version "$VERSION"
  sha256 "$SHA"

  url "https://github.com/$REPO/releases/download/v#{version}/Gedik_#{version}_universal.dmg"
  name "Gedik"
  desc "Offline library of public vulnerabilities, exploits and patches"
  homepage "https://github.com/$REPO"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :big_sur"

  app "Gedik.app"
  binary "#{appdir}/Gedik.app/Contents/MacOS/gedik"

  zap trash: [
    "~/Library/Application Support/io.github.zencefilefendi.gedik",
    "~/Library/Caches/io.github.zencefilefendi.gedik",
    "~/Library/WebKit/io.github.zencefilefendi.gedik",
  ]

  # Gedik is ad-hoc signed, not notarized: macOS kills a quarantined copy
  # without a word (the gedik command exits 137). Clear the quarantine flag
  # of this download in the staged copy, before it is moved into place.
  preflight_steps do
    run "/usr/bin/xattr",
        args:  ["-dr", "com.apple.quarantine", "Gedik.app"],
        chdir: "."
  end

  caveats <<~EOS
    Gedik is not notarized by Apple yet; this cask clears the quarantine flag
    on install so it opens normally. Source and builds:
      https://github.com/$REPO
  EOS
end
CASK
brew style --fix "$WORK/tap/Casks/gedik.rb" >/dev/null || true
brew style "$WORK/tap/Casks/gedik.rb"
echo "cask: $VERSION $SHA"

if [ "$PUSH" = "--push" ]; then
  cd "$WORK/tap"
  if ! grep -q "gedik" README.md; then
    printf '\n## Gedik\n\n```sh\nbrew install --cask zencefilefendi/tap/gedik\n```\n\nThe cask is written from the release .dmg by `scripts/update-cask.sh` in [zencefilefendi/gedik](https://github.com/zencefilefendi/gedik).\n' >> README.md
  fi
  git add Casks/gedik.rb README.md
  git commit -q -m "gedik $VERSION" || true
  git push -q
  echo "pushed $TAP"
else
  cp "$WORK/tap/Casks/gedik.rb" ./gedik.rb.preview
  echo "preview written to ./gedik.rb.preview (use --push to publish)"
fi
