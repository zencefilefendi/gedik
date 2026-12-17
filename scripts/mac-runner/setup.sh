#!/bin/bash
# Set up (or refresh) the self-hosted macOS runner that builds Gedik's
# release .dmg, on the maintainer's Apple Silicon Mac.
#   scripts/mac-runner/setup.sh [runner dir, default ~/actions-runner/gedik]
# Needs: gh logged in with admin rights on the repository, Xcode command line
# tools. The runner must already be unpacked in the directory (from
# github.com/actions/runner releases, osx-arm64, checksum verified).
#
# What it does:
# - registers the runner for zencefilefendi/gedik with the label
#   gedik-release (release.yml asks for it);
# - keeps its Rust toolchain and cargo-installed tools inside the runner
#   directory (CARGO_HOME / RUSTUP_HOME), away from the Mac's own Rust;
# - installs the job-started guard (job-started.sh) that refuses anything
#   but release builds;
# - gives it a fixed PATH (Homebrew + system);
# - installs it as a launchd agent (runs while the user is logged in).
set -euo pipefail
D="${1:-$HOME/actions-runner/gedik}"
REPO="zencefilefendi/gedik"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$D"
[ -x ./config.sh ] || { echo "no runner in $D" >&2; exit 1; }

install -m 755 "$HERE/job-started.sh" "$D/job-started.sh"
mkdir -p "$D/_tools/cargo" "$D/_tools/rustup"
cat > .env <<ENV
ACTIONS_RUNNER_HOOK_JOB_STARTED=$D/job-started.sh
CARGO_HOME=$D/_tools/cargo
RUSTUP_HOME=$D/_tools/rustup
CI=true
ENV
# CI=true makes the Tauri bundler skip the Finder AppleScript of the .dmg,
# which a background service cannot run (AppleEvent timeout -1712).
# A fixed PATH (config.sh would record the PATH of whatever shell ran it,
# temporary directories included): Homebrew, then the system.
printf '%s' "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" > .path.fixed

if [ ! -f .runner ]; then
  token=$(gh api -X POST "repos/$REPO/actions/runners/registration-token" -q .token)
  ./config.sh --unattended --url "https://github.com/$REPO" --token "$token" \
    --name gedik-mac \
    --labels gedik-release --work _work --replace
fi
cp .path.fixed .path
./svc.sh status >/dev/null 2>&1 && ./svc.sh stop >/dev/null 2>&1 || true
./svc.sh install >/dev/null 2>&1 || true
./svc.sh start
./svc.sh status | tail -2
