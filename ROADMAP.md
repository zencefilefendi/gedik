# Gedik roadmap

This file records where it is going and why, phase by phase. Every phase ships only when
`./scripts/check.sh` passes.

## Phase 0: become Gedik ✅ (0.3.0)

- Rebrand (name, identifier, icons, README, credits; upstream MIT notice kept).
- macOS: `.icns`, `install.sh` builds `Gedik.app`, ⌘ shortcuts, universal `.dmg` in releases.
- Gate script + CI on Linux and macOS; clippy clean with `-D warnings`.
- Hardening: strict CSP (no inline script, no remote script/frame/object);
  markdown from models is rendered without images or media, so a prompt-injected
  advisory cannot exfiltrate the conversation through an image URL.

## Phase 1: secrets and trust ✅

- API keys and tokens live in the OS credential store (macOS Keychain, Windows
  Credential Manager, Secret Service), migrated once from the settings table;
  the table stays the fallback where no store is reachable.
- `source_code` fetch follows redirects only over https to the same host.
- End-to-end feed test: every parser runs on trimmed real feed files
  (`tools/make-fixtures.py`), then the indexer, and cross-links are checked.
- KEV import fails loudly when CISA changes the format instead of reporting
  success with nothing marked exploited.
- Every importer that replaces data (Exploit-DB, Metasploit, nuclei,
  PoC-in-GitHub, Vulhub, ATT&CK, EPSS) rolls back and fails loudly when it
  recognises nothing, keeping the last good data; an import that errors
  half-way no longer leaves the connection inside an open transaction.

## Phase 2: Turkish and English ✅

- `t("English")` / `N_()` in the UI, catalogue in `src/i18n/tr.json` (504
  strings), category names and taglines in `src/i18n/tr.categories.json` (all
  129). Language follows the system or is picked in Settings; dates, numbers
  and relative times use `Intl` in that language.
- AI write-ups and the assistant answer in the UI language, including the
  write-ups made in the background after a sync.
- `tools/i18n-check.mjs` (in the gate) fails on missing, unused or
  placeholder-mismatched translations and on uncovered categories;
  `tools/icons-check.mjs` fails on icons missing from the sprite.
- Since then also Turkish: all 129 category descriptions, the 53 bug-class
  primers, and the Learn guides (29 platforms, 58 tools; commands and
  inline code verified identical), remediation steps and tool hints
  (`tr.playbook.json`), and backend messages: errors, sync stages and
  progress (`tr.messages.json`, 109 patterns extracted from the Rust
  sources by the check). Errors raised inside libraries stay in English.

## Phase 3: macOS at home ✅

- ✅ Light theme; Same as the system / Dark / Light in Settings, following
  macOS appearance changes live; the native title bar follows the choice.
- ✅ Native menu bar in the UI language: About, Settings ⌘, , Sync ⌘R, Edit
  (with Find ⌘F), Go (⌘1–5, Back ⌘[, Forward ⌘], Ask ⌘J), Window.
- ✅ Homebrew cask in `zencefilefendi/homebrew-tap` since 0.5.0
  (`brew install --cask zencefilefendi/tap/gedik`); it clears the quarantine
  flag until releases are notarized, and `scripts/update-cask.sh` bumps it.

## Phase 4: from library to watchtower ✅

- OSV data fixed first (schema v4): every affected range of a package is kept
  (the old key kept one per advisory: 15,491 package/advisory pairs lost
  ranges on the real library), explicit version lists are stored, and the
  "all versions" rows that were really "unknown" dropped from 522 to 14.
- `scan.rs`: 15 manifest formats + CycloneDX/SPDX via package URLs; range
  matching with ecosystem name normalisation; the suggested fix is the
  highest fixed version among the hit ranges, and none when advisories
  disagree about a fix.
- Projects page (import by drop or picker, report, upgrade plan, filters),
  `gedik scan` with `--json` and `--fail-on` (exit 3), desktop notification
  after a sync when a project gets a new finding.
- First real run found critical advisories in Gedik's own `zip` 2.6.1 and a
  SQLite advisory via `libsqlite3-sys`; upgraded to zip 9 and rusqlite 0.44.
- Since then: Maven `pom.xml` and Gradle lockfiles; Elixir `mix.lock`, Dart
  `pubspec.lock`, Swift `Package.resolved`, Julia `Manifest.toml` and GitHub
  Actions workflows (0.12.0: the library held those advisories already);
  version order per
  ecosystem (semver pre-releases and Go pseudo-versions, PEP 440 epochs,
  pre/post/dev releases and local versions, Maven qualifiers, RubyGems
  pre-releases, OpenSSL/OpenSSH letters for NVD), measured on the real
  library with `versions::tests::real_ranges_are_ordered`.

## Phase 5: a real CLI ✅

- `gedik search | show | kev | product | scan | sync | reindex | help |
  version`, `--json` everywhere, colour only on a terminal (and never with
  `NO_COLOR`), documented exit codes (4 = unknown id). The old `--sync`,
  `--reindex` and `--versions` flags still work; unknown first words (such
  as the flags macOS passes to apps) start the GUI.
- Nickname search (log4shell, heartbleed, eternalblue, regreSSHion… 29 names)
  in the app and the CLI: NVD descriptions do not use those names.

## Phase 6: in CI and in the code ✅ (0.8.0 – 0.11.0)

- `gedik scan --sarif` (code scanning), several files or a whole directory
  in one run (`gedik scan .` finds every lockfile, manifest, SBOM and
  workflow), and a CLI-only build without WebKit (`--no-default-features`)
  for Linux runners, released as `gedik-cli-*-linux.tar.gz`.
- `gedik scan-db`: the package advisories alone (8 MB compressed), rebuilt
  daily as the `scan-db` pre-release; the repository's `action.yml` downloads
  both and scans a project in a few seconds, tested after every release.
- Vulnerable functions: OSV/Go and RustSec symbols shown with each finding
  (schema v6); for other ecosystems the likely vulnerable code is read from
  the advisory's GitHub references on demand (fix commit, pull request or
  the line it points at), cached and marked as a heuristic.
- New-version notice: the latest release is looked up once a day (off
  switch in Settings), nothing installs itself.

## Phase 7: release

- ✅ `SHA256SUMS` for every release asset (0.5.0).
- ✅ CycloneDX 1.5 SBOM with every release (`tools/sbom.py`: crates per
  release platform with crates.io hashes and licences, vendored JS and
  fonts; schema-validated in the workflow by `tools/sbom-validate.py`).
- ✅ macOS releases build on the maintainer's Mac as a self-hosted runner
  (release tags only; a hook outside the checkout refuses every other job,
  so a fork's pull request cannot reach it). `-f macos_hosted=true` falls
  back to GitHub's runners.
- ✅ Contributor setup: CONTRIBUTING, SECURITY (private vulnerability
  reporting), issue forms, Dependabot, protected `main`.
- Version 1.0: notarized macOS build and signed Windows installers, which
  need an Apple Developer ID and a code-signing certificate; with signed
  builds the notice can become an in-app updater (Tauri updater with its
  own signing key).
