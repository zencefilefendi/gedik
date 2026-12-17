# Gedik roadmap

Gedik began as a fork of CVEDeck 0.2.0 (tag `upstream-baseline`). This file
records where it is going and why, phase by phase. Every phase ships only when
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

## Phase 3: macOS at home (mostly done)

- ✅ Light theme; Same as the system / Dark / Light in Settings, following
  macOS appearance changes live; the native title bar follows the choice.
- ✅ Native menu bar in the UI language: About, Settings ⌘, , Sync ⌘R, Edit
  (with Find ⌘F), Go (⌘1–5, Back ⌘[, Forward ⌘], Ask ⌘J), Window.
- Homebrew cask in `zencefilefendi/homebrew-tap`: waits for the first signed
  release (phase 6), since a cask points at a published `.dmg`.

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
- Since then: Maven `pom.xml` and Gradle lockfiles; version order per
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

## Phase 6: release

- ✅ `SHA256SUMS` for every release asset (0.5.0).
- ✅ CycloneDX 1.5 SBOM with every release (`tools/sbom.py`: crates per
  release platform with crates.io hashes and licences, vendored JS and
  fonts; schema-validated in the workflow by `tools/sbom-validate.py`).
- Version 1.0; notarized macOS build when an Apple Developer ID is
  available.
