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
- Still open: the same "recognised nothing" guard for the other feeds.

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
- Still English: category descriptions and bug-class primers (taxonomy,
  playbook), the Learn guides (`learn.json`), and backend error messages.

## Phase 3: macOS at home (mostly done)

- ✅ Light theme; Same as the system / Dark / Light in Settings, following
  macOS appearance changes live; the native title bar follows the choice.
- ✅ Native menu bar in the UI language: About, Settings ⌘, , Sync ⌘R, Edit
  (with Find ⌘F), Go (⌘1–5, Back ⌘[, Forward ⌘], Ask ⌘J), Window.
- Homebrew cask in `zencefilefendi/homebrew-tap`: waits for the first signed
  release (phase 6), since a cask points at a published `.dmg`.

## Phase 4: from library to watchtower

The upstream app answers "what is this CVE?". Gedik should also answer "does it
hit me?".

- **Stack**: import what you run (package-lock.json, Cargo.lock, go.sum,
  requirements.txt/poetry.lock, Gemfile.lock, composer.lock, CycloneDX/SPDX
  SBOMs, or a product+version list) into named stacks.
- Match each stack against OSV ranges and NVD CPE ranges already in the
  database; show what is affected, what is exploited (KEV, EPSS), and the fixed
  version.
- After each sync, a native notification for new KEV entries or critical CVEs
  that hit a stack.
- `gedik scan <lockfile>` in the terminal, with JSON output and a non-zero exit
  code for CI use.

## Phase 5: a real CLI

- `gedik search <query>`, `gedik show <CVE>`, `gedik kev --since 7d`,
  `gedik product <vendor> <product> [version]`, all with `--json`.
- Replaces the ad-hoc `--versions` / `--reindex` flags (kept as aliases).

## Phase 6: release

- Version 1.0, signed release artifacts with checksums; notarized macOS build
  when an Apple Developer ID is available.
