# Changelog

## Unreleased

- **`.gedikignore`: accept a finding with a reason and an end date.**
  `gedik scan` and the Action read it from the working directory and the
  directories scanned (or `--ignore-file`); a rule is `id [package]
  [until=YYYY-MM-DD] # reason`, by CVE or any advisory id. Accepted
  findings stay in the output with their reason but leave the counts, the
  upgrade plan and `--fail-on`; SARIF marks them suppressed (*accepted*,
  reason as justification). Expired rules stop applying and are reported,
  so are rules that match nothing; a malformed line is an error. The
  Action gains an `ignore-file` input and an *Accepted* column.

## 0.12.0 — 2026-12-18

- **Five more ecosystems in Projects and `gedik scan`**: Elixir `mix.lock`,
  Dart / Flutter `pubspec.lock`, Swift `Package.resolved` (formats 1-3),
  Julia `Manifest.toml`, and GitHub Actions workflows and `action.yml`. The
  library already held these advisories; now a project can be matched
  against them. An action counts when pinned to a full version (`@v4.1.2`)
  or to a commit with its version in a comment (`@<sha> # v4.1.2`, as
  Dependabot writes it); `gedik scan <dir>` also searches
  `.github/workflows`.
- **New-version notice**: once a day the app asks GitHub for the latest
  release and, when a newer one exists, shows it in the top bar; the dialog
  opens the release page, or gives `brew upgrade --cask gedik` when Gedik
  came from Homebrew. Nothing is downloaded or installed by itself; no
  token or library data is sent. Off switch and *Check now* under
  Settings → About.
- Dependencies: roxmltree 0.21, directories 6 (same data folder), the
  minor/patch crate group and GitHub Actions bumps from Dependabot.
- The macOS build runs on a self-hosted Mac without the Finder step that
  only an interactive session can do (it failed the first 0.11.0 build).

## 0.11.0 — 2026-12-18

- **Likely vulnerable code for every ecosystem**: where an advisory names
  no functions (PyPI, npm, most GitHub advisories), Gedik reads its GitHub
  references when the vulnerability page is opened: the function around a
  line the advisory points at (only at a commit or a release tag; a line on
  a branch has moved since), or the functions its fix commit or pull
  request changed in Python / JavaScript / TypeScript sources (tests,
  benchmarks and scripts skipped). Shown on the *Patch & fix* tab, under
  the package in Projects once looked up ("Changed in the fix"), and from
  the command line: `gedik fix-functions <ID>` (asks GitHub; uses the token
  from Settings or `GITHUB_TOKEN`). Always marked as an estimate. On ten
  well-known Python and npm vulnerabilities it named the vulnerable function
  in nine (requests `rebuild_proxies`, Flask `save_session`, lodash
  `template`, semver `Range.parseRange`, tough-cookie `putCookie` …).
- **`gedik scan <directory>`** finds every lockfile, manifest and SBOM under
  it (`gedik scan .`): dependency, build and hidden directories (`vendor`,
  `node_modules`, `target`, `.git` …) are skipped, symlinks are not
  followed, and in one directory the precise file wins (`go.mod` over
  `go.sum`, a Python lockfile over `requirements*.txt`). A file found this
  way that does not parse is skipped with a warning. On a folder of real
  projects: 90 manifests, 20 080 dependencies, 2 s.
- GitHub Action: `files` is optional and defaults to `.`, the whole
  checkout; directories can be listed too.
- Releases: the macOS build runs on the maintainer's Mac (a self-hosted
  runner, `scripts/mac-runner`) instead of GitHub's hosted macOS runners,
  which often never started. A guard on the Mac accepts only `release.yml`
  at a `v*` tag, so pull requests can never run code there;
  `gh workflow run release.yml --ref vX -f macos_hosted=true` falls back to
  a hosted runner.

## 0.10.0 — 2026-12-17

- Numbers follow the interface language everywhere: in Turkish decimals use
  a comma and percentages lead with the sign (`%12,5`, `1,9 B`, download
  progress `12,3 / 220,5 MB`); English shows `12.5%`, `1.9K`. CVSS scores
  stay `9.8`.
- **Vulnerable functions**: when an advisory names the code that is
  vulnerable (Go's `imports`/`symbols`, RustSec's `affects.functions`),
  findings now say so: "Vulnerable code: http2.Server.ServeConn, …" under
  the package in Projects, an `in …` line in `gedik scan`, `symbols` in
  JSON and SARIF, and in the SARIF message. If your code never reaches
  those functions the finding may not apply to you. Library schema v6: the
  first sync after updating re-reads the Go and crates.io advisories
  (about 1,900 Go and 470 Rust ranges carry this today).
- `go.mod`: `replace` directives are applied as Go applies them. A module
  replaced by another module@version is checked at the version that is
  actually built (a `replace` to a patched release no longer reports the
  vulnerabilities it fixes); one replaced by a local directory is left out;
  `old v1 => …` applies only to that version. `require` and `replace`
  blocks and single lines are both read.
- Fixed false hits on dependencies that are not releases: a Composer branch
  (`dev-main`, `7.4.x-dev`) was compared as a version and told to "upgrade"
  to an old release; so were npm git, file, link and workspace sources. They
  are now skipped like other unversioned dependencies. npm aliases
  (`"x": "npm:lodash@4.17.20"`) are checked as the real package.
- GitHub Action: a `sarif:` path in a directory that does not exist yet
  (`out/gedik.sarif`) failed the scan; the directory is now created.

## 0.9.0 — 2026-12-17

- **SARIF output**: `gedik scan <file> --sarif` writes SARIF 2.1.0 for GitHub
  code scanning and other CI dashboards: a rule per vulnerability with its
  `security-severity`, a result per affected dependency on the manifest line
  that names it, a stable fingerprint, the fixed version in the message.
  Maintenance notices and advisories without version data come as notes.
- `gedik scan` takes several manifests at once (`gedik scan */go.sum
  package-lock.json`); `--sarif` puts them in one run, `--json` gives an
  array (one file still gives the same object as before), `--fail-on` trips
  on any of them. Reports now say when the library was last synced.
- **GitHub Action** (`uses: zencefilefendi/gedik@v0.9.0`): downloads the
  command-line build and a scan library rebuilt daily from every source
  (both SHA-256 checked), scans the given files (globs allowed), writes
  SARIF and a summary table with the upgrade plan, and can fail the job.
  Releases now include `gedik-cli-<version>-{x86_64,aarch64}-linux.tar.gz`.
- **A command-line build without the app**: `cargo build
  --no-default-features` makes a `gedik` with search, show, scan, sync and
  the rest but no window and no GUI libraries (no WebKit/GTK on Linux), for
  CI runners and servers. CI builds and runs it on a bare Ubuntu runner.
- **Scan library**: `gedik scan-db out.db` writes the part of the library a
  scan needs (every package range and a card per vulnerability they name):
  54 MB, 8 MB with xz, instead of 1.8 GB. `gedik scan --library out.db` (or
  `GEDIK_LIBRARY=out.db` for every reading command) uses it; on five real
  projects it gives exactly the same report as the full library.
- Fixed: a command piped into `head` (or any reader that stops early)
  panicked with "failed printing to stdout: Broken pipe"; it now just stops.

## 0.8.0 — 2026-12-17

- **SBOM with every release**: `gedik-<version>.cdx.json` (CycloneDX 1.5)
  lists the 445 Rust crates built into the app on any platform, with their
  crates.io SHA-256, licence and dependency graph, plus the bundled
  JavaScript libraries and fonts. It is generated without third-party tools
  (`tools/sbom.py`, reproducible byte for byte), validated against the
  official schema, and covered by `SHA256SUMS`.
- Dropped the `chrono` dependency (flagged unmaintained, RUSTSEC-2026-0543)
  for `time`, which the app already contained through Tauri. The remaining
  advisories on Gedik's own dependencies are "unmaintained" notices for
  `zvariant` / `zbus_names`, pulled in by the keyring and notification
  crates on Linux until they move to zbus 6.
- **Maintenance notices apart from vulnerabilities**: RustSec advisories that
  only say a crate is unmaintained (or a notice) are no longer counted as
  vulnerabilities in Projects and `gedik scan`; they are listed in their own
  section, never fail `--fail-on`, and never trigger a notification.
  "Unsound" advisories still count, with a tag. The library re-reads the
  crates.io advisories once to learn which are which (schema 5).
- The upgrade plan is computed with the same per-ecosystem version order as
  the scan (it used an older copy of the rules in the interface).
- **Backend messages in Turkish**: sync stages and progress lines, download
  and retry notes, sync warnings and error messages (AI providers, Projects,
  feeds) follow the interface language. `tools/i18n-check.mjs` extracts every
  such message from the Rust sources, so a new one cannot ship untranslated.

## 0.7.0 — 2026-12-17

- **Java projects**: Projects and `gedik scan` read `gradle.lockfile` and
  `pom.xml` (properties, parent and dependencyManagement versions resolved;
  BOM imports skipped; XML with a DTD refused).
- **Fixes and tools in Turkish**: every remediation step, upgrade instruction
  and tool explanation on a vulnerability page follows the interface language.
- An upgrade step no longer suggests installing a version written as "> X"
  when only the last affected release is known; it says "a release after X".
- A vulnerability link can open a tab directly (`#/v/CVE-…?tab=patch`).
- **Version order per ecosystem**: Projects and `gedik scan` now compare
  versions the way each ecosystem does. PyPI post-releases count
  (`beaker 1.6.5` is affected by a fix in `1.6.5.post1`; it was missed
  before), Go pseudo-versions and other semver pre-releases sort before
  their release, `+incompatible` and other build metadata are ignored,
  Maven `.Final` / `.RELEASE` equal the plain version, and `1.0` equals
  `1.0.0` everywhere. Product pages understand OpenSSL-style letters
  (`1.1.1k` comes after `1.1.1`) and OpenSSH `p1`. Checked against the real
  library: ranges whose start sorted after their end fell from 1,125 to 331,
  the rest being errors in the data itself.

## 0.6.0 — 2026-12-17

- **Türkçe, baştan sona**: all 129 category descriptions, the 53 bug-class
  explanations (root cause, exploitation, detection, CTF angle) and the whole
  Learn section (29 platforms, 58 tool guides) are now in Turkish when the
  interface is. Commands and code stay exactly as they are.
- **Safer syncs**: only one sync runs at a time (the app and `gedik sync` no
  longer write over each other), and an interrupted sync keeps the previous
  categories instead of leaving most vulnerabilities uncategorised.
- The app logs why it starts an automatic sync on launch.

## 0.5.0 — 2026-12-16

- **A real command line**: `gedik search`, `show`, `kev --since 7d`,
  `product <vendor> <product> [version]`, `scan`, `sync`, `reindex`, `help`,
  `--version`; `--json` everywhere, colour only on a terminal (`NO_COLOR`
  respected), documented exit codes. Old `--sync` / `--versions` flags still
  work; a mistyped command now says so instead of opening the app.
- **Search by nickname**: log4shell, heartbleed, eternalblue, regreSSHion,
  Dirty Pipe and 24 more find their CVEs, in the app and the CLI.
- **Feeds keep the last good data**: if a source changes its format, the
  import now fails with a clear warning instead of wiping that source
  (Metasploit, nuclei, Exploit-DB, Vulhub, PoCs, ATT&CK, EPSS), and an
  interrupted import no longer leaves the database stuck in a transaction.
- Homebrew: `brew install --cask zencefilefendi/tap/gedik` now opens normally.

## 0.4.0 — 2026-12-16

**Does it hit me?** Gedik now checks your own projects.

- **Projects**: drop a lockfile or SBOM and see which dependencies are
  affected, how badly (KEV, severity, EPSS, public exploits) and the upgrade
  that fixes them. Supported: npm (package-lock, yarn, pnpm, bun), Cargo,
  Python (requirements, poetry, uv, Pipfile), Go (go.mod, go.sum), Ruby,
  PHP, NuGet, and CycloneDX / SPDX SBOMs.
- `gedik scan <file> [--json] [--fail-on kev|critical|high|any]` for terminals
  and CI (exit 3 when the threshold is hit).
- A desktop notification after a sync when a project gets a new finding.
- Package advisory data is complete: every affected range is kept (before,
  all but one range per advisory was dropped), so matches and fixed versions
  are right for multi-branch packages. The first sync after updating
  re-reads the OSV feeds once.
- Security: zip 9 and rusqlite 0.44 (found by scanning Gedik itself).

## 0.3.0 — 2026-12-16

First Gedik release.

- macOS support: universal `.dmg`, `Gedik.app` via `install.sh`, native menu
  bar, ⌘ shortcuts, light theme that follows the system.
- English and Turkish interface; AI write-ups and the assistant answer in
  the interface language.
- API keys in the system keychain instead of the database.
- Strict content security policy; model output rendered without images.
- CISA KEV falls back to CISA's GitHub copy when cisa.gov refuses.
