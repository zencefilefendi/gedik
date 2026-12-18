<div align="center">

<img src="assets/icon-256.png" width="120" alt="Gedik" />

# Gedik

**Every public vulnerability, every exploit, every patch, in one offline desktop library built for CTF players and pentesters.**

![platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-0b0d10?style=flat-square)
![tauri](https://img.shields.io/badge/built%20with-Tauri%202%20%2B%20Rust-f2a477?style=flat-square)
![license](https://img.shields.io/badge/license-MIT-e0606a?style=flat-square)

</div>

---

*Gedik* is Turkish for a breach in a wall: the gap an attacker walks through.

<p align="center"><img src="assets/screenshots/home.png" alt="Gedik home" width="100%"></p>

<table>
<tr><td><img src="assets/screenshots/browse.png" alt="All categories"></td><td><img src="assets/screenshots/home-tr.png" alt="Gedik in Turkish"></td></tr>
<tr><td align="center"><sub>129 categories: CTF domains, bug classes, languages</sub></td><td align="center"><sub>English and Turkish interface</sub></td></tr>
<tr><td><img src="assets/screenshots/project.png" alt="Project report"></td><td><img src="assets/screenshots/home-light.png" alt="Light theme"></td></tr>
<tr><td align="center"><sub>Projects: which dependencies are hit, and the upgrade that fixes them</sub></td><td align="center"><sub>Light theme, or follow the system</sub></td></tr>
<tr><td><img src="assets/screenshots/vuln.png" alt="A vulnerability page"></td><td><img src="assets/screenshots/settings.png" alt="Settings"></td></tr>
<tr><td align="center"><sub>Every vulnerability: exploits, patch, tools, labs, timeline</sub></td><td align="center"><sub>Sources, ecosystems and the library, offline</sub></td></tr>
</table>

Gedik downloads the world's public vulnerability intelligence into a local SQLite database (~1.8 GB, 430 000+ vulnerabilities since 1999), cross-links it, and lets you browse it like a music app. Shelves of new and trending bugs scroll on the home page. Each category has its own page. Each vulnerability has a full page covering what it is, how it is exploited, how it is patched, the tools to test it and a lab to practise on. A built-in Claude assistant answers questions by querying that library.

> **For education, CTFs and authorized testing only.**

## What is inside

| | |
|---|---|
| **Vulnerabilities** | Full NIST NVD history (CVSS, CWE, CPE version ranges, references), OSV / GitHub Advisory Database (17 ecosystems: PyPI, npm, Go, crates.io, Maven, Packagist, RubyGems, NuGet…) |
| **Exploited in the wild** | CISA KEV (dates, required action, ransomware use), FIRST EPSS exploit probability + 30-day history |
| **Exploits** | Exploit-DB (source viewer with syntax highlighting, screenshots), Metasploit modules (exact `msfconsole` commands), nuclei templates (scan commands), GitHub PoCs (nomi-sec index + live search) |
| **Practice** | Vulhub docker-compose labs per CVE (`docker compose up -d` + write-up reader), labs per category from TryHackMe, Hack The Box, PortSwigger, Root-Me, pwn.college… |
| **Explanation** | MITRE CWE (root cause, consequences, detection, mitigations, code examples), CAPEC attack patterns, MITRE ATT&CK techniques (Enterprise/Mobile/ICS, CTID KEV mappings, detection and mitigations), 50+ bug-class primers |
| **Patch** | Fixed versions per package, vendor advisories and patch commits, CNA solutions and workarounds (cve.org), upgrade commands |
| **Products & versions** | Pick a product (PHP, Python, MySQL, PostgreSQL, OpenSSL, Apache, nginx, Linux kernel, Windows…) and a version: every vulnerability affecting it, computed from NVD CPE ranges |
| **AI write-ups** | Optional (Anthropic, OpenAI or Gemini key): a full write-up per vulnerability, generated automatically after each sync for new KEV and fresh critical/exploited CVEs. It only uses the data Gedik has collected and is labelled as AI-generated |
| **Optional keys** | VirusTotal Intelligence (files tagged with a CVE), CVE Details API, GitHub token (higher live-search limits) |

**129 categories.** They cover CTF domains (pwn, web, crypto, reverse, forensics, stego, OSINT, misc, blockchain, malware, firmware, hardware/IoT, radio/SDR, side channels, automotive, game hacking, space, mobile, telecom, cloud, containers, Active Directory, Linux/Windows/macOS privesc, ICS/SCADA, AI/ML, DevSecOps…). They also cover 45 bug classes (RCE, SQLi, NoSQLi, XSS, SSRF, SSTI, deserialization, JWT/OAuth, request smuggling, cache poisoning, UAF, type confusion, format string…) and 43 languages.

**Learn.** Guides for each training platform: how to connect, how a box is approached, and tips. Guides for each tool: install, essential commands, and how to chain or automate it.

## Install

**Prebuilt installers** for each version (macOS universal `.dmg`, Windows `.exe`/`.msi`, Debian/Ubuntu/Kali `.deb`, Fedora `.rpm`, any distro `.AppImage`) are on the [Releases](https://github.com/zencefilefendi/gedik/releases) page. The macOS build is not notarized yet: on first launch right-click the app and choose **Open** (the Homebrew cask, `brew install --cask zencefilefendi/tap/gedik`, handles this for you). Every release has a `SHA256SUMS` file: `shasum -a 256 -c SHA256SUMS --ignore-missing` checks what you downloaded. It also has `gedik-<version>.cdx.json`, a CycloneDX 1.5 SBOM listing every Rust crate (with its crates.io SHA-256 and licence) and every bundled JavaScript library and font in the app; `gedik scan gedik-<version>.cdx.json` checks Gedik itself against your library.

**From source**

| System | Command |
|---|---|
| macOS 11+ (Apple Silicon or Intel) | `./install.sh` |
| Arch, Manjaro, EndeavourOS | `./install.sh` |
| Ubuntu, Debian, Kali, Mint, Pop!_OS | `./install.sh` |
| Fedora | `./install.sh` |
| Windows 10 / 11 | `powershell -ExecutionPolicy Bypass -File install.ps1` |

```bash
git clone https://github.com/zencefilefendi/gedik && cd gedik
./install.sh            # installs missing packages + Rust if needed, builds, adds the app/menu entry
./install.sh --yes      # same, without questions
./install.sh --uninstall
```

On macOS, `install.sh` needs the Xcode Command Line Tools. It installs Rust and the Tauri CLI if they are missing, builds `Gedik.app` into `~/Applications` (`/Applications` with `--system`) and links the `gedik` command into `~/.local/bin`.

On Windows, `install.ps1` installs Rust and the Visual Studio C++ Build Tools with winget if they are missing. It then builds the app and adds a Start menu entry. Use `install.ps1 -Release` to install the latest prebuilt release instead.

On first launch Gedik downloads everything: roughly 1 GB of feeds and 20–40 minutes, depending on your connection. Later syncs are incremental (HTTP caching, seconds to minutes) and run automatically every 12 hours by default.

```bash
gedik search log4j --kev              # full-text search, filters: --exploit --msf --rce --severity --category --year
gedik show CVE-2021-44228             # one vulnerability: scores, KEV, exploits, fixed versions, references
gedik kev --since 7d                  # what CISA added to KEV this week
gedik product apache log4j 2.14.1     # every vulnerability affecting one version
gedik scan Cargo.lock --fail-on high  # check a lockfile or SBOM (exit 3 on a hit)
gedik sync [--full]                   # headless sync (cron/systemd friendly)
gedik help                            # everything else; add --json for machine-readable output
```

## Does it hit me? (Projects)

Drop a lockfile or SBOM on **Projects** and every dependency is matched, offline, against the OSV / GitHub advisory ranges in your library: what is affected, how badly (KEV, severity, EPSS, public exploits), and an upgrade plan with the version that clears every fixable finding. After each sync Gedik checks your projects again and sends a notification when something new hits them.

Supported: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `Cargo.lock`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `go.mod`, `go.sum`, `Gemfile.lock`, `composer.lock`, NuGet `packages.lock.json`, Java `gradle.lockfile` and `pom.xml` (explicit and `${property}` versions; inherited ones need an SBOM), Elixir `mix.lock`, Dart / Flutter `pubspec.lock`, Swift `Package.resolved`, Julia `Manifest.toml`, GitHub Actions workflows and `action.yml` (actions pinned to a full version, `@v4.1.2`, or to a commit with the version in a comment, `@<sha> # v4.1.2`; a moving tag like `@v4` follows the latest release and is not checked), and CycloneDX / SPDX JSON SBOMs (any ecosystem with a package URL).

The same check runs in a terminal or CI:

```bash
gedik scan package-lock.json                  # table of findings
gedik scan .                                  # every lockfile, manifest and SBOM under a directory
gedik scan Cargo.lock --json                  # machine-readable report
gedik scan go.sum --sarif > gedik.sarif        # SARIF 2.1.0 for GitHub code scanning
gedik scan-db scan.db                          # the 8 MB (xz) slice of the library a scan needs, for CI
gedik fix-functions CVE-2023-30861            # the code the fix changed (asks GitHub; an estimate)
gedik scan Cargo.lock --library scan.db        # scan with it (or GEDIK_LIBRARY=scan.db)
gedik scan sbom.cdx.json --fail-on high       # exit 3 on critical/high or anything exploited
```

`--fail-on` takes `kev`, `critical`, `high` or `any`. Advisories that name a package without any version data are listed separately and never counted as hits. `--sarif` writes one rule per vulnerability and one result per affected dependency, pointing at the manifest line that names it, with GitHub's `security-severity` from the CVSS score; upload it with `github/codeql-action/upload-sarif`.

**Accepting a finding.** A finding you have looked at and decided does not apply goes in `.gedikignore` (in the directory you run from or scan, or `--ignore-file <path>`), with a reason and, best, an end date:

```text
# id               [package]   [until=YYYY-MM-DD]   # reason
CVE-2023-1234      lodash      until=2027-03-01     # only used by the test suite
GHSA-abcd-efgh-ijkl                                 # the server never parses untrusted YAML
```

The id can be the CVE or any advisory id of the finding; without a package the rule covers every package it hits. Accepted findings are still listed, with the reason, but leave the counts, the upgrade plan and `--fail-on`; in SARIF they are suppressed (status *accepted*, with the reason as justification), so code scanning shows them as dismissed instead of losing them. After its `until` date a rule stops applying and Gedik says so, and a rule that matches nothing is reported too, so the file does not rot. A malformed line is an error, not a silent skip.

### In GitHub Actions

The action downloads the command-line build (no GUI libraries) and the scan library, rebuilt every day from all sources by [`scan-db.yml`](.github/workflows/scan-db.yml) and published on the [`scan-db`](https://github.com/zencefilefendi/gedik/releases/tag/scan-db) pre-release (both checked against their SHA-256), scans, writes SARIF and a summary table, and can fail the job:

```yaml
permissions:
  contents: read
  security-events: write   # for the SARIF upload
steps:
  - uses: actions/checkout@v5
  - id: gedik
    uses: zencefilefendi/gedik@v0.13.0
    with:
      fail-on: high          # optional: kev, critical, high or any
      # files: defaults to "." (every lockfile and SBOM in the repository);
      # or list files, globs and directories, one per line
      # ignore-file: defaults to .gedikignore when the repository has one
  - uses: github/codeql-action/upload-sarif@v4
    if: always()
    with:
      sarif_file: ${{ steps.gedik.outputs.sarif }}
      category: gedik
```

Outputs: `sarif`, `vulnerabilities`, `library-date`. Linux runners (x86_64 and arm64).

## Languages

The interface is in English and Turkish. It follows the system language; pick one in Settings → Language. AI write-ups and the assistant answer in the same language. Vulnerability data itself (descriptions, advisories) comes from the sources in English.

## Ask Gedik (Claude)

Press `⌘J` (`Ctrl+J` on Linux and Windows), or click **Ask** / **Ask about it** on a vulnerability. Paste an Anthropic API key in Settings → AI (the default model is `claude-opus-5-5`). The assistant answers by searching the library and reading full entries and per-version product data. It cites the CVE ids it used, and those ids are clickable. With a key set, Gedik also writes a reference write-up automatically after each sync for new KEV entries and fresh critical or exploited CVEs.

## Keyboard

`/` or `⌘K`/`Ctrl+K` search · `⌘J`/`Ctrl+J` assistant · `Alt+←/→` back/forward · `Enter` on a CVE id opens it.

## Privacy

Everything is stored locally: `~/Library/Application Support/io.github.zencefilefendi.gedik/` on macOS, `~/.local/share/io.github.zencefilefendi.gedik/` on Linux, `%APPDATA%\\io.github.zencefilefendi.gedik\\` on Windows. Only public feeds are downloaded. Once a day the app asks GitHub for the latest Gedik release (no token, nothing about you or your library is sent) and shows a button when a newer one exists; turn it off under Settings → About. Nothing is installed automatically. API keys and tokens are kept in the system credential store (macOS Keychain, Windows Credential Manager, Secret Service on Linux) and are sent only to their own service. Keys saved by older versions are moved there on first start; where no credential store is available (or with `GEDIK_NO_KEYCHAIN=1`) they stay in the local database. On Linux the app follows the desktop theme in `~/.config/themes/current.json`.

## Data sources and licences

NIST NVD (public domain) · CISA KEV (public domain) · FIRST EPSS · Exploit-DB (GPLv2) · Rapid7 Metasploit (BSD) · ProjectDiscovery nuclei-templates (MIT) · nomi-sec PoC-in-GitHub · OSV.dev / GitHub Advisory Database (CC-BY 4.0) · MITRE CWE, CAPEC, ATT&CK (© MITRE, used under their terms of use) · CTID Mappings Explorer (Apache-2.0) · Vulhub (MIT) · cve.org CVE Services. Icons: Lucide (ISC), Simple Icons (CC0). Fonts: Inter, JetBrains Mono (OFL).

## Contributing

Wrong scan results, bugs, translations and code are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) for building and the checks a pull request has to pass. Found a security problem in Gedik itself? Report it privately, as described in [SECURITY.md](SECURITY.md).

## Licence

MIT licensed: see [LICENSE](LICENSE).
