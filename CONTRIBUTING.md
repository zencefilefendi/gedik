# Contributing to Gedik

Thanks for helping. Bug reports, wrong scan results, translations and code
are all welcome.

## Reporting

- **A security problem in Gedik itself**: do not open an issue. Use
  [private vulnerability reporting](https://github.com/zencefilefendi/gedik/security/advisories/new)
  (see [SECURITY.md](SECURITY.md)).
- **A wrong scan result** (a hit that should not be there, or a missing
  one): open a *Scan result* issue with the manifest line, the advisory id
  and `gedik --version`. These are the most useful reports we get.
- **Anything else**: a *Bug* or *Feature* issue.

## Building

You need Rust (stable), Node 20+ and Python 3.

```bash
# Linux only: the WebKitGTK stack
sudo apt-get install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev

cargo tauri dev                                    # the app (cargo install tauri-cli)
cargo build --manifest-path src-tauri/Cargo.toml   # app + command line: src-tauri/target/debug/gedik
cargo build --manifest-path src-tauri/Cargo.toml --no-default-features   # command line only, no GUI libraries
src-tauri/target/debug/gedik sync                  # build a library (~1.8 GB, 10-15 min)
```

The frontend is plain JavaScript modules under `src/js` (no bundler, no npm).

## Before you open a pull request

Run the gate. CI runs the same script and a pull request cannot be merged
until it passes:

```bash
./scripts/check.sh
```

It checks JavaScript syntax, JSON data, translations, icons, the
Content-Security-Policy rules (no inline handlers or scripts), the SBOM, Rust
clippy with warnings as errors, the command-line build without the app, and
the tests.

A few rules the gate enforces or that review will ask for:

- **Every user-facing string goes through `t()`** (frontend) and has a Turkish
  entry in `src/i18n/tr.json`. Backend messages shown in the UI need an entry
  in `src/i18n/tr.messages.json`. `node tools/i18n-check.mjs` lists what is
  missing. If you do not speak Turkish, leave the entry empty and say so in
  the pull request: someone will fill it in.
- **Scanner changes come with a test** in `src-tauri/src/scan.rs` (a manifest
  snippet and the expected dependencies or findings). Version comparison
  changes go in `src-tauri/src/versions.rs` tests.
- **No network calls the user did not ask for**, and nothing sent anywhere
  except the sources listed in the README. Gedik is an offline tool.
- **UI changes**: attach a screenshot. `tools/ui-preview/shoot.sh <dir>`
  renders the app in headless Chrome from your local library.

Keep pull requests to one change, with a message that says what changed and
why. By contributing you agree that your work is released under the
[MIT licence](LICENSE).

## Code of conduct

Be kind and assume good faith. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
