# Security policy

Gedik is a security tool, so a flaw in it can hurt the people relying on it:
a scan that misses a vulnerable dependency, a crafted feed or manifest that
runs code, a leak of an API key or token.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through
[GitHub private vulnerability reporting](https://github.com/zencefilefendi/gedik/security/advisories/new).

Include what you found, how to reproduce it (a manifest, a feed record, a
command) and the version (`gedik --version`). You will get an answer within
a week; a fix for a confirmed issue goes into the next release, and you are
credited in the advisory and the changelog unless you prefer otherwise.

## Supported versions

Only the latest release gets fixes. Updating is the fix.

## In scope

- Code execution, file writes outside the data folder, or a crash from a
  crafted lockfile, SBOM or upstream feed record.
- API keys or tokens leaving the system keychain, or being sent anywhere but
  their own service.
- The GitHub Action or release artifacts: anything that would let someone
  substitute the binary or the scan library (both are SHA-256 checked).
- A systematic false negative in the scanner (a class of vulnerable versions
  reported as safe). A single wrong advisory range usually comes from the
  upstream data: report it as a *Scan result* issue instead.
