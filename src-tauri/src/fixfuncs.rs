//! "Changed in the fix": the functions a vulnerability's fix commit touched,
//! for ecosystems whose advisories do not name the vulnerable code (PyPI,
//! npm). Go and RustSec records list it themselves (packages.symbols); this
//! is the fallback, fetched with the other live sources when a vulnerability
//! page is opened, cached, and always shown as an estimate: a fix commit can
//! also refactor or touch unrelated code.
//!
//! Three kinds of GitHub reference are read (at most 3 in all, in the
//! advisory's order):
//!   .../blob/<rev>/<path>#L<n>   the advisory points at a line: the function
//!                                around it (the strongest hint)
//!   .../commit/<sha>             the fix commit's changed functions
//!   .../pull/<n>                 the fix pull request's changed functions
//! For commits and pull requests: the file list and patches from the REST
//! API, then each changed Python / JavaScript / TypeScript source file (tests
//! skipped, at most 8) as of the fix, and for every changed line the function
//! around it, found by indentation and definition patterns.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const MAX_COMMITS: usize = 3;
const MAX_FILES: usize = 8;
const MAX_FILE_BYTES: usize = 1 << 20;
const MAX_FUNCS: usize = 40;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Lang {
    Python,
    Js,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Ref {
    Commit { owner: String, repo: String, sha: String },
    Pull { owner: String, repo: String, number: u64 },
    Line { owner: String, repo: String, rev: String, path: String, line: usize },
}

impl Ref {
    fn repo(&self) -> (&str, &str) {
        match self {
            Ref::Commit { owner, repo, .. } | Ref::Pull { owner, repo, .. } | Ref::Line { owner, repo, .. } => (owner, repo),
        }
    }
}

/// "v1.2.3", "1.2", "release-2.0.1"-like: a tag that names a release.
fn is_version_tag(rev: &str) -> bool {
    let r = rev.trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == '-' || c == '_');
    r.contains('.') && r.chars().next().is_some_and(|c| c.is_ascii_digit()) && r.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// GitHub commits, pull requests and line links among the reference URLs, in
/// order, without duplicates, at most MAX_COMMITS.
pub fn github_refs(urls: &[String]) -> Vec<Ref> {
    let mut out: Vec<Ref> = Vec::new();
    for u in urls {
        let Some(rest) = u.strip_prefix("https://github.com/") else { continue };
        let rest = rest.replace("%23", "#");
        let (path_part, frag) = rest.split_once('#').unwrap_or((rest.as_str(), ""));
        let path_part = path_part.split('?').next().unwrap_or("");
        let parts: Vec<&str> = path_part.split('/').filter(|p| !p.is_empty()).collect();
        let hex = |s: &str| s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit());
        let (o, r) = match parts.as_slice() {
            [o, r, ..] => (o.to_string(), r.to_string()),
            _ => continue,
        };
        let new = match parts.as_slice() {
            [_, _, "commit", sha, ..] | [_, _, "pull", _, "commits", sha, ..] => {
                let sha = sha.trim_end_matches(".patch").trim_end_matches(".diff");
                if !hex(sha) {
                    continue;
                }
                Ref::Commit { owner: o, repo: r, sha: sha.to_lowercase() }
            }
            [_, _, "pull", n, ..] => match n.parse() {
                Ok(number) => Ref::Pull { owner: o, repo: r, number },
                Err(_) => continue,
            },
            // only a fixed revision: a commit or a version tag. On a branch
            // ("main") the line has moved since the advisory was written.
            [_, _, "blob", rev, file @ ..] if !file.is_empty() && (hex(rev) || is_version_tag(rev)) => {
                let Some(line) = frag.strip_prefix('L').and_then(|l| l.split('-').next()).and_then(|l| l.parse().ok()) else { continue };
                let path = file.join("/");
                if source_lang(&path).is_none() {
                    continue;
                }
                Ref::Line { owner: o, repo: r, rev: rev.to_string(), path, line }
            }
            _ => continue,
        };
        let dup = out.iter().any(|k| match (k, &new) {
            (Ref::Commit { owner: a, repo: b, sha: x }, Ref::Commit { owner: c, repo: d, sha: y }) => a.eq_ignore_ascii_case(c) && b.eq_ignore_ascii_case(d) && (x.starts_with(y.as_str()) || y.starts_with(x.as_str())),
            _ => *k == new,
        });
        if !dup {
            out.push(new);
        }
        if out.len() == MAX_COMMITS {
            break;
        }
    }
    out
}

/// The language of a source file worth reading; None for tests, docs,
/// generated or minified files and other languages.
pub fn source_lang(path: &str) -> Option<Lang> {
    let p = path.to_lowercase();
    let file = p.rsplit('/').next().unwrap_or(&p);
    let dirs: Vec<&str> = p.split('/').collect();
    let testy = dirs[..dirs.len() - 1].iter().any(|d| matches!(*d, "test" | "tests" | "__tests__" | "spec" | "specs" | "testing" | "e2e" | "fixtures" | "docs" | "examples" | "bench" | "benchmark" | "benchmarks" | "scripts" | "node_modules" | "dist" | "vendor"))
        || file.split('.').next().is_some_and(|stem| matches!(stem, "test" | "tests" | "spec"))
        || file.contains(".bench.")
        || file.starts_with("test_")
        || file.ends_with("_test.py")
        || file == "conftest.py"
        || file.contains(".test.")
        || file.contains(".spec.")
        || file.ends_with(".min.js")
        || file.ends_with(".d.ts");
    if testy {
        return None;
    }
    match file.rsplit('.').next()? {
        "py" => Some(Lang::Python),
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => Some(Lang::Js),
        _ => None,
    }
}

/// Line numbers (1-based, in the new file) a unified-diff patch touches: added
/// lines, and for removed lines the line that now stands where they were.
pub fn changed_lines(patch: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut new = 0usize;
    let mut in_hunk = false;
    for l in patch.lines() {
        if let Some(h) = l.strip_prefix("@@ ") {
            // @@ -a,b +c,d @@
            new = h
                .split_whitespace()
                .find_map(|t| t.strip_prefix('+'))
                .and_then(|t| t.split(',').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            in_hunk = new > 0;
            continue;
        }
        if !in_hunk {
            continue;
        }
        match l.as_bytes().first() {
            Some(b'+') => {
                out.push(new);
                new += 1;
            }
            Some(b'-') => out.push(new.max(1)),
            Some(b'\\') => {}
            _ => new += 1,
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

const JS_NOT_NAMES: &[&str] = &["if", "for", "while", "switch", "catch", "return", "function", "with", "else", "do", "try", "new", "typeof", "await", "super", "import", "export"];

/// The name a definition line introduces, if it is one.
fn def_name(lang: Lang, line: &str) -> Option<(String, bool)> {
    let t = line.trim_start();
    let ident = |s: &str| -> Option<String> {
        let n: String = s.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect();
        (!n.is_empty() && !n.chars().next().is_some_and(|c| c.is_ascii_digit())).then_some(n)
    };
    match lang {
        Lang::Python => {
            let t2 = t.strip_prefix("async ").unwrap_or(t);
            if let Some(r) = t2.strip_prefix("def ") {
                return ident(r).map(|n| (n, false));
            }
            t.strip_prefix("class ").and_then(ident).map(|n| (n, true))
        }
        Lang::Js => {
            let mut s = t;
            for kw in ["export ", "default ", "declare ", "abstract "] {
                s = s.strip_prefix(kw).unwrap_or(s);
            }
            if let Some(r) = s.strip_prefix("class ") {
                return ident(r).map(|n| (n, true));
            }
            let s2 = s.strip_prefix("async ").unwrap_or(s);
            if let Some(r) = s2.strip_prefix("function") {
                let r = r.trim_start_matches('*').trim_start();
                return ident(r).map(|n| (n, false));
            }
            // const name = function / async (...) => / (...) => / x => ; also exports.name = / name: function
            for kw in ["const ", "let ", "var "] {
                if let Some(r) = s.strip_prefix(kw) {
                    let n = ident(r)?;
                    let after = r[n.len()..].trim_start();
                    let after = after.strip_prefix('=').map(str::trim_start)?;
                    let a = after.strip_prefix("async ").unwrap_or(after).trim_start();
                    return (a.starts_with("function") || a.contains("=>")).then_some((n, false));
                }
            }
            if let Some(r) = s.strip_prefix("exports.").or_else(|| s.strip_prefix("module.exports.")) {
                let n = ident(r)?;
                let after = r[n.len()..].trim_start();
                return after.starts_with('=').then_some((n, false));
            }
            // method:  [static] [async] [get|set] name(args) {   or   name: function / name: (...) =>
            let mut m = s;
            for kw in ["public ", "private ", "protected ", "static ", "readonly ", "override ", "async ", "get ", "set ", "*"] {
                m = m.strip_prefix(kw).unwrap_or(m);
            }
            let n = ident(m)?;
            if JS_NOT_NAMES.contains(&n.as_str()) {
                return None;
            }
            let after = m[n.len()..].trim_start();
            let after = after.strip_prefix('?').unwrap_or(after);
            // a definition `name(args) {`, not a call taking a callback
            // (`foo(function () {`, `app.get('/', (req) => {`)
            if after.starts_with('(') && line.trim_end().ends_with('{') && !after.contains("function") && !after.contains("=>") {
                return Some((n, false));
            }
            if let Some(v) = after.strip_prefix(':') {
                let v = v.trim_start();
                let v = v.strip_prefix("async ").unwrap_or(v).trim_start();
                if v.starts_with("function") || (v.starts_with('(') && v.contains("=>")) {
                    return Some((n, false));
                }
            }
            None
        }
    }
}

/// The function (with its class: "Class.method") around line `line`
/// (1-based) of `src`, or None at module level.
pub fn enclosing(lang: Lang, src: &str, line: usize) -> Option<String> {
    let lines: Vec<&str> = src.lines().collect();
    if line == 0 || line > lines.len() {
        return None;
    }
    // the indentation the changed code sits at: the line itself, or the next
    // non-blank one when it is blank (a removed block leaves a blank spot)
    let mut i = line - 1;
    while i < lines.len() && lines[i].trim().is_empty() {
        i += 1;
    }
    if i == lines.len() {
        return None;
    }
    let mut cur = indent(lines[i]);
    let mut func: Option<String> = None;
    // the changed line may be the definition itself
    if let Some((n, false)) = def_name(lang, lines[i]) {
        func = Some(n);
    }
    let mut classes: Vec<String> = Vec::new();
    for j in (0..i).rev() {
        let l = lines[j];
        let t = l.trim_start();
        let comment = match lang {
            Lang::Python => t.starts_with('#'),
            Lang::Js => t.starts_with("//") || t.starts_with("/*") || t.starts_with('*'),
        };
        // a line closing brackets (the end of a multi-line signature or
        // call, a closing brace) never opens the block we are in
        let closer = t.starts_with([')', ']', '}']);
        if t.is_empty() || comment || closer {
            continue;
        }
        let ind = indent(l);
        if ind >= cur {
            continue;
        }
        if let Some((n, is_class)) = def_name(lang, l) {
            if is_class {
                classes.push(n);
            } else if func.is_none() && classes.is_empty() {
                func = Some(n);
            }
            cur = ind;
        } else {
            // a block around the change (if / for / a call with a callback):
            // the definition we want is further out than it
            cur = ind;
        }
        if ind == 0 {
            break;
        }
    }
    classes.reverse();
    match func {
        Some(f) if classes.is_empty() => Some(f),
        Some(f) => Some(format!("{}.{f}", classes.join("."))),
        // a change in a class body (an attribute, a constant): the class
        None if !classes.is_empty() => Some(classes.join(".")),
        None => None,
    }
}

/// Functions around the changed lines of one file, in order of appearance.
pub fn functions_in(lang: Lang, src: &str, changed: &[usize]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for &l in changed {
        if let Some(f) = enclosing(lang, src, l) {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

async fn get_json(c: &reqwest::Client, url: &str, token: &str) -> Result<Value> {
    let mut r = c.get(url).header("Accept", "application/vnd.github+json");
    if !token.is_empty() {
        r = r.bearer_auth(token);
    }
    let resp = r.send().await?;
    let st = resp.status();
    if st.as_u16() == 403 || st.as_u16() == 429 {
        return Err(anyhow!("GitHub rate limit reached (add a GitHub token in Settings for more)"));
    }
    if !st.is_success() {
        return Err(anyhow!("HTTP {st}"));
    }
    Ok(resp.json().await?)
}

async fn get_text(c: &reqwest::Client, url: &str) -> Result<String> {
    let resp = c.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow!("HTTP {}", resp.status()));
    }
    let b = resp.bytes().await?;
    if b.len() > MAX_FILE_BYTES {
        return Err(anyhow!("file too large"));
    }
    Ok(String::from_utf8_lossy(&b).into_owned())
}

fn raw_url(owner: &str, repo: &str, rev: &str, path: &str) -> String {
    format!("https://raw.githubusercontent.com/{owner}/{repo}/{rev}/{}", path.split('/').map(urlenc).collect::<Vec<_>>().join("/"))
}

/// Functions around the changed lines of each source file in a GitHub
/// `files` list (commit or pull request), read at `rev`.
async fn changed_files(c: &reqwest::Client, owner: &str, repo: &str, rev: &str, files: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    for f in files.iter().filter(|f| f["status"] != "removed") {
        let (Some(path), Some(patch)) = (f["filename"].as_str(), f["patch"].as_str()) else { continue };
        let Some(lang) = source_lang(path) else { continue };
        if out.len() == MAX_FILES {
            break;
        }
        let Ok(src) = get_text(c, &raw_url(owner, repo, rev, path)).await else { continue };
        out.push(json!({ "path": path, "functions": functions_in(lang, &src, &changed_lines(patch)) }));
    }
    out
}

/// Analyse the GitHub references among `urls`. Returns
/// `{ commits: [{ kind, url, files: [{ path, functions }] }], functions: ["path: name", …] }`
/// (kind: "line" when the advisory points at a line, "commit" or "pull" for
/// the fix), or Null when there is no GitHub reference to look at.
pub async fn fetch(c: &reqwest::Client, urls: &[String], token: &str) -> Result<Value> {
    let refs = github_refs(urls);
    if refs.is_empty() {
        return Ok(Value::Null);
    }
    let mut commits = Vec::new();
    let mut last_err = None;
    for r in refs {
        let (owner, repo) = r.repo();
        let api = format!("https://api.github.com/repos/{owner}/{repo}");
        let got: Result<Value> = async {
            Ok(match &r {
                Ref::Line { rev, path, line, .. } => {
                    let src = get_text(c, &raw_url(owner, repo, rev, path)).await?;
                    let lang = source_lang(path).ok_or_else(|| anyhow!("not a source file"))?;
                    let funcs: Vec<String> = enclosing(lang, &src, *line).into_iter().collect();
                    json!({ "kind": "line", "url": format!("https://github.com/{owner}/{repo}/blob/{rev}/{path}#L{line}"), "files": [{ "path": path, "functions": funcs }] })
                }
                Ref::Commit { sha, .. } => {
                    let commit = get_json(c, &format!("{api}/commits/{sha}"), token).await?;
                    let full = commit["sha"].as_str().unwrap_or(sha).to_string();
                    let files = changed_files(c, owner, repo, &full, commit["files"].as_array().map(Vec::as_slice).unwrap_or(&[])).await;
                    json!({ "kind": "commit", "url": format!("https://github.com/{owner}/{repo}/commit/{full}"), "files": files })
                }
                Ref::Pull { number, .. } => {
                    let pr = get_json(c, &format!("{api}/pulls/{number}"), token).await?;
                    let head = pr["head"]["sha"].as_str().ok_or_else(|| anyhow!("pull request without a head commit"))?.to_string();
                    let list = get_json(c, &format!("{api}/pulls/{number}/files?per_page=100"), token).await?;
                    let files = changed_files(c, owner, repo, &head, list.as_array().map(Vec::as_slice).unwrap_or(&[])).await;
                    json!({ "kind": "pull", "url": format!("https://github.com/{owner}/{repo}/pull/{number}"), "files": files })
                }
            })
        }
        .await;
        match got {
            Ok(v) => commits.push(v),
            Err(e) => last_err = Some(e),
        }
    }
    if commits.is_empty() {
        return Err(last_err.unwrap_or_else(|| anyhow!("no reference could be read")));
    }
    // the advisory's own line links first, then the fixes
    commits.sort_by_key(|c| c["kind"] != "line");
    let mut all: Vec<String> = Vec::new();
    for c in &commits {
        for f in c["files"].as_array().into_iter().flatten() {
            for name in f["functions"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
                let k = format!("{}: {name}", f["path"].as_str().unwrap_or(""));
                if all.len() < MAX_FUNCS && !all.contains(&k) {
                    all.push(k);
                }
            }
        }
    }
    Ok(json!({ "commits": commits, "functions": all }))
}

fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_github_refs() {
        let urls: Vec<String> = [
            "https://github.com/pallets/flask/commit/70f906c51ce49c485f1d355703e9cc3386b1cc2b",
            "https://github.com/pallets/flask/commit/70f906c5",
            "https://github.com/a/b/releases/tag/2.3.2",
            "https://github.com/a/b/commit/not-a-sha",
            "https://example.com/a/b/commit/abcdef1",
            "https://github.com/lodash/lodash/blob/ddfd9b11a0126db2302cb70ec9973b66baec0975/lodash.js%23L14851",
            "https://github.com/lodash/lodash/blob/npm/README.md#L3",
            "https://github.com/lodash/lodash/pull/5065",
            "https://github.com/x/y/commit/1111111",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let got = github_refs(&urls);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], Ref::Commit { owner: "pallets".into(), repo: "flask".into(), sha: "70f906c51ce49c485f1d355703e9cc3386b1cc2b".into() });
        assert_eq!(got[1], Ref::Line { owner: "lodash".into(), repo: "lodash".into(), rev: "ddfd9b11a0126db2302cb70ec9973b66baec0975".into(), path: "lodash.js".into(), line: 14851 });
        assert_eq!(got[2], Ref::Pull { owner: "lodash".into(), repo: "lodash".into(), number: 5065 });
        // a line on a branch has moved since; a tag or a commit has not
        let on_branch = github_refs(&["https://github.com/npm/node-semver/blob/main/classes/range.js%23L97-L104".to_string()]);
        assert!(on_branch.is_empty());
        let on_tag = github_refs(&["https://github.com/a/b/blob/v1.2.3/src/x.py#L10".to_string()]);
        assert!(matches!(on_tag.as_slice(), [Ref::Line { line: 10, .. }]));
        assert!(is_version_tag("v1.2.3") && is_version_tag("2.0") && is_version_tag("release-4.1.0"));
        assert!(!is_version_tag("main") && !is_version_tag("npm") && !is_version_tag("develop"));
        let pr_commit = github_refs(&["https://github.com/a/b/pull/12/commits/abcdef1234567".to_string()]);
        assert_eq!(pr_commit, [Ref::Commit { owner: "a".into(), repo: "b".into(), sha: "abcdef1234567".into() }]);
    }

    #[test]
    fn picks_source_files() {
        assert_eq!(source_lang("src/flask/sessions.py"), Some(Lang::Python));
        assert_eq!(source_lang("lib/index.mjs"), Some(Lang::Js));
        assert_eq!(source_lang("packages/x/src/a.tsx"), Some(Lang::Js));
        for p in ["test.js", "src/index.bench.ts", "scripts/redos.ts", "tests/test_basic.py", "src/test_x.py", "x/conftest.py", "lib/a.test.js", "a/__tests__/b.js", "dist/x.min.js", "types/a.d.ts", "docs/conf.py", "README.md", "src/a.go"] {
            assert_eq!(source_lang(p), None, "{p}");
        }
    }

    #[test]
    fn reads_hunks() {
        let patch = "@@ -10,6 +10,7 @@ class A:\n     ctx\n     ctx\n-    old\n+    new\n+    more\n     ctx\n@@ -40,3 +41,2 @@\n x\n-gone\n y\n";
        assert_eq!(changed_lines(patch), [12, 13, 42]);
    }

    #[test]
    fn python_enclosing() {
        let src = "import os\n\nclass SecureCookieSessionInterface:\n    salt = 'x'\n\n    def save_session(self, app, session, response):\n        name = self.get_cookie_name(app)\n        if not session:\n            if session.modified:\n                response.delete_cookie(name)\n            return\n        response.vary.add('Cookie')\n\ndef helper():\n    return 1\n\nX = 2\n";
        assert_eq!(enclosing(Lang::Python, src, 10).as_deref(), Some("SecureCookieSessionInterface.save_session"));
        assert_eq!(enclosing(Lang::Python, src, 12).as_deref(), Some("SecureCookieSessionInterface.save_session"));
        assert_eq!(enclosing(Lang::Python, src, 6).as_deref(), Some("SecureCookieSessionInterface.save_session"));
        assert_eq!(enclosing(Lang::Python, src, 15).as_deref(), Some("helper"));
        assert_eq!(enclosing(Lang::Python, src, 4).as_deref(), Some("SecureCookieSessionInterface")); // class body: the class
        assert_eq!(enclosing(Lang::Python, src, 17), None);
        assert_eq!(functions_in(Lang::Python, src, &[7, 10, 15, 17]), ["SecureCookieSessionInterface.save_session", "helper"]);
    }

    #[test]
    fn js_enclosing() {
        let src = "'use strict';\nconst qs = require('qs');\n\nfunction parse(str, opts) {\n  if (!str) {\n    return {};\n  }\n  return qs.parse(str);\n}\n\nclass Router {\n  constructor() {\n    this.stack = [];\n  }\n\n  async handle(req, res) {\n    for (const l of this.stack) {\n      l(req);\n    }\n  }\n}\n\nexports.merge = function (a, b) {\n  return Object.assign(a, b);\n};\n\nconst clean = (s) => {\n  return s.trim();\n};\n\nmodule.exports = { parse };\n";
        assert_eq!(enclosing(Lang::Js, src, 6).as_deref(), Some("parse"));
        assert_eq!(enclosing(Lang::Js, src, 13).as_deref(), Some("Router.constructor"));
        assert_eq!(enclosing(Lang::Js, src, 18).as_deref(), Some("Router.handle"));
        assert_eq!(enclosing(Lang::Js, src, 24).as_deref(), Some("merge"));
        assert_eq!(enclosing(Lang::Js, src, 28).as_deref(), Some("clean"));
        assert_eq!(enclosing(Lang::Js, src, 2), None);
        assert_eq!(enclosing(Lang::Js, src, 31), None);
    }

    #[test]
    fn nested_blocks_and_callbacks() {
        // a sibling closure must not be taken for the enclosing function
        let py = "def outer(x):\n    def inner():\n        return 1\n# a column-0 comment\n    if x:\n        y = x + 1\n    return y\n";
        assert_eq!(enclosing(Lang::Python, py, 6).as_deref(), Some("outer"));
        assert_eq!(enclosing(Lang::Python, py, 3).as_deref(), Some("inner"));
        // a signature over several lines, as in Flask's save_session
        let sig = "class S:\n    def save_session(\n        self, app, session, response\n    ) -> None:\n        name = 1\n\n        if session.accessed:\n            response.vary.add('Cookie')\n";
        assert_eq!(enclosing(Lang::Python, sig, 8).as_deref(), Some("S.save_session"));
        let jsig = "function f(\n  a,\n  b\n) {\n  return a + b;\n}\n";
        assert_eq!(enclosing(Lang::Js, jsig, 5).as_deref(), Some("f"));
        let js = "function g(app) {\n  app.get('/', (req, res) => {\n    res.send(req.query.q);\n  });\n  foo(function () {\n    x();\n  });\n  return 1;\n}\n";
        assert_eq!(enclosing(Lang::Js, js, 3).as_deref(), Some("g"));
        assert_eq!(enclosing(Lang::Js, js, 6).as_deref(), Some("g"));
        assert_eq!(enclosing(Lang::Js, js, 8).as_deref(), Some("g"));
    }
}
