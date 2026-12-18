//! "Does it hit me?": read what a project runs (lockfiles, SBOMs), match every
//! dependency against the OSV / GitHub advisory ranges in the library, and
//! report what is affected, how badly, and which version fixes it.
//!
//! Supported inputs
//!   npm        package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock
//!   crates.io  Cargo.lock
//!   PyPI       requirements*.txt (== pins), poetry.lock, uv.lock, Pipfile.lock
//!   Go         go.mod, go.sum
//!   RubyGems   Gemfile.lock
//!   Packagist  composer.lock
//!   NuGet      packages.lock.json
//!   Maven      gradle.lockfile, pom.xml (explicit and ${property} versions)
//!   Hex        mix.lock
//!   Pub        pubspec.lock
//!   SwiftURL   Package.resolved
//!   Julia      Manifest.toml
//!   GitHub Actions  workflows and action.yml (`uses:` at a full version tag,
//!              or at a commit with the tag in a comment)
//!   any        CycloneDX JSON and SPDX JSON SBOMs (package URLs)

use crate::db::{self, Card};
use crate::versions::Ver;
use anyhow::{anyhow, bail, Result};
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A dependency as found in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Dep {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

impl Dep {
    pub(crate) fn new(ecosystem: &str, name: &str, version: &str) -> Option<Dep> {
        let name = name.trim();
        let version = version.trim().trim_start_matches('=').trim();
        if name.is_empty() || version.is_empty() {
            return None;
        }
        // npm alias "npm:real-name@1.2.3": the package installed is real-name.
        if ecosystem == "npm" {
            if let Some((real, v)) = version.strip_prefix("npm:").and_then(|a| a.rsplit_once('@')) {
                return Dep::new(ecosystem, real, v);
            }
        }
        // A source instead of a release (git, a path, a URL, a workspace):
        // there is no version to compare, so it cannot be matched.
        const SOURCES: &[&str] = &["git+", "git:", "github:", "gitlab:", "bitbucket:", "file:", "link:", "portal:", "workspace:", "patch:", "http:", "https:", "npm:"];
        if version.contains('/') || version.contains("://") || SOURCES.iter().any(|p| version.starts_with(p)) {
            return None;
        }
        Some(Dep { ecosystem: ecosystem.into(), name: name.into(), version: version.into() })
    }
}

/// Name as the ecosystem compares it: case-insensitive everywhere we support,
/// and PyPI treats runs of `-`, `_` and `.` as the same character (PEP 503).
pub fn norm_name(ecosystem: &str, name: &str) -> String {
    let lower = name.trim().to_lowercase();
    if ecosystem == "PyPI" {
        let mut out = String::with_capacity(lower.len());
        let mut sep = false;
        for c in lower.chars() {
            if matches!(c, '-' | '_' | '.') {
                sep = true;
            } else {
                if sep && !out.is_empty() {
                    out.push('-');
                }
                sep = false;
                out.push(c);
            }
        }
        out
    } else {
        lower
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parse a manifest. `filename` picks the format (its last path component);
/// JSON SBOMs are recognised by content. Returns (format label, deps).
/// File names `parse` reads (lowercase). SBOMs are recognised by content,
/// but when searching a directory only files named like one are taken.
const MANIFESTS: &[&str] = &[
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "cargo.lock", "poetry.lock",
    "uv.lock", "pipfile.lock", "go.mod", "go.sum", "gemfile.lock", "composer.lock", "packages.lock.json",
    "gradle.lockfile", "buildscript-gradle.lockfile", "pom.xml", "mix.lock", "pubspec.lock", "package.resolved",
    "manifest.toml", "juliamanifest.toml", "action.yml", "action.yaml",
];
const SBOM_SUFFIXES: &[&str] = &[".cdx.json", ".cyclonedx.json", ".spdx.json", ".sbom.json", "-sbom.json", "_sbom.json"];
const SBOM_NAMES: &[&str] = &["bom.json", "sbom.json"];
/// Directories never searched: dependencies, build output, VCS, virtualenvs.
const SKIP_DIRS: &[&str] = &["node_modules", "vendor", "target", "dist", "build", "venv", "env", "__pycache__", "bower_components", "Pods", "site-packages"];
const PY_LOCKS: &[&str] = &["poetry.lock", "uv.lock", "pipfile.lock"];

fn is_manifest_name(base: &str) -> bool {
    let b = base.to_lowercase();
    MANIFESTS.contains(&b.as_str()) || is_julia_manifest(&b) || (b.ends_with(".txt") && b.contains("requirements")) || SBOM_SUFFIXES.iter().any(|s| b.ends_with(s)) || SBOM_NAMES.contains(&b.as_str())
}

/// Every lockfile, manifest or SBOM under `root`, for `gedik scan <dir>`.
/// Symlinks are not followed; hidden directories and SKIP_DIRS are not
/// entered. In one directory a lockfile wins over the looser file for the
/// same project: go.mod over go.sum (which also lists versions that are not
/// built), a Python lockfile over requirements*.txt. Sorted; at most `limit`.
pub fn find_manifests(root: &std::path::Path, limit: usize) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        // .github/workflows/*.yml: the one hidden directory that is searched
        let workflows = dir.file_name().is_some_and(|n| n == "workflows")
            && dir.parent().and_then(|p| p.file_name()).is_some_and(|n| n == ".github");
        let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().to_string();
            if ft.is_dir() {
                if (name == ".github" || !name.starts_with('.')) && !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(e.path());
                }
            } else if ft.is_file() && (is_manifest_name(&name) || (workflows && is_yaml(&name.to_lowercase()))) {
                files.push((name.to_lowercase(), e.path()));
            }
        }
        let has = |n: &str| files.iter().any(|(b, _)| b == n);
        let go_mod = has("go.mod");
        let py_lock = PY_LOCKS.iter().any(|n| has(n));
        for (b, p) in files {
            if (b == "go.sum" && go_mod) || (py_lock && b.ends_with(".txt")) {
                continue;
            }
            out.push(p);
        }
    }
    out.sort();
    out.truncate(limit);
    out
}

pub fn parse(filename: &str, content: &str) -> Result<(String, Vec<Dep>)> {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or(filename).to_lowercase();
    let (kind, mut deps) = match base.as_str() {
        "package-lock.json" | "npm-shrinkwrap.json" => ("npm lockfile", npm_lock(content)?),
        "yarn.lock" => ("yarn.lock", yarn_lock(content)),
        "pnpm-lock.yaml" => ("pnpm-lock.yaml", pnpm_lock(content)),
        "bun.lock" => ("bun.lock", bun_lock(content)?),
        "cargo.lock" => ("Cargo.lock", toml_packages(content, "crates.io")),
        "poetry.lock" => ("poetry.lock", toml_packages(content, "PyPI")),
        "uv.lock" => ("uv.lock", toml_packages(content, "PyPI")),
        "pipfile.lock" => ("Pipfile.lock", pipfile_lock(content)?),
        "go.mod" => ("go.mod", go_mod(content)),
        "go.sum" => ("go.sum", go_sum(content)),
        "gemfile.lock" => ("Gemfile.lock", gemfile_lock(content)),
        "composer.lock" => ("composer.lock", composer_lock(content)?),
        "packages.lock.json" => ("NuGet lockfile", nuget_lock(content)?),
        "gradle.lockfile" | "buildscript-gradle.lockfile" => ("gradle.lockfile", gradle_lock(content)),
        "pom.xml" => ("pom.xml", pom_xml(content)?),
        "mix.lock" => ("mix.lock", mix_lock(content)),
        "pubspec.lock" => ("pubspec.lock", pubspec_lock(content)),
        "package.resolved" => ("Package.resolved", package_resolved(content)?),
        b if is_julia_manifest(b) => ("Julia Manifest.toml", julia_manifest(content)),
        b if b.ends_with(".txt") && b.contains("requirements") => ("requirements.txt", requirements(content)),
        b if is_yaml(b) => {
            if !is_actions_yaml(content) {
                bail!("Unrecognised file {filename}: a YAML file is read only as a GitHub Actions workflow or action.yml");
            }
            ("GitHub Actions", actions_uses(content))
        }
        _ => {
            let v: Value = serde_json::from_str(content)
                .map_err(|_| anyhow!("Unrecognised file {filename}: expected a lockfile or a CycloneDX / SPDX JSON SBOM"))?;
            if v["bomFormat"] == "CycloneDX" {
                ("CycloneDX SBOM", cyclonedx(&v))
            } else if v["spdxVersion"].is_string() {
                ("SPDX SBOM", spdx(&v))
            } else {
                bail!("Unrecognised JSON in {filename}: expected a CycloneDX or SPDX SBOM");
            }
        }
    };
    deps.sort();
    deps.dedup();
    Ok((kind.into(), deps))
}

fn npm_lock(content: &str) -> Result<Vec<Dep>> {
    let v: Value = serde_json::from_str(content)?;
    let mut out = Vec::new();
    if let Some(pkgs) = v["packages"].as_object() {
        // lockfileVersion 2/3: "node_modules/a/node_modules/@s/b": { version }
        for (path, p) in pkgs {
            if path.is_empty() || p["link"].as_bool() == Some(true) {
                continue;
            }
            let name = p["name"].as_str().map(str::to_string).unwrap_or_else(|| {
                path.rsplit_once("node_modules/").map(|(_, n)| n.to_string()).unwrap_or_default()
            });
            out.extend(Dep::new("npm", &name, p["version"].as_str().unwrap_or("")));
        }
    } else {
        // lockfileVersion 1: nested "dependencies"
        fn walk(deps: &Value, out: &mut Vec<Dep>) {
            if let Some(m) = deps.as_object() {
                for (name, d) in m {
                    out.extend(Dep::new("npm", name, d["version"].as_str().unwrap_or("")));
                    walk(&d["dependencies"], out);
                }
            }
        }
        walk(&v["dependencies"], &mut out);
    }
    Ok(out)
}

/// Package name from an npm spec like `@scope/pkg@^1.0.0` or `pkg@npm:^2`.
fn npm_spec_name(spec: &str) -> &str {
    let spec = spec.trim().trim_matches('"');
    let at = if let Some(rest) = spec.strip_prefix('@') { rest.find('@').map(|i| i + 1) } else { spec.find('@') };
    match at {
        Some(i) => &spec[..i],
        None => spec,
    }
}

fn yarn_lock(content: &str) -> Vec<Dep> {
    // Classic:  "@s/a@^1.0.0", "@s/a@^1.1.0":\n  version "1.2.3"
    // Berry:    "@s/a@npm:^1.0.0":\n  version: 1.2.3
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in content.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            let first = line.trim_end().trim_end_matches(':').split(',').next().unwrap_or("");
            let n = npm_spec_name(first);
            name = (!n.is_empty() && n != "__metadata").then(|| n.to_string());
        } else if let Some(n) = &name {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("version ").or_else(|| t.strip_prefix("version: ")) {
                out.extend(Dep::new("npm", n, v.trim().trim_matches('"')));
                name = None;
            }
        }
    }
    out
}

/// JSON with trailing commas (bun.lock) -> plain JSON. Strings are left alone.
fn strip_trailing_commas(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let (mut in_str, mut esc) = (false, false);
    for (i, &c) in chars.iter().enumerate() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if c == '"' {
            in_str = true;
        } else if c == ',' {
            let next = chars[i + 1..].iter().find(|x| !x.is_whitespace());
            if matches!(next, Some('}') | Some(']')) {
                continue;
            }
        }
        out.push(c);
    }
    out
}

fn bun_lock(content: &str) -> Result<Vec<Dep>> {
    // "packages": { "key": ["name@version", "", {…}, "sha512-…"], … }
    let v: Value = serde_json::from_str(&strip_trailing_commas(content))?;
    let mut out = Vec::new();
    for (_, entry) in v["packages"].as_object().into_iter().flatten() {
        let Some(spec) = entry[0].as_str() else { continue };
        let name = npm_spec_name(spec);
        let ver = spec.get(name.len() + 1..).unwrap_or("");
        let local = ["workspace:", "link:", "file:", "github:", "git", "http", "npm:"];
        if local.iter().any(|p| ver.starts_with(p)) {
            continue;
        }
        out.extend(Dep::new("npm", name, ver));
    }
    Ok(out)
}

fn pnpm_lock(content: &str) -> Vec<Dep> {
    // packages:
    //   /@s/a@1.2.3:            (v6)    /a/1.2.3:  (v5)    '@s/a@1.2.3(peer@2)':  (v9)
    let mut out = Vec::new();
    let mut in_pkgs = false;
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            in_pkgs = matches!(line.trim_end(), "packages:" | "snapshots:");
            continue;
        }
        if !in_pkgs || line.starts_with("    ") || !line.trim_end().ends_with(':') {
            continue;
        }
        let key = line.trim().trim_end_matches(':').trim_matches(['\'', '"']).trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key);
        let (name, ver) = if let Some(i) = key.rfind('@').filter(|&i| i > 0) {
            (&key[..i], &key[i + 1..])
        } else if let Some((n, v)) = key.rsplit_once('/') {
            (n, v)
        } else {
            continue;
        };
        out.extend(Dep::new("npm", name, ver));
    }
    out
}

/// `[[package]]` tables with `name = "…"` and `version = "…"` (Cargo.lock,
/// poetry.lock, uv.lock). A minimal reader: those files are machine-written.
fn toml_packages(content: &str, ecosystem: &str) -> Vec<Dep> {
    let mut out = Vec::new();
    let (mut name, mut version) = (String::new(), String::new());
    let mut in_pkg = false;
    let flush = |name: &mut String, version: &mut String, out: &mut Vec<Dep>| {
        out.extend(Dep::new(ecosystem, name, version));
        name.clear();
        version.clear();
    };
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if in_pkg {
                flush(&mut name, &mut version, &mut out);
            }
            in_pkg = t == "[[package]]";
            continue;
        }
        if !in_pkg {
            continue;
        }
        let val = |s: &str| s.split_once('=').map(|x| x.1).unwrap_or("").trim().trim_matches('"').to_string();
        if t.starts_with("name ") || t.starts_with("name=") {
            name = val(t);
        } else if t.starts_with("version ") || t.starts_with("version=") {
            version = val(t);
        }
    }
    if in_pkg {
        flush(&mut name, &mut version, &mut out);
    }
    out
}

fn requirements(content: &str) -> Vec<Dep> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").split(';').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some((name, ver)) = line.split_once("==") {
            let name = name.split('[').next().unwrap_or(name);
            let ver = ver.split([',', ' ']).next().unwrap_or("");
            out.extend(Dep::new("PyPI", name, ver));
        }
    }
    out
}

fn pipfile_lock(content: &str) -> Result<Vec<Dep>> {
    let v: Value = serde_json::from_str(content)?;
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        if let Some(m) = v[section].as_object() {
            for (name, d) in m {
                out.extend(Dep::new("PyPI", name, d["version"].as_str().unwrap_or("").trim_start_matches("==")));
            }
        }
    }
    Ok(out)
}

/// (old path, old version or None) -> Some((new path, new version)), or None
/// for a local directory.
type GoReplace = ((String, Option<String>), Option<(String, String)>);

/// `require` lines, with `replace` applied as the Go toolchain does: a
/// replacement by another module@version is what gets built, so that is what
/// is checked; a replacement by a local directory has no version to check
/// and is left out. `old v1 => …` applies only to that required version.
fn go_mod(content: &str) -> Vec<Dep> {
    let mut reqs: Vec<(String, String)> = Vec::new();
    let mut repl: Vec<GoReplace> = Vec::new();
    let mut block = "";
    for line in content.lines() {
        let t = line.split("//").next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        if block.is_empty() {
            for kw in ["require", "replace", "exclude", "retract"] {
                if let Some(r) = t.strip_prefix(kw) {
                    if r.trim() == "(" {
                        block = kw;
                    }
                }
            }
            if !block.is_empty() {
                continue;
            }
        } else if t == ")" {
            block = "";
            continue;
        }
        let (kw, spec) = if !block.is_empty() {
            (block, t)
        } else if let Some((kw, rest)) = t.split_once(char::is_whitespace) {
            (kw, rest.trim())
        } else {
            continue;
        };
        match kw {
            "require" => {
                let mut it = spec.split_whitespace();
                if let (Some(m), Some(v)) = (it.next(), it.next()) {
                    reqs.push((m.to_string(), v.to_string()));
                }
            }
            "replace" => {
                let Some((old, new)) = spec.split_once("=>") else { continue };
                let old: Vec<&str> = old.split_whitespace().collect();
                let new: Vec<&str> = new.split_whitespace().collect();
                let Some(&op) = old.first() else { continue };
                let key = (op.to_string(), old.get(1).map(|v| v.to_string()));
                let to = match new.as_slice() {
                    [np, nv] => Some((np.to_string(), nv.to_string())),
                    [_dir] => None,
                    _ => continue,
                };
                repl.push((key, to));
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (m, v) in reqs {
        // a versioned replacement wins over one for every version
        let hit = repl
            .iter()
            .find(|((p, ov), _)| *p == m && ov.as_deref() == Some(v.as_str()))
            .or_else(|| repl.iter().find(|((p, ov), _)| *p == m && ov.is_none()));
        match hit {
            Some((_, Some((np, nv)))) => out.extend(Dep::new("Go", np, nv)),
            Some((_, None)) => {}
            None => out.extend(Dep::new("Go", &m, &v)),
        }
    }
    out
}

fn go_sum(content: &str) -> Vec<Dep> {
    content
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (m, v) = (it.next()?, it.next()?);
            Dep::new("Go", m, v.trim_end_matches("/go.mod"))
        })
        .collect()
}

fn gemfile_lock(content: &str) -> Vec<Dep> {
    // GEM\n  remote: …\n  specs:\n    rack (2.2.8)\n      dep (>= 1)
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in content.lines() {
        if !line.starts_with(' ') {
            in_specs = false;
            continue;
        }
        if line.trim() == "specs:" {
            in_specs = true;
            continue;
        }
        if in_specs && line.starts_with("    ") && !line.starts_with("     ") {
            if let Some((name, rest)) = line.trim().split_once(" (") {
                let ver = rest.trim_end_matches(')');
                // platform gems: "nokogiri (1.15.4-x86_64-linux)"
                let ver = ver.split('-').next().unwrap_or(ver);
                out.extend(Dep::new("RubyGems", name, ver));
            }
        }
    }
    out
}

fn composer_lock(content: &str) -> Result<Vec<Dep>> {
    let v: Value = serde_json::from_str(content)?;
    let mut out = Vec::new();
    for section in ["packages", "packages-dev"] {
        for p in v[section].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let ver = p["version"].as_str().unwrap_or("");
            // A branch (dev-main, 7.4.x-dev) is whatever commit was locked:
            // no release to compare, like a git dependency elsewhere.
            if ver.starts_with("dev-") || ver.ends_with("-dev") {
                continue;
            }
            out.extend(Dep::new("Packagist", p["name"].as_str().unwrap_or(""), ver.trim_start_matches(['v', 'V'])));
        }
    }
    Ok(out)
}

/// `group:artifact:version=configurations` lines (Gradle dependency locking).
fn gradle_lock(content: &str) -> Vec<Dep> {
    content
        .lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with("empty="))
        .filter_map(|l| {
            let coords = l.split('=').next()?;
            let mut p = coords.split(':');
            let (g, a, v) = (p.next()?, p.next()?, p.next()?);
            Dep::new("Maven", &format!("{g}:{a}"), v)
        })
        .collect()
}

/// Dependencies of one pom.xml whose versions are explicit or come from this
/// pom's own properties / dependencyManagement. Versions inherited from a
/// parent pom or a BOM are not visible here and are skipped (a CycloneDX SBOM
/// from the build covers those). roxmltree never resolves DTDs or external
/// entities, so a hostile pom cannot read files (XXE).
fn pom_xml(content: &str) -> Result<Vec<Dep>> {
    let doc = roxmltree::Document::parse(content).map_err(|e| anyhow!("pom.xml: {e}"))?;
    let root = doc.root_element();
    fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
        n.children().find(|c| c.has_tag_name(name))
    }
    fn text(n: Option<roxmltree::Node>) -> String {
        n.and_then(|x| x.text()).map(|t| t.trim().to_string()).unwrap_or_default()
    }

    let mut props: HashMap<String, String> = HashMap::new();
    if let Some(ps) = child(root, "properties") {
        for p in ps.children().filter(|c| c.is_element()) {
            props.insert(p.tag_name().name().to_string(), text(Some(p)));
        }
    }
    let parent = child(root, "parent");
    let project_version = { let v = text(child(root, "version")); if v.is_empty() { text(parent.and_then(|p| child(p, "version"))) } else { v } };
    props.insert("project.version".into(), project_version.clone());
    props.insert("version".into(), project_version);
    props.insert("project.parent.version".into(), text(parent.and_then(|p| child(p, "version"))));
    let resolve = |v: &str| -> Option<String> {
        let mut out = v.to_string();
        for _ in 0..5 {
            let Some(start) = out.find("${") else { break };
            let end = out[start..].find('}')? + start;
            let val = props.get(&out[start + 2..end])?.clone();
            out.replace_range(start..=end, &val);
        }
        (!out.is_empty() && !out.contains("${") && !out.starts_with(['[', '('])).then_some(out)
    };
    let deps_of = |n: Option<roxmltree::Node>| -> Vec<(String, String)> {
        n.and_then(|d| child(d, "dependencies"))
            .map(|ds| {
                ds.children()
                    .filter(|c| c.has_tag_name("dependency"))
                    // a BOM import (<scope>import</scope>) only supplies versions
                    .filter(|d| text(child(*d, "scope")) != "import")
                    .map(|d| (format!("{}:{}", text(child(d, "groupId")), text(child(d, "artifactId"))), text(child(d, "version"))))
                    .collect()
            })
            .unwrap_or_default()
    };
    let managed: HashMap<String, String> = deps_of(child(root, "dependencyManagement")).into_iter().collect();
    let mut out = Vec::new();
    for (ga, v) in deps_of(Some(root)).into_iter().chain(managed.clone()) {
        let v = if v.is_empty() { managed.get(&ga).cloned().unwrap_or_default() } else { v };
        if let Some(v) = resolve(&v) {
            out.extend(Dep::new("Maven", &resolve(&ga).unwrap_or(ga), &v));
        }
    }
    Ok(out)
}

fn nuget_lock(content: &str) -> Result<Vec<Dep>> {
    let v: Value = serde_json::from_str(content)?;
    let mut out = Vec::new();
    for (_, fw) in v["dependencies"].as_object().into_iter().flatten() {
        for (name, d) in fw.as_object().into_iter().flatten() {
            out.extend(Dep::new("NuGet", name, d["resolved"].as_str().unwrap_or("")));
        }
    }
    Ok(out)
}

fn is_julia_manifest(b: &str) -> bool {
    b == "manifest.toml" || b == "juliamanifest.toml" || (b.starts_with("manifest-v") && b.ends_with(".toml"))
}

fn is_yaml(b: &str) -> bool {
    b.ends_with(".yml") || b.ends_with(".yaml")
}

/// A workflow (top-level `jobs:`) or an action (top-level `runs:`).
fn is_actions_yaml(content: &str) -> bool {
    content.lines().any(|l| l.trim_end() == "jobs:" || l.trim_end() == "runs:")
}

/// mix.lock: `"plug": {:hex, :plug, "1.14.0", "…", [:mix], […], "hexpm", "…"},`.
/// The atom after :hex is the package as published (the key can be an alias);
/// git and path dependencies have no release to compare.
fn mix_lock(content: &str) -> Vec<Dep> {
    let mut out = Vec::new();
    for line in content.lines() {
        let Some(i) = line.find("{:hex, :") else { continue };
        let Some((name, rest)) = line[i + 8..].split_once(',') else { continue };
        let Some(ver) = rest.trim_start().strip_prefix('"').and_then(|r| r.split('"').next()) else { continue };
        out.extend(Dep::new("Hex", name.trim().trim_matches('"'), ver));
    }
    out
}

/// pubspec.lock: packages from pub.dev (`source: hosted`); sdk, git and path
/// packages have no published release to compare.
fn pubspec_lock(content: &str) -> Vec<Dep> {
    let mut out = Vec::new();
    let mut in_pkgs = false;
    let (mut name, mut version, mut hosted) = (String::new(), String::new(), false);
    let mut flush = |name: &mut String, version: &mut String, hosted: &mut bool| {
        if *hosted {
            out.extend(Dep::new("Pub", name, version));
        }
        name.clear();
        version.clear();
        *hosted = false;
    };
    for line in content.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            flush(&mut name, &mut version, &mut hosted);
            in_pkgs = line.trim_end() == "packages:";
            continue;
        }
        if !in_pkgs {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if indent == 2 {
            flush(&mut name, &mut version, &mut hosted);
            name = t.trim_end_matches(':').trim_matches(['"', '\'']).to_string();
        } else if indent == 4 {
            let val = |k: &str| t.strip_prefix(k).map(|v| v.trim().trim_matches(['"', '\'']).to_string());
            if let Some(v) = val("version:") {
                version = v;
            } else if let Some(v) = val("source:") {
                hosted = v == "hosted";
            }
        }
    }
    flush(&mut name, &mut version, &mut hosted);
    out
}

/// A Swift package's repository URL as OSV names it: `github.com/apple/swift-nio`
/// for https://github.com/apple/swift-nio.git and git@github.com:apple/swift-nio.git.
fn swift_url_name(url: &str) -> String {
    let mut s = url.trim();
    for p in ["https://", "http://", "ssh://", "git://"] {
        s = s.strip_prefix(p).unwrap_or(s);
    }
    let s = s.rsplit_once('@').map_or(s, |(_, h)| h); // user@host
    let s = s.trim_end_matches('/');
    let s = s.strip_suffix(".git").unwrap_or(s);
    // scp-like git@host:owner/repo
    match s.split_once(':') {
        Some((host, path)) if !path.starts_with(|c: char| c.is_ascii_digit()) => format!("{host}/{path}"),
        _ => s.to_string(),
    }
}

/// Package.resolved (SwiftPM, versions 1-3). Pins on a branch or a bare
/// revision have no version to compare.
fn package_resolved(content: &str) -> Result<Vec<Dep>> {
    let v: Value = serde_json::from_str(content)?;
    let pins = v["pins"].as_array().or_else(|| v["object"]["pins"].as_array());
    let mut out = Vec::new();
    for p in pins.into_iter().flatten() {
        let url = p["location"].as_str().or_else(|| p["repositoryURL"].as_str()).unwrap_or("");
        if let Some(ver) = p["state"]["version"].as_str() {
            out.extend(Dep::new("SwiftURL", &swift_url_name(url), ver));
        }
    }
    Ok(out)
}

/// Julia Manifest.toml: `[[deps.Name]]` (format 2) or `[[Name]]` (format 1)
/// with `version = "…"`; standard libraries carry no version and are skipped.
fn julia_manifest(content: &str) -> Vec<Dep> {
    let mut out = Vec::new();
    let (mut name, mut version) = (String::new(), String::new());
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            out.extend(Dep::new("Julia", &name, &version));
            version.clear();
            name = match t.strip_prefix("[[").and_then(|r| r.strip_suffix("]]")) {
                Some(h) => h.strip_prefix("deps.").unwrap_or(h).trim_matches('"').to_string(),
                None => String::new(), // a sub-table such as [deps.X.extensions]
            };
            continue;
        }
        if !name.is_empty() && (t.starts_with("version ") || t.starts_with("version=")) {
            version = t.split_once('=').map(|x| x.1).unwrap_or("").trim().trim_matches('"').to_string();
        }
    }
    out.extend(Dep::new("Julia", &name, &version));
    out
}

/// `uses: owner/repo[/path]@ref` in a workflow or action.yml. Only a full
/// version can be compared: `@v4.1.2`, or a commit pinned the way Dependabot
/// and pinning tools write it (`@<sha> # v4.1.2`). A moving tag like `@v4` or
/// `@main` follows the latest release, so it is not reported. An action in a
/// subdirectory is also checked as its repository (advisories name either).
fn actions_uses(content: &str) -> Vec<Dep> {
    let mut out = Vec::new();
    for line in content.lines() {
        let t = line.trim_start();
        let t = t.strip_prefix("- ").map_or(t, str::trim_start);
        let Some(v) = t.strip_prefix("uses:") else { continue };
        let (val, comment) = v.split_once(" #").unwrap_or((v, ""));
        let val = val.trim().trim_matches(['"', '\'']);
        if val.starts_with("./") || val.starts_with("docker://") || val.contains("${{") {
            continue;
        }
        let Some((path, r)) = val.rsplit_once('@') else { continue };
        let is_sha = r.len() == 40 && r.chars().all(|c| c.is_ascii_hexdigit());
        let tag = if is_sha {
            comment.split_whitespace().next().unwrap_or("").trim_start_matches("tag=").to_string()
        } else {
            r.to_string()
        };
        let ver = tag.strip_prefix('v').unwrap_or(&tag);
        let core = ver.split(['-', '+']).next().unwrap_or("");
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() < 3 || !parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
            continue;
        }
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() < 2 {
            continue;
        }
        out.extend(Dep::new("GitHub Actions", &segs.join("/"), ver));
        if segs.len() > 2 {
            out.extend(Dep::new("GitHub Actions", &segs[..2].join("/"), ver));
        }
    }
    out
}

fn cyclonedx(v: &Value) -> Vec<Dep> {
    let mut out = Vec::new();
    fn walk(list: &Value, out: &mut Vec<Dep>) {
        for c in list.as_array().map(Vec::as_slice).unwrap_or(&[]) {
            if let Some(p) = c["purl"].as_str() {
                out.extend(purl(p));
            }
            walk(&c["components"], out);
        }
    }
    walk(&v["components"], &mut out);
    out
}

fn spdx(v: &Value) -> Vec<Dep> {
    v["packages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .flat_map(|p| p["externalRefs"].as_array().cloned().unwrap_or_default())
        .filter(|r| r["referenceType"] == "purl")
        .filter_map(|r| r["referenceLocator"].as_str().and_then(purl))
        .collect()
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `pkg:type/namespace/name@version?qualifiers#subpath` -> Dep.
pub fn purl(p: &str) -> Option<Dep> {
    let rest = p.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next()?;
    let (path, version) = rest.rsplit_once('@')?;
    let (ty, path) = path.split_once('/')?;
    let (ns, name) = match path.rsplit_once('/') {
        Some((ns, n)) => (pct_decode(ns), pct_decode(n)),
        None => (String::new(), pct_decode(path)),
    };
    let version = pct_decode(version);
    let (eco, full) = match ty.to_lowercase().as_str() {
        "npm" => ("npm", if ns.is_empty() { name } else { format!("{ns}/{name}") }),
        "pypi" => ("PyPI", name),
        "maven" => ("Maven", format!("{ns}:{name}")),
        "golang" => ("Go", if ns.is_empty() { name } else { format!("{ns}/{name}") }),
        "cargo" => ("crates.io", name),
        "gem" => ("RubyGems", name),
        "composer" => ("Packagist", format!("{ns}/{name}")),
        "nuget" => ("NuGet", name),
        "pub" => ("Pub", name),
        "hex" => ("Hex", name),
        "swift" => ("SwiftURL", format!("{ns}/{name}")),
        _ => return None,
    };
    Dep::new(eco, &full, &version)
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit {
    Affected,
    /// The advisory names the package but gives no version data.
    Unknown,
    NotAffected,
}

/// Is `version` inside one stored range? See the `packages` table for the
/// encoding of introduced / fixed / versions.
pub fn check(ecosystem: &str, version: &str, introduced: &str, fixed: &str, versions: &str) -> Hit {
    let parse = |s: &str| Ver::parse_in(ecosystem, s);
    let v = parse(version);
    if !versions.is_empty() {
        let hit = versions.split_whitespace().any(|x| x == version || parse(x) == v);
        return if hit { Hit::Affected } else { Hit::NotAffected };
    }
    if introduced.is_empty() && fixed.is_empty() {
        return Hit::Unknown;
    }
    if !introduced.is_empty() && introduced != "0" && v < parse(introduced) {
        return Hit::NotAffected;
    }
    let inside = match fixed.strip_prefix("> ") {
        Some(last) => v <= parse(last),
        None if fixed.is_empty() => true,
        None => v < parse(fixed),
    };
    if inside { Hit::Affected } else { Hit::NotAffected }
}

#[derive(Serialize, Clone)]
pub struct Finding {
    pub dep: Dep,
    pub vuln: Card,
    /// The version that leaves every affected range this dependency is in:
    /// the highest of their fixed versions. None when any of those ranges
    /// has no fix (advisories can disagree; we do not promise a false fix).
    pub fix: Option<String>,
    /// True when the advisory lists the package without version data.
    pub unconfirmed: bool,
    pub advisories: Vec<String>,
    /// RustSec informational advisory: "unmaintained", "unsound" or
    /// "notice" (only when every matching range says so).
    pub notice: Option<String>,
    /// The vulnerable functions the advisory names (Go "pkg/path.Func",
    /// RustSec "crate::path::fn"); empty when it names none. If your code
    /// never reaches them, the finding may not apply to you.
    pub symbols: Vec<String>,
    /// Accepted in a .gedikignore: the reason given there. Listed, not counted.
    pub ignored: Option<String>,
}

impl Finding {
    /// A maintenance notice, not a vulnerability: listed apart, not counted,
    /// never a reason to fail a build or notify. "unsound" (possible memory
    /// unsafety) stays a vulnerability.
    pub fn is_notice(&self) -> bool {
        matches!(self.notice.as_deref(), Some("unmaintained" | "notice"))
    }

    /// Counted in the summary, the CLI list, `--fail-on` and notifications.
    pub fn counted(&self) -> bool {
        !self.unconfirmed && !self.is_notice() && self.ignored.is_none()
    }
}

#[derive(Serialize, Default)]
pub struct Summary {
    pub deps: usize,
    pub affected_deps: usize,
    pub vulns: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub kev: usize,
    pub with_exploit: usize,
    pub unconfirmed: usize,
    /// Maintenance notices (unmaintained / notice), not counted as vulnerabilities.
    pub notices: usize,
    /// Findings accepted in a .gedikignore, not counted.
    pub ignored: usize,
    pub fixable: usize,
}

/// One line of the upgrade plan: the version of `dep` that clears every
/// fixable finding on it (ordered by the ecosystem's version rules).
#[derive(Serialize, Clone, Debug)]
pub struct Upgrade {
    pub dep: Dep,
    pub to: Option<String>,
    pub fixes: usize,
    pub open: usize,
    pub kev: bool,
}

#[derive(Serialize)]
pub struct Report {
    pub summary: Summary,
    pub findings: Vec<Finding>,
    /// Exploited first, then the packages with the most findings.
    pub upgrades: Vec<Upgrade>,
    /// Ecosystems used by the deps that have no advisories in the library
    /// (not imported, see Settings → Package ecosystems).
    pub missing_ecosystems: Vec<String>,
}

/// Per (dependency index, vulnerability id): any confirmed range hit, the
/// fixed versions of the hit ranges (None once a hit range has no fix), the
/// advisories involved, the informational kind shared by every hit range,
/// the vulnerable functions named by the hit ranges.
type HitAcc = (bool, Option<BTreeSet<String>>, BTreeSet<String>, Option<String>, BTreeSet<String>);

/// Match deps against the library. Findings are sorted most urgent first:
/// exploited (KEV), then by severity, EPSS and CVSS.
pub fn scan(conn: &Connection, deps: &[Dep]) -> Result<Report> {
    let mut q = conn.prepare_cached(
        "SELECT vuln_id, introduced, fixed, versions, advisory, notice, symbols FROM packages WHERE ecosystem = ?1 AND nname = ?2",
    )?;
    let mut hits: BTreeMap<(usize, String), HitAcc> = BTreeMap::new();
    for (i, d) in deps.iter().enumerate() {
        let rows = q.query_map(params![d.ecosystem, norm_name(&d.ecosystem, &d.name)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?, r.get::<_, String>(6)?))
        })?;
        for row in rows {
            let (vid, intro, fixed, versions, adv, notice, syms) = row?;
            let hit = check(&d.ecosystem, &d.version, &intro, &fixed, &versions);
            if hit == Hit::NotAffected {
                continue;
            }
            let notice = (!notice.is_empty()).then_some(notice);
            let e = hits.entry((i, vid)).or_insert_with(|| (false, Some(BTreeSet::new()), BTreeSet::new(), notice.clone(), BTreeSet::new()));
            if e.3 != notice {
                e.3 = None; // a plain advisory for the same vulnerability wins
            }
            e.0 |= hit == Hit::Affected;
            if hit == Hit::Affected {
                if fixed.is_empty() || fixed.starts_with('>') || !versions.is_empty() {
                    e.1 = None; // this range has no known fix
                } else if let Some(fixes) = e.1.as_mut() {
                    fixes.insert(fixed);
                }
            }
            if !adv.is_empty() {
                e.2.insert(adv);
            }
            e.4.extend(syms.split_whitespace().map(str::to_string));
        }
    }

    let mut cards: HashMap<String, Option<Card>> = HashMap::new();
    let mut findings = Vec::new();
    for ((i, vid), (confirmed, fixes, advs, notice, symbols)) in hits {
        let card = match cards.get(&vid) {
            Some(c) => c.clone(),
            None => {
                let c = db::card(conn, &vid)?;
                cards.insert(vid.clone(), c.clone());
                c
            }
        };
        let Some(vuln) = card else { continue };
        let fix = fixes.and_then(|f| f.into_iter().map(|f| (Ver::parse_in(&deps[i].ecosystem, &f), f)).max_by(|a, b| a.0.cmp(&b.0)).map(|x| x.1));
        findings.push(Finding { dep: deps[i].clone(), vuln, fix, unconfirmed: !confirmed, advisories: advs.into_iter().collect(), notice, symbols: symbols.into_iter().collect(), ignored: None });
    }
    findings.sort_by(|a, b| urgency(b).partial_cmp(&urgency(a)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.dep.cmp(&b.dep)));

    let s = summarize(deps.len(), &findings);
    let ecos: BTreeSet<&str> = deps.iter().map(|d| d.ecosystem.as_str()).collect();
    let mut missing = Vec::new();
    for e in ecos {
        let n: i64 = conn.query_row("SELECT EXISTS(SELECT 1 FROM packages WHERE ecosystem = ?1)", [e], |r| r.get(0))?;
        if n == 0 {
            missing.push(e.to_string());
        }
    }
    let upgrades = upgrade_plan(&findings);
    Ok(Report { summary: s, findings, upgrades, missing_ecosystems: missing })
}

/// Accept findings named in a .gedikignore (see `ignore`): they stay in the
/// report, marked, and leave the counts, the upgrade plan and `--fail-on`.
/// `used[i]` is set for every rule that matched something.
pub fn apply_ignores(report: &mut Report, rules: &[crate::ignore::Rule], today: &str, used: &mut [bool]) {
    for f in &mut report.findings {
        if let Some(i) = rules.iter().position(|r| r.active(today) && r.matches(f)) {
            used[i] = true;
            f.ignored = Some(rules[i].reason.clone());
        }
    }
    report.summary = summarize(report.summary.deps, &report.findings);
    report.upgrades = upgrade_plan(&report.findings);
}

fn summarize(deps: usize, findings: &[Finding]) -> Summary {
    let mut s = Summary { deps, ..Default::default() };
    let mut seen = BTreeSet::new();
    let mut affected = BTreeSet::new();
    for f in findings {
        if f.unconfirmed {
            s.unconfirmed += 1;
            continue;
        }
        if f.is_notice() {
            s.notices += 1;
            continue;
        }
        if f.ignored.is_some() {
            s.ignored += 1;
            continue;
        }
        affected.insert(&f.dep);
        s.fixable += f.fix.is_some() as usize;
        if !seen.insert(f.vuln.id.clone()) {
            continue;
        }
        match f.vuln.severity.as_str() {
            "CRITICAL" => s.critical += 1,
            "HIGH" => s.high += 1,
            "MEDIUM" => s.medium += 1,
            "LOW" => s.low += 1,
            _ => {}
        }
        s.kev += f.vuln.kev as usize;
        s.with_exploit += (f.vuln.n_edb + f.vuln.n_msf + f.vuln.n_nuclei + f.vuln.n_poc > 0) as usize;
    }
    s.vulns = seen.len();
    s.affected_deps = affected.len();
    s
}

fn upgrade_plan(findings: &[Finding]) -> Vec<Upgrade> {
    let mut out: Vec<Upgrade> = Vec::new();
    let mut at: HashMap<&Dep, usize> = HashMap::new();
    for f in findings.iter().filter(|f| f.counted()) {
        let i = *at.entry(&f.dep).or_insert_with(|| {
            out.push(Upgrade { dep: f.dep.clone(), to: None, fixes: 0, open: 0, kev: false });
            out.len() - 1
        });
        let u = &mut out[i];
        match &f.fix {
            Some(x) => {
                u.fixes += 1;
                let eco = &f.dep.ecosystem;
                if u.to.as_ref().is_none_or(|cur| Ver::parse_in(eco, x) > Ver::parse_in(eco, cur)) {
                    u.to = Some(x.clone());
                }
            }
            None => u.open += 1,
        }
        u.kev |= f.vuln.kev;
    }
    out.sort_by(|a, b| b.kev.cmp(&a.kev).then((b.fixes + b.open).cmp(&(a.fixes + a.open))));
    out
}

fn urgency(f: &Finding) -> f64 {
    let sev = match f.vuln.severity.as_str() {
        "CRITICAL" => 4.0,
        "HIGH" => 3.0,
        "MEDIUM" => 2.0,
        "LOW" => 1.0,
        _ => 1.5,
    };
    (f.counted() as u8 as f64) * 100.0 + (f.vuln.kev as u8 as f64) * 20.0 + sev * 4.0 + f.vuln.epss.unwrap_or(0.0) * 3.0 + f.vuln.cvss.unwrap_or(0.0) / 10.0
}

/// Exit-code policy for `gedik scan --fail-on`.
pub fn fails(report: &Report, level: &str) -> bool {
    let s = &report.summary;
    match level {
        "kev" => s.kev > 0,
        "critical" => s.critical > 0 || s.kev > 0,
        "high" => s.critical + s.high > 0 || s.kev > 0,
        "any" => s.vulns > 0,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Stacks: named sets of deps kept in the library
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct Stack {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub filename: String,
    pub created: String,
    pub updated: String,
    pub deps: i64,
}

pub fn init_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS stacks (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '',
            filename TEXT NOT NULL DEFAULT '', created TEXT NOT NULL, updated TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS stack_deps (
            stack_id INTEGER NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
            PRIMARY KEY (stack_id, ecosystem, name, version)
         ) WITHOUT ROWID;
         -- Findings already shown to the user, so a sync can tell what is new.
         CREATE TABLE IF NOT EXISTS stack_seen (
            stack_id INTEGER NOT NULL, vuln_id TEXT NOT NULL, name TEXT NOT NULL,
            PRIMARY KEY (stack_id, vuln_id, name)
         ) WITHOUT ROWID;",
    )?;
    Ok(())
}

/// Store a parsed manifest as a stack (replacing the deps of `replace` if given).
pub fn save_stack(conn: &Connection, name: &str, kind: &str, filename: &str, deps: &[Dep], replace: Option<i64>) -> Result<i64> {
    let now = db::now();
    let tx = conn.unchecked_transaction()?;
    let id = match replace {
        Some(id) => {
            tx.execute("UPDATE stacks SET name = ?2, kind = ?3, filename = ?4, updated = ?5 WHERE id = ?1", params![id, name, kind, filename, now])?;
            tx.execute("DELETE FROM stack_deps WHERE stack_id = ?1", [id])?;
            id
        }
        None => {
            tx.execute("INSERT INTO stacks (name, kind, filename, created, updated) VALUES (?1,?2,?3,?4,?4)", params![name, kind, filename, now])?;
            tx.last_insert_rowid()
        }
    };
    {
        let mut ins = tx.prepare_cached("INSERT OR IGNORE INTO stack_deps (stack_id, ecosystem, name, version) VALUES (?1,?2,?3,?4)")?;
        for d in deps {
            ins.execute(params![id, d.ecosystem, d.name, d.version])?;
        }
    }
    tx.commit()?;
    Ok(id)
}

pub fn stacks(conn: &Connection) -> Result<Vec<Stack>> {
    let mut st = conn.prepare(
        "SELECT s.id, s.name, s.kind, s.filename, s.created, s.updated, (SELECT COUNT(*) FROM stack_deps d WHERE d.stack_id = s.id)
         FROM stacks s ORDER BY s.updated DESC",
    )?;
    let rows = st.query_map([], |r| {
        Ok(Stack { id: r.get(0)?, name: r.get(1)?, kind: r.get(2)?, filename: r.get(3)?, created: r.get(4)?, updated: r.get(5)?, deps: r.get(6)? })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn stack_deps(conn: &Connection, id: i64) -> Result<Vec<Dep>> {
    let mut st = conn.prepare_cached("SELECT ecosystem, name, version FROM stack_deps WHERE stack_id = ?1 ORDER BY ecosystem, name")?;
    let rows = st.query_map([id], |r| Ok(Dep { ecosystem: r.get(0)?, name: r.get(1)?, version: r.get(2)? }))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn delete_stack(conn: &Connection, id: i64) -> Result<()> {
    conn.execute_batch("BEGIN")?;
    for t in ["stack_deps", "stack_seen"] {
        conn.execute(&format!("DELETE FROM {t} WHERE stack_id = ?1"), [id])?;
    }
    conn.execute("DELETE FROM stacks WHERE id = ?1", [id])?;
    conn.execute_batch("COMMIT")?;
    Ok(())
}

/// Confirmed findings of every stack that were not seen before; marks them
/// seen. Used after a sync to tell the user what newly hits their stacks.
pub fn new_findings(conn: &Connection) -> Result<Vec<(String, Finding)>> {
    let mut out = Vec::new();
    for s in stacks(conn)? {
        let report = scan(conn, &stack_deps(conn, s.id)?)?;
        for f in report.findings.into_iter().filter(|f| f.counted()) {
            let fresh = conn.execute(
                "INSERT OR IGNORE INTO stack_seen (stack_id, vuln_id, name) VALUES (?1,?2,?3)",
                params![s.id, f.vuln.id, f.dep.name],
            )? == 1;
            if fresh {
                out.push((s.name.clone(), f));
            }
        }
    }
    Ok(out)
}

/// Mark everything a stack currently matches as seen (on import / open), so
/// notifications only report what appears later.
pub fn mark_seen(conn: &Connection, id: i64, report: &Report) -> Result<()> {
    let mut ins = conn.prepare_cached("INSERT OR IGNORE INTO stack_seen (stack_id, vuln_id, name) VALUES (?1,?2,?3)")?;
    for f in report.findings.iter().filter(|f| f.counted()) {
        ins.execute(params![id, f.vuln.id, f.dep.name])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(deps: &[Dep]) -> Vec<String> {
        deps.iter().map(|d| format!("{}:{}@{}", d.ecosystem, d.name, d.version)).collect()
    }

    #[test]
    fn norm_names() {
        assert_eq!(norm_name("PyPI", "Django_Rest.Framework"), "django-rest-framework");
        assert_eq!(norm_name("PyPI", "zope.interface"), "zope-interface");
        assert_eq!(norm_name("npm", "@Types/Node"), "@types/node");
    }

    #[test]
    fn ranges() {
        use Hit::*;
        assert_eq!(check("npm", "2.14.1", "2.0.0", "2.15.0", ""), Affected);
        assert_eq!(check("npm", "2.15.0", "2.0.0", "2.15.0", ""), NotAffected);
        assert_eq!(check("npm", "1.9", "2.0.0", "2.15.0", ""), NotAffected);
        assert_eq!(check("npm", "0.1", "0", "1.0", ""), Affected);
        assert_eq!(check("npm", "1.0.0-rc1", "", "1.0.0", ""), Affected);
        assert_eq!(check("npm", "3.1", "3.0", "> 3.1", ""), Affected);
        assert_eq!(check("npm", "3.2", "3.0", "> 3.1", ""), NotAffected);
        assert_eq!(check("npm", "9.9", "1.0", "", ""), Affected);
        assert_eq!(check("npm", "v1.2.3", "1.2.0", "1.2.4", ""), Affected);
        assert_eq!(check("npm", "1.2", "", "", "1.0 1.2 1.3"), Affected);
        assert_eq!(check("npm", "1.1", "", "", "1.0 1.2 1.3"), NotAffected);
        assert_eq!(check("npm", "1.1", "", "", ""), Unknown);
        // ecosystem rules decide
        assert_eq!(check("PyPI", "4.1.3", "0", "4.1.3.post1", ""), Affected);
        assert_eq!(check("PyPI", "4.1.3.post1", "0", "4.1.3.post1", ""), NotAffected);
        assert_eq!(check("Go", "1.2.4", "0", "1.2.4-0.20210101120000-abcdefabcdef", ""), NotAffected);
        assert_eq!(check("Go", "2.0.13+incompatible", "0", "2.0.14+incompatible", ""), Affected);
        assert_eq!(check("Maven", "5.4.24.Final", "0", "5.4.24", ""), NotAffected);
        assert_eq!(check("Maven", "5.4.23.Final", "0", "5.4.24", ""), Affected);
    }

    #[test]
    fn hex_pub_swift_julia() {
        let mix = "%{\n  \"plug\": {:hex, :plug, \"1.14.0\", \"abc\", [:mix], [], \"hexpm\", \"def\"},\n  \"my_alias\": {:hex, :jason, \"1.4.1\", \"x\", [:mix], [], \"hexpm\", \"y\"},\n  \"dep\": {:git, \"https://github.com/a/b.git\", \"sha\", []},\n}\n";
        assert_eq!(names(&parse("mix.lock", mix).unwrap().1), ["Hex:jason@1.4.1", "Hex:plug@1.14.0"]);

        let pubspec = "# Generated by pub\npackages:\n  async:\n    dependency: transitive\n    description:\n      name: async\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"2.11.0\"\n  flutter:\n    dependency: \"direct main\"\n    description: flutter\n    source: sdk\n    version: \"0.0.0\"\n  local:\n    dependency: \"direct main\"\n    description:\n      path: \"../local\"\n    source: path\n    version: \"1.0.0\"\n  dio:\n    source: hosted\n    version: \"5.3.2\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n";
        assert_eq!(names(&parse("pubspec.lock", pubspec).unwrap().1), ["Pub:async@2.11.0", "Pub:dio@5.3.2"]);

        let v2 = r#"{"pins":[{"identity":"swift-nio","kind":"remoteSourceControl","location":"https://github.com/apple/swift-nio.git","state":{"revision":"a","version":"2.58.0"}},
            {"identity":"x","location":"git@github.com:owner/x.git","state":{"revision":"b","version":"1.0.0"}},
            {"identity":"br","location":"https://github.com/o/br","state":{"branch":"main","revision":"c"}}],"version":2}"#;
        assert_eq!(names(&parse("Package.resolved", v2).unwrap().1), ["SwiftURL:github.com/apple/swift-nio@2.58.0", "SwiftURL:github.com/owner/x@1.0.0"]);
        let v1 = r#"{"object":{"pins":[{"package":"Alamofire","repositoryURL":"https://github.com/Alamofire/Alamofire.git/","state":{"version":"5.8.0"}}]},"version":1}"#;
        assert_eq!(names(&parse("Package.resolved", v1).unwrap().1), ["SwiftURL:github.com/Alamofire/Alamofire@5.8.0"]);

        let jl = "julia_version = \"1.10.0\"\nmanifest_format = \"2.0\"\n\n[[deps.JSON]]\ndeps = [\"Dates\"]\nuuid = \"x\"\nversion = \"0.21.4\"\n\n[deps.JSON.extensions]\nFoo = \"Bar\"\n\n[[deps.Dates]]\nuuid = \"y\"\n\n[[deps.OpenSSL_jll]]\nversion = \"3.0.12+0\"\n";
        assert_eq!(names(&parse("Manifest.toml", jl).unwrap().1), ["Julia:JSON@0.21.4", "Julia:OpenSSL_jll@3.0.12+0"]);
        let v1jl = "[[HTTP]]\nversion = \"1.10.1\"\n";
        assert_eq!(names(&parse("x/Manifest-v1.11.toml", v1jl).unwrap().1), ["Julia:HTTP@1.10.1"]);
    }

    #[test]
    fn actions_workflow_uses() {
        let wf = "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/download-artifact@v4.1.2\n      - uses: \"tj-actions/changed-files@0123456789abcdef0123456789abcdef01234567\" # v41.0.0\n      - uses: github/codeql-action/init@v3.22.11\n      - uses: ./local-action\n      - uses: docker://alpine:3.19\n      - name: x\n        uses: some/action@main\n";
        assert_eq!(
            names(&parse("release.yml", wf).unwrap().1),
            [
                "GitHub Actions:actions/download-artifact@4.1.2",
                "GitHub Actions:github/codeql-action@3.22.11",
                "GitHub Actions:github/codeql-action/init@3.22.11",
                "GitHub Actions:tj-actions/changed-files@41.0.0",
            ]
        );
        let action = "name: a\nruns:\n  using: composite\n  steps:\n    - uses: actions/cache@v3.3.1\n";
        assert_eq!(names(&parse("action.yml", action).unwrap().1), ["GitHub Actions:actions/cache@3.3.1"]);
        assert!(parse("config.yml", "foo: bar\n").is_err());
    }

    #[test]
    fn finds_workflows_but_no_other_hidden_dirs() {
        let root = std::env::temp_dir().join(format!("gedik-find-hidden-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in [".github/workflows", ".git", "app"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in [".github/workflows/ci.yml", ".github/dependabot.yml", ".git/x.yml", "app/mix.lock", "app/pubspec.lock", "app/notes.yml"] {
            std::fs::write(root.join(f), "").unwrap();
        }
        let found: Vec<String> = find_manifests(&root, 100)
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(found, [".github/workflows/ci.yml", "app/mix.lock", "app/pubspec.lock"]);
    }

    #[test]
    fn npm_lock_v3_and_v1() {
        let v3 = r#"{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},
            "node_modules/lodash":{"version":"4.17.20"},
            "node_modules/a/node_modules/@scope/b":{"version":"2.0.0"},
            "node_modules/linked":{"link":true}}}"#;
        let (_, d) = parse("x/package-lock.json", v3).unwrap();
        assert_eq!(names(&d), ["npm:@scope/b@2.0.0", "npm:lodash@4.17.20"]);
        let v1 = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}"#;
        assert_eq!(names(&parse("package-lock.json", v1).unwrap().1), ["npm:a@1.0.0", "npm:b@2.0.0"]);
    }

    #[test]
    fn yarn_classic_and_berry() {
        let classic = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.23.0\"\n  resolved \"x\"\n\nlodash@^4.17.0:\n  version \"4.17.21\"\n";
        assert_eq!(names(&parse("yarn.lock", classic).unwrap().1), ["npm:@babel/core@7.23.0", "npm:lodash@4.17.21"]);
        let berry = "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n";
        assert_eq!(names(&parse("yarn.lock", berry).unwrap().1), ["npm:lodash@4.17.21"]);
    }

    #[test]
    fn pnpm_versions() {
        let s = "lockfileVersion: '9.0'\n\npackages:\n\n  '@scope/a@1.2.3':\n    resolution: {integrity: x}\n\n  lodash@4.17.21:\n    resolution: {integrity: y}\n\nsnapshots:\n\n  react-dom@18.2.0(react@18.2.0):\n    dependencies:\n      react: 18.2.0\n";
        assert_eq!(names(&parse("pnpm-lock.yaml", s).unwrap().1), ["npm:@scope/a@1.2.3", "npm:lodash@4.17.21", "npm:react-dom@18.2.0"]);
        let v5 = "packages:\n  /lodash/4.17.20:\n    resolution: {}\n";
        assert_eq!(names(&parse("pnpm-lock.yaml", v5).unwrap().1), ["npm:lodash@4.17.20"]);
    }

    #[test]
    fn bun_text_lock() {
        let s = "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": { \"\": { \"name\": \"app\", },\n  },\n  \"packages\": {\n    \"@s/a\": [\"@s/a@1.2.3\", \"\", { \"bin\": { \"x\": \"y,]\" } }, \"sha\"],\n    \"lodash\": [\"lodash@4.17.21\", \"\", {}, \"sha\"],\n    \"@app/ui\": [\"@app/ui@workspace:packages/ui\"],\n  },\n}\n";
        assert_eq!(names(&parse("bun.lock", s).unwrap().1), ["npm:@s/a@1.2.3", "npm:lodash@4.17.21"]);
    }

    #[test]
    fn toml_locks() {
        let cargo = "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.190\"\nsource = \"x\"\n\n[[package]]\nname = \"time\"\nversion = \"0.3.20\"\ndependencies = [\n \"serde\",\n]\n";
        assert_eq!(names(&parse("Cargo.lock", cargo).unwrap().1), ["crates.io:serde@1.0.190", "crates.io:time@0.3.20"]);
        let poetry = "[[package]]\nname = \"Django\"\nversion = \"4.2.1\"\n\n[package.dependencies]\nsqlparse = \">=0.3.1\"\n\n[metadata]\nlock-version = \"2.0\"\n";
        assert_eq!(names(&parse("poetry.lock", poetry).unwrap().1), ["PyPI:Django@4.2.1"]);
    }

    #[test]
    fn python_files() {
        let req = "# deps\nDjango==4.2.1  # web\nrequests[socks]==2.31.0 ; python_version > '3'\nflask>=2\n-r other.txt\n";
        assert_eq!(names(&parse("requirements-dev.txt", req).unwrap().1), ["PyPI:Django@4.2.1", "PyPI:requests@2.31.0"]);
        let pip = r#"{"default":{"jinja2":{"version":"==3.1.2"}},"develop":{"pytest":{"version":"==7.4.0"}}}"#;
        assert_eq!(names(&parse("Pipfile.lock", pip).unwrap().1), ["PyPI:jinja2@3.1.2", "PyPI:pytest@7.4.0"]);
    }

    #[test]
    fn go_files() {
        let m = "module x\n\ngo 1.22\n\nrequire github.com/a/b v1.2.3\n\nrequire (\n\tgolang.org/x/net v0.17.0 // indirect\n\tgithub.com/c/d v0.0.0-20230101-abcdef\n)\n";
        assert_eq!(names(&parse("go.mod", m).unwrap().1), ["Go:github.com/a/b@v1.2.3", "Go:github.com/c/d@v0.0.0-20230101-abcdef", "Go:golang.org/x/net@v0.17.0"]);
        let sum = "golang.org/x/net v0.17.0 h1:x=\ngolang.org/x/net v0.17.0/go.mod h1:y=\n";
        assert_eq!(names(&parse("go.sum", sum).unwrap().1), ["Go:golang.org/x/net@v0.17.0"]);
    }

    #[test]
    fn ruby_php_nuget() {
        let gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    nokogiri (1.15.4-x86_64-linux)\n      racc (~> 1.4)\n\nPLATFORMS\n  ruby\n";
        assert_eq!(names(&parse("Gemfile.lock", gem).unwrap().1), ["RubyGems:nokogiri@1.15.4", "RubyGems:rack@2.2.8"]);
        let comp = r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"7.4.0"}],"packages-dev":[{"name":"phpunit/phpunit","version":"v9.5.0"}]}"#;
        assert_eq!(names(&parse("composer.lock", comp).unwrap().1), ["Packagist:guzzlehttp/guzzle@7.4.0", "Packagist:phpunit/phpunit@9.5.0"]);
        let nu = r#"{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}}}}"#;
        assert_eq!(names(&parse("packages.lock.json", nu).unwrap().1), ["NuGet:Newtonsoft.Json@12.0.1"]);
    }

    #[test]
    fn java_build_files() {
        let gl = "# This is a Gradle generated file\ncom.fasterxml.jackson.core:jackson-databind:2.13.0=compileClasspath,runtimeClasspath\norg.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\nempty=annotationProcessor\n";
        assert_eq!(names(&parse("gradle.lockfile", gl).unwrap().1), ["Maven:com.fasterxml.jackson.core:jackson-databind@2.13.0", "Maven:org.apache.logging.log4j:log4j-core@2.14.1"]);
        let pom = r#"<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>2.6.1</version></parent>
  <version>1.0.0</version>
  <properties><log4j.version>2.14.1</log4j.version><jackson.version>2.13.0</jackson.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-dependencies</artifactId><version>2.6.1</version><type>pom</type><scope>import</scope></dependency>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${jackson.version}</version></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>[4.0,5.0)</version></dependency>
    <dependency><groupId>com.example</groupId><artifactId>self</artifactId><version>${project.version}</version></dependency>
  </dependencies>
</project>"#;
        assert_eq!(names(&parse("pom.xml", pom).unwrap().1), ["Maven:com.example:self@1.0.0", "Maven:com.fasterxml.jackson.core:jackson-databind@2.13.0", "Maven:org.apache.logging.log4j:log4j-core@2.14.1"]);
        // XXE: any DTD is refused outright, so an external entity is never resolved.
        let xxe = r#"<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]><project><dependencies><dependency><groupId>a</groupId><artifactId>&x;</artifactId><version>1</version></dependency></dependencies></project>"#;
        assert!(parse("pom.xml", xxe).unwrap_err().to_string().contains("DTD"));
    }

    #[test]
    fn sboms_and_purls() {
        let cdx = r#"{"bomFormat":"CycloneDX","components":[
            {"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
            {"purl":"pkg:npm/%40babel/core@7.23.0","components":[{"purl":"pkg:pypi/django@4.2.1"}]},
            {"purl":"pkg:deb/debian/openssl@1.1"}]}"#;
        assert_eq!(names(&parse("bom.json", cdx).unwrap().1), ["Maven:org.apache.logging.log4j:log4j-core@2.14.1", "PyPI:django@4.2.1", "npm:@babel/core@7.23.0"]);
        let sp = r#"{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:golang/golang.org/x/net@v0.17.0"}]}]}"#;
        assert_eq!(names(&parse("sbom.spdx.json", sp).unwrap().1), ["Go:golang.org/x/net@v0.17.0"]);
        assert!(parse("random.json", "{}").is_err());
        // hostile input must not panic: '%' before multi-byte UTF-8, truncated escapes
        assert_eq!(pct_decode("a%é%4"), "a%é%4");
        assert_eq!(pct_decode("%40x%2"), "@x%2");
        assert!(purl("pkg:npm/%E2%82@1").is_some());
        assert!(parse("notes.md", "hello").is_err());
    }

    #[test]
    fn scan_matches_library() {
        let dir = std::env::temp_dir().join(format!("gedik-scan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.db");
        let _ = std::fs::remove_file(&p);
        let c = db::open(&p).unwrap();
        c.execute("INSERT INTO vulns (id, title, severity, cvss, kev, source) VALUES ('CVE-1','log4shell','CRITICAL',10.0,1,'nvd')", []).unwrap();
        c.execute("INSERT INTO vulns (id, title, severity, cvss, source) VALUES ('CVE-2','other','MEDIUM',5.0,'nvd')", []).unwrap();
        c.execute("INSERT INTO vulns (id, title, severity, source) VALUES ('CVE-3','vague','HIGH','osv')", []).unwrap();
        let r = |id, eco, name, i, f, v| db::upsert_package(&c, id, "GHSA-x", &db::PackageRange { ecosystem: eco, name, introduced: i, fixed: f, versions: v, notice: "", symbols: "" }).unwrap();
        // log4j-style: several ranges; 2.14.1 sits in two of them -> the fix must
        // leave both, so the highest fixed version wins
        r("CVE-1", "Maven", "org.apache.logging.log4j:log4j-core", "2.0", "2.12.2", "");
        r("CVE-1", "Maven", "org.apache.logging.log4j:log4j-core", "2.13.0", "2.15.0", "");
        r("CVE-1", "Maven", "org.apache.logging.log4j:log4j-core", "2.0", "2.16.0", "");
        r("CVE-2", "PyPI", "Django", "4.0", "4.2.2", "");
        // advisories disagree (python-jose style): one fixed, one "last affected" -> no promised fix
        c.execute("INSERT INTO vulns (id, title, severity, source) VALUES ('CVE-4','jose','HIGH','nvd')", []).unwrap();
        r("CVE-4", "PyPI", "python-jose", "0", "3.4.0", "");
        db::upsert_package(&c, "CVE-4", "PYSEC-y", &db::PackageRange { ecosystem: "PyPI", name: "python_jose", introduced: "0", fixed: "> 3.5.0", versions: "", notice: "", symbols: "" }).unwrap();
        r("CVE-3", "PyPI", "django", "", "", "");
        let deps = vec![
            Dep::new("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1").unwrap(),
            Dep::new("PyPI", "django", "4.2.1").unwrap(),
            Dep::new("npm", "left-pad", "1.0.0").unwrap(),
            Dep::new("PyPI", "Python-Jose", "3.3.0").unwrap(),
        ];
        let rep = scan(&c, &deps).unwrap();
        assert_eq!(rep.findings[0].vuln.id, "CVE-1"); // KEV first
        assert_eq!(rep.findings[0].fix.as_deref(), Some("2.16.0"));
        let s = &rep.summary;
        assert_eq!((s.vulns, s.critical, s.high, s.medium, s.kev, s.unconfirmed, s.affected_deps), (3, 1, 1, 1, 1, 1, 3));
        let jose = rep.findings.iter().find(|f| f.vuln.id == "CVE-4").unwrap();
        assert_eq!(jose.fix, None);
        assert_eq!(jose.advisories, ["GHSA-x", "PYSEC-y"]);
        assert_eq!(rep.missing_ecosystems, ["npm"]);
        // upgrade plan: exploited package first, highest fix by ecosystem order
        let up: Vec<_> = rep.upgrades.iter().map(|u| (u.dep.name.as_str(), u.to.as_deref(), u.fixes, u.open, u.kev)).collect();
        assert_eq!(up, [("org.apache.logging.log4j:log4j-core", Some("2.16.0"), 1, 0, true), ("Python-Jose", None, 0, 1, false), ("django", Some("4.2.2"), 1, 0, false)]);
        assert!(fails(&rep, "kev") && fails(&rep, "high") && fails(&rep, "any"));
        // SARIF: one rule per vulnerability, one result per finding, GitHub severity
        let manifest = "org.apache.logging.log4j:log4j-core:2.14.1\ndjango==4.2.1\n";
        let sarif = crate::sarif::report(&[crate::sarif::Scanned { file: "./build/deps.txt", content: manifest, report: &rep }], "2026-12-17T10:00:00Z");
        assert_eq!(sarif["runs"].as_array().unwrap().len(), 1);
        assert_eq!(sarif["runs"][0]["properties"]["libraryLastSync"], "2026-12-17T10:00:00Z");
        let run = &sarif["runs"][0];
        assert_eq!(run["results"].as_array().unwrap().len(), rep.findings.len());
        let r0 = &run["results"][0];
        assert_eq!((r0["ruleId"].as_str(), r0["level"].as_str()), (Some("CVE-1"), Some("error")));
        assert_eq!(r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "build/deps.txt");
        assert_eq!(r0["locations"][0]["physicalLocation"]["region"]["startLine"], 1);
        let rule = &run["tool"]["driver"]["rules"][r0["ruleIndex"].as_u64().unwrap() as usize];
        assert_eq!((rule["id"].as_str(), rule["properties"]["security-severity"].as_str()), (Some("CVE-1"), Some("10.0")));
        assert!(r0["message"]["text"].as_str().unwrap().contains("Upgrade to 2.16.0"));
        let vague = run["results"].as_array().unwrap().iter().find(|r| r["ruleId"] == "CVE-3").unwrap();
        assert_eq!(vague["level"], "note");

        // stacks + "new since last time"
        init_tables(&c).unwrap();
        let id = save_stack(&c, "api", "test", "pom", &deps, None).unwrap();
        mark_seen(&c, id, &rep).unwrap();
        assert!(new_findings(&c).unwrap().is_empty());
        r("CVE-2", "Maven", "org.apache.logging.log4j:log4j-core", "2.14.0", "2.14.2", "");
        let fresh = new_findings(&c).unwrap();
        assert_eq!(fresh.len(), 1);
        assert_eq!((fresh[0].0.as_str(), fresh[0].1.vuln.id.as_str()), ("api", "CVE-2"));
        assert!(new_findings(&c).unwrap().is_empty());
        delete_stack(&c, id).unwrap();
        assert!(stacks(&c).unwrap().is_empty());
    }

    #[test]
    fn maintenance_notices_are_listed_apart() {
        let dir = std::env::temp_dir().join(format!("gedik-notice-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.db");
        let _ = std::fs::remove_file(&p);
        let c = db::open(&p).unwrap();
        let rng = |id: &str, name: &str, notice: &str| {
            c.execute("INSERT OR IGNORE INTO vulns (id, title, source) VALUES (?1, ?1, 'osv')", [id]).unwrap();
            db::upsert_package(&c, id, id, &db::PackageRange { ecosystem: "crates.io", name, introduced: "0.0.0-0", fixed: "", versions: "", notice, symbols: "" }).unwrap();
        };
        rng("RUSTSEC-1", "chrono", "unmaintained");
        rng("RUSTSEC-2", "lru", "unsound");
        rng("RUSTSEC-3", "zvariant", "unmaintained");
        // the same id also reached through a plain advisory: a vulnerability after all
        rng("RUSTSEC-3", "zvariant", "");
        let deps = ["chrono", "lru", "zvariant"].map(|n| Dep::new("crates.io", n, "1.0.0").unwrap());
        let rep = scan(&c, &deps).unwrap();
        let by = |id: &str| rep.findings.iter().find(|f| f.vuln.id == id).unwrap();
        assert!(by("RUSTSEC-1").is_notice() && !by("RUSTSEC-1").counted());
        assert_eq!(by("RUSTSEC-2").notice.as_deref(), Some("unsound"));
        assert!(by("RUSTSEC-2").counted());
        assert_eq!(by("RUSTSEC-3").notice, None);
        let s = &rep.summary;
        assert_eq!((s.vulns, s.notices, s.affected_deps), (2, 1, 2));
        assert_eq!(rep.findings.last().unwrap().vuln.id, "RUSTSEC-1"); // notices sort last
        let only_notice = scan(&c, &[Dep::new("crates.io", "chrono", "0.4.45").unwrap()]).unwrap();
        assert!(!fails(&only_notice, "any"));
        assert!(only_notice.upgrades.is_empty());
        // the plan picks the higher fix the ecosystem's way: 1.0.post1 > 1.0
        db::upsert_package(&c, "PYSEC-1", "PYSEC-1", &db::PackageRange { ecosystem: "PyPI", name: "beaker", introduced: "0", fixed: "1.6.5", versions: "", notice: "", symbols: "" }).unwrap();
        db::upsert_package(&c, "PYSEC-2", "PYSEC-2", &db::PackageRange { ecosystem: "PyPI", name: "beaker", introduced: "0", fixed: "1.6.5.post1", versions: "", notice: "", symbols: "" }).unwrap();
        c.execute("INSERT INTO vulns (id, title, source) VALUES ('PYSEC-1','a','osv'), ('PYSEC-2','b','osv')", []).unwrap();
        let py = scan(&c, &[Dep::new("PyPI", "beaker", "1.6.4").unwrap()]).unwrap();
        assert_eq!(py.upgrades[0].to.as_deref(), Some("1.6.5.post1"));
    }

    #[test]
    fn gedikignore_accepts_findings() {
        let dir = std::env::temp_dir().join(format!("gedik-ignore-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.db");
        let _ = std::fs::remove_file(&p);
        let c = db::open(&p).unwrap();
        c.execute("INSERT INTO vulns (id, title, source, severity) VALUES ('CVE-2099-9', 't', 'osv', 'HIGH')", []).unwrap();
        for name in ["lodash", "minimist"] {
            db::upsert_package(&c, "CVE-2099-9", "GHSA-aaaa-bbbb-cccc", &db::PackageRange { ecosystem: "npm", name, introduced: "0", fixed: "2.0.0", versions: "", notice: "", symbols: "" }).unwrap();
        }
        let deps = ["lodash", "minimist"].map(|n| Dep::new("npm", n, "1.0.0").unwrap());
        let fresh = || scan(&c, &deps).unwrap();
        let rules = |text: &str| crate::ignore::parse(".gedikignore", text).unwrap();

        // by the GHSA alias, one package: the other stays counted
        let mut rep = fresh();
        let r = rules("GHSA-aaaa-bbbb-cccc LoDash # test only");
        let mut used = vec![false];
        apply_ignores(&mut rep, &r, "2026-12-18", &mut used);
        assert!(used[0]);
        let lodash = rep.findings.iter().find(|f| f.dep.name == "lodash").unwrap();
        assert_eq!(lodash.ignored.as_deref(), Some("test only"));
        assert_eq!((rep.summary.vulns, rep.summary.affected_deps, rep.summary.ignored), (1, 1, 1));
        assert_eq!(rep.upgrades.len(), 1);
        assert!(fails(&rep, "high"));

        // the id alone covers every package: nothing left to fail on
        let mut rep = fresh();
        apply_ignores(&mut rep, &rules("cve-2099-9"), "2026-12-18", &mut [false]);
        assert_eq!((rep.summary.vulns, rep.summary.ignored), (0, 2));
        assert!(!fails(&rep, "any") && rep.upgrades.is_empty());

        // expired: no effect, not marked used
        let mut rep = fresh();
        let mut used = vec![false];
        apply_ignores(&mut rep, &rules("CVE-2099-9 until=2026-12-17"), "2026-12-18", &mut used);
        assert!(!used[0] && fails(&rep, "high") && rep.summary.ignored == 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn go_mod_applies_replace() {
        let m = "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.17.0\n\tgithub.com/a/b v1.0.0 // indirect\n\tgithub.com/c/d v2.1.0+incompatible\n\tgithub.com/e/f v1.4.0\n\tgithub.com/g/h v0.3.0\n)\n\nrequire github.com/single/line v1.2.3\n\nreplace golang.org/x/net => golang.org/x/net v0.23.0\n\nreplace (\n\tgithub.com/a/b => ../b\n\tgithub.com/e/f v1.3.0 => github.com/fork/f v1.3.1\n\tgithub.com/g/h v0.3.0 => github.com/fork/h v0.3.5\n)\n\nexclude github.com/x/y v1.0.0\n";
        let got: Vec<(String, String)> = go_mod(m).into_iter().map(|d| (d.name, d.version)).collect();
        let want: Vec<(String, String)> = [
            ("golang.org/x/net", "v0.23.0"),
            ("github.com/c/d", "v2.1.0+incompatible"),
            ("github.com/e/f", "v1.4.0"),
            ("github.com/fork/h", "v0.3.5"),
            ("github.com/single/line", "v1.2.3"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn composer_branches_are_not_versions() {
        let lock = r#"{"packages":[{"name":"symfony/http-kernel","version":"dev-main"},{"name":"guzzlehttp/guzzle","version":"7.4.x-dev"},{"name":"twig/twig","version":"v3.4.2"}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.6.0"}]}"#;
        let got: Vec<(String, String)> = composer_lock(lock).unwrap().into_iter().map(|d| (d.name, d.version)).collect();
        assert_eq!(got, [("twig/twig".to_string(), "3.4.2".to_string()), ("phpunit/phpunit".to_string(), "9.6.0".to_string())]);
    }

    #[test]
    fn sources_are_not_versions() {
        for v in ["git+ssh://git@github.com/a/b.git#abc", "file:../x", "link:../x", "github:a/b#main", "workspace:^1.0.0", "https://x/y.tgz", "../local"] {
            assert!(Dep::new("npm", "x", v).is_none(), "{v}");
        }
        let a = Dep::new("npm", "lodash-old", "npm:lodash@4.17.20").unwrap();
        assert_eq!((a.name.as_str(), a.version.as_str()), ("lodash", "4.17.20"));
        let a = Dep::new("npm", "h", "npm:@scope/pkg@1.0.0").unwrap();
        assert_eq!((a.name.as_str(), a.version.as_str()), ("@scope/pkg", "1.0.0"));
        // Debian epochs and ordinary versions stay
        assert_eq!(Dep::new("Debian", "libc6", "1:2.36-9").unwrap().version, "1:2.36-9");
        assert_eq!(Dep::new("Go", "x", "v0.0.0-20230101000000-abcdef123456").unwrap().version, "v0.0.0-20230101000000-abcdef123456");
    }

    #[test]
    fn findings_carry_the_vulnerable_functions() {
        let dir = std::env::temp_dir().join(format!("gedik-symbols-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = db::open(&dir.join("t.db")).unwrap();
        let rng = |id: &str, intro: &str, fixed: &str, symbols: &str| {
            c.execute("INSERT OR IGNORE INTO vulns (id) VALUES (?1)", params![id]).unwrap();
            db::upsert_package(&c, id, id, &db::PackageRange { ecosystem: "Go", name: "golang.org/x/net", introduced: intro, fixed, versions: "", notice: "", symbols }).unwrap();
        };
        // two ranges of one advisory naming different functions: both listed once
        rng("GO-1", "0", "0.17.0", "golang.org/x/net/http2.Server.ServeConn golang.org/x/net/http2.serverConn.serve");
        rng("GO-1", "0.18.0", "0.18.1", "golang.org/x/net/http2.serverConn.serve golang.org/x/net/html");
        rng("GO-2", "0", "0.20.0", "");
        let rep = scan(&c, &[Dep::new("Go", "golang.org/x/net", "v0.16.0").unwrap()]).unwrap();
        let by = |id: &str| rep.findings.iter().find(|f| f.vuln.id == id).unwrap();
        assert_eq!(by("GO-1").symbols, ["golang.org/x/net/http2.Server.ServeConn", "golang.org/x/net/http2.serverConn.serve"]);
        assert!(by("GO-2").symbols.is_empty());
        let rep = scan(&c, &[Dep::new("Go", "golang.org/x/net", "v0.18.0").unwrap()]).unwrap();
        assert_eq!(rep.findings.iter().find(|f| f.vuln.id == "GO-1").unwrap().symbols, ["golang.org/x/net/html", "golang.org/x/net/http2.serverConn.serve"]);
        let sarif = crate::sarif::report(&[crate::sarif::Scanned { file: "go.mod", content: "", report: &rep }], "");
        let msg = sarif["runs"][0]["results"].as_array().unwrap().iter().find(|r| r["ruleId"] == "GO-1").unwrap()["message"]["text"].as_str().unwrap().to_string();
        assert!(msg.ends_with("Vulnerable code: golang.org/x/net/html, golang.org/x/net/http2.serverConn.serve."), "{msg}");
        let many: Vec<String> = (0..8).map(|i| format!("f{i}")).collect();
        assert_eq!(crate::sarif::symbol_list(&many, 3), "f0, f1, f2 and 5 more");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn finds_manifests_in_a_tree() {
        let root = std::env::temp_dir().join(format!("gedik-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mk = |rel: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "").unwrap();
        };
        for f in [
            "web/package-lock.json", "web/package.json", "web/node_modules/x/package-lock.json",
            "svc/go.mod", "svc/go.sum", "tools/go.sum",
            "py/poetry.lock", "py/requirements.txt", "py2/requirements-dev.txt",
            "Cargo.lock", "target/release/Cargo.lock", ".git/x/Cargo.lock", "vendor/a/composer.lock",
            "out/gedik.cdx.json", "data/random.json", "docs/sbom.json", "java/pom.xml", "tests/b-26_utf8_bom.json", "rel/app-sbom.json",
        ] {
            mk(f);
        }
        let got: Vec<String> = find_manifests(&root, 100)
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(got, ["Cargo.lock", "docs/sbom.json", "java/pom.xml", "out/gedik.cdx.json", "py/poetry.lock", "py2/requirements-dev.txt", "rel/app-sbom.json", "svc/go.mod", "tools/go.sum", "web/package-lock.json"]);
        assert_eq!(find_manifests(&root, 2).len(), 2);
        std::fs::remove_dir_all(&root).ok();
    }
}
