//! `gedik scan --sarif`: a scan report as SARIF 2.1.0, the format GitHub code
//! scanning (and most CI dashboards) read. One rule per vulnerability, one
//! result per (dependency, vulnerability), located on the manifest line that
//! names the dependency when it can be found.

use crate::scan::{Finding, Report};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const INFO_URI: &str = "https://github.com/zencefilefendi/gedik";

/// GitHub maps security-severity to critical (>= 9), high (>= 7), medium
/// (>= 4) and low; without a CVSS score the advisory's own rating decides.
fn security_severity(f: &Finding) -> Option<String> {
    if let Some(c) = f.vuln.cvss.filter(|c| *c > 0.0) {
        return Some(format!("{c:.1}"));
    }
    let s = match f.vuln.severity.as_str() {
        "CRITICAL" => 9.5,
        "HIGH" => 8.0,
        "MEDIUM" => 5.5,
        "LOW" => 2.0,
        _ => return None,
    };
    Some(format!("{s:.1}"))
}

fn level(f: &Finding) -> &'static str {
    // an accepted finding keeps its real level; the suppression says it is accepted
    if f.unconfirmed || f.is_notice() {
        return "note";
    }
    if f.vuln.kev {
        return "error";
    }
    match f.vuln.severity.as_str() {
        "CRITICAL" | "HIGH" => "error",
        "LOW" => "note",
        _ => "warning",
    }
}

fn help_uri(id: &str) -> String {
    if id.starts_with("CVE-") {
        format!("https://nvd.nist.gov/vuln/detail/{id}")
    } else {
        format!("https://osv.dev/vulnerability/{id}")
    }
}

/// 1-based line of the manifest that names `name` (version on the same or
/// one of the next lines preferred: lockfiles put them close together).
pub fn locate(content: &str, name: &str, version: &str) -> Option<usize> {
    let short = name.rsplit([':', '/']).next().unwrap_or(name);
    let lines: Vec<&str> = content.lines().collect();
    let names = |l: &str| {
        let l = l.to_lowercase();
        [name, short].iter().any(|n| {
            let n = n.to_lowercase();
            l.match_indices(&n).any(|(i, _)| {
                let before = l[..i].chars().last();
                let after = l[i + n.len()..].chars().next();
                let edge = |c: Option<char>| c.is_none_or(|c| !(c.is_alphanumeric() || c == '-' || c == '_' || c == '.'));
                edge(before) && edge(after)
            })
        })
    };
    let mut first = None;
    for (i, l) in lines.iter().enumerate() {
        if !names(l) {
            continue;
        }
        first.get_or_insert(i + 1);
        if !version.is_empty() && lines[i..(i + 5).min(lines.len())].iter().any(|n| n.contains(version)) {
            return Some(i + 1);
        }
    }
    first
}

fn message(f: &Finding) -> String {
    let d = &f.dep;
    let what = if f.vuln.title.is_empty() { f.vuln.id.clone() } else { format!("{}: {}", f.vuln.id, f.vuln.title) };
    let mut m = format!("{} {} ({}) is affected by {what}.", d.name, d.version, d.ecosystem);
    if f.is_notice() {
        m = format!("{} {} ({}): {what} (maintenance notice, not a vulnerability).", d.name, d.version, d.ecosystem);
    } else if f.unconfirmed {
        m.push_str(" The advisory gives no version data: check by hand.");
    } else if let Some(x) = &f.fix {
        m.push_str(&format!(" Upgrade to {x} or later."));
    } else {
        m.push_str(" No fixed version is known yet.");
    }
    if f.vuln.kev {
        m.push_str(" Exploited in the wild (CISA KEV).");
    }
    if !f.symbols.is_empty() {
        m.push_str(&format!(" Vulnerable code: {}.", symbol_list(&f.symbols, 5)));
    }
    m
}

/// The first `n` names, then "and N more".
pub fn symbol_list(symbols: &[String], n: usize) -> String {
    let mut s = symbols.iter().take(n).cloned().collect::<Vec<_>>().join(", ");
    if symbols.len() > n {
        s.push_str(&format!(" and {} more", symbols.len() - n));
    }
    s
}

/// One scanned manifest: its path as given on the command line, its text
/// (for line numbers) and the report.
pub struct Scanned<'a> {
    pub file: &'a str,
    pub content: &'a str,
    pub report: &'a Report,
}

/// All manifests of one `gedik scan` in a single SARIF run (GitHub rejects
/// several runs of the same tool in one upload). Paths are reported
/// relative, with '/'. `last_sync` is the library's, for freshness.
pub fn report(scans: &[Scanned], last_sync: &str) -> Value {
    let mut rules: BTreeMap<&str, Value> = BTreeMap::new();
    for f in scans.iter().flat_map(|s| &s.report.findings) {
        rules.entry(&f.vuln.id).or_insert_with(|| {
            let mut props = json!({
                "tags": ["security", if f.is_notice() { "maintenance" } else { "vulnerability" }, f.dep.ecosystem.clone()],
                "precision": if f.unconfirmed { "low" } else { "high" },
            });
            if let Some(s) = security_severity(f) {
                props["security-severity"] = json!(s);
            }
            let summary = if f.vuln.summary.is_empty() { f.vuln.title.clone() } else { f.vuln.summary.clone() };
            json!({
                "id": f.vuln.id,
                "shortDescription": { "text": if f.vuln.title.is_empty() { f.vuln.id.clone() } else { f.vuln.title.clone() } },
                "fullDescription": { "text": summary },
                "helpUri": help_uri(&f.vuln.id),
                "help": { "text": format!("{}\n\nSee {} and `gedik show {}`.", summary, help_uri(&f.vuln.id), f.vuln.id) },
                "properties": props,
            })
        });
    }
    let index: BTreeMap<&str, usize> = rules.keys().enumerate().map(|(i, k)| (*k, i)).collect();
    let results: Vec<Value> = scans
        .iter()
        .flat_map(|s| s.report.findings.iter().map(move |f| (s, f)))
        .map(|(s, f)| {
            let uri = s.file.trim_start_matches("./").replace('\\', "/");
            let mut loc = json!({ "physicalLocation": { "artifactLocation": { "uri": uri } } });
            if let Some(line) = locate(s.content, &f.dep.name, &f.dep.version) {
                loc["physicalLocation"]["region"] = json!({ "startLine": line });
            }
            let mut result = json!({
                "ruleId": f.vuln.id,
                "ruleIndex": index[f.vuln.id.as_str()],
                "level": level(f),
                "message": { "text": message(f) },
                "locations": [loc],
                "partialFingerprints": {
                    "gedik/dependency/v1": format!("{uri}:{}:{}:{}:{}", f.dep.ecosystem, f.dep.name, f.dep.version, f.vuln.id),
                },
                "properties": {
                    "package": f.dep.name, "version": f.dep.version, "ecosystem": f.dep.ecosystem,
                    "fixedIn": f.fix, "kev": f.vuln.kev, "epss": f.vuln.epss, "notice": f.notice,
                    "unconfirmed": f.unconfirmed, "advisories": f.advisories, "symbols": f.symbols,
                },
            });
            if let Some(reason) = &f.ignored {
                let why = if reason.is_empty() { "Accepted in .gedikignore".to_string() } else { format!("Accepted in .gedikignore: {reason}") };
                result["suppressions"] = json!([{ "kind": "external", "status": "accepted", "justification": why }]);
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "Gedik",
                "version": env!("CARGO_PKG_VERSION"),
                "semanticVersion": env!("CARGO_PKG_VERSION"),
                "informationUri": INFO_URI,
                "rules": rules.into_values().collect::<Vec<_>>(),
            }},
            "results": results,
            "properties": {
                "libraryLastSync": last_sync,
                "manifests": scans.iter().map(|s| json!({ "file": s.file, "summary": s.report.summary })).collect::<Vec<_>>(),
            },
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locates_dependency_lines() {
        let cargo = "[[package]]\nname = \"zip\"\nversion = \"2.6.1\"\n\n[[package]]\nname = \"zip2\"\nversion = \"1.0\"\n";
        assert_eq!(locate(cargo, "zip", "2.6.1"), Some(2));
        assert_eq!(locate(cargo, "zip2", "1.0"), Some(6));
        let req = "django-rest-framework==3.0\ndjango==4.2.1\n";
        assert_eq!(locate(req, "django", "4.2.1"), Some(2));
        let pom = "<dependency>\n  <groupId>org.apache.logging.log4j</groupId>\n  <artifactId>log4j-core</artifactId>\n  <version>2.14.1</version>\n</dependency>";
        assert_eq!(locate(pom, "org.apache.logging.log4j:log4j-core", "2.14.1"), Some(3));
        assert_eq!(locate("nothing here", "zip", "1"), None);
        // a later block with the right version wins over an earlier name-only match
        let two = "name = \"syn\"\nversion = \"1.0.109\"\n\nname = \"other\"\nversion = \"0\"\nname = \"syn\"\nversion = \"2.0.1\"\n";
        assert_eq!(locate(two, "syn", "2.0.1"), Some(6));
    }
}
