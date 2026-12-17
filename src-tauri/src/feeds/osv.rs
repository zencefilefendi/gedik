//! OSV.dev bulk exports — GitHub Security Advisories and the language
//! ecosystems' own databases (PyPA, RustSec, Go vulndb, ...). They add the
//! affected *packages* with their *fixed versions* (what to upgrade to), and
//! advisories that never got a CVE id.

use super::{Batch, Ctx};
use crate::db::{self, VulnIn};
use anyhow::Result;
use serde_json::{json, Value};
use std::io::Read;

pub const ECOSYSTEMS: &[&str] = &[
    "PyPI", "npm", "Maven", "Go", "crates.io", "NuGet", "Packagist", "RubyGems", "Pub", "Hex",
    "Hackage", "CRAN", "SwiftURL", "GitHub Actions", "Julia", "opam", "VSCode",
];

pub fn sync(ctx: &Ctx, ecosystems: &[String]) -> Result<usize> {
    let mut total = 0;
    let n = ecosystems.len().max(1) as f64;
    for (i, eco) in ecosystems.iter().enumerate() {
        if ctx.cancelled() {
            break;
        }
        let url = format!(
            "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip",
            eco.replace(' ', "%20")
        );
        ctx.report("OSV / GitHub Advisories", eco, i as f64 / n);
        let Some(path) = ctx.fetch(&url, "OSV / GitHub Advisories", eco)? else {
            continue;
        };
        total += import_zip(ctx, &path, eco)?;
        ctx.commit_meta();
    }
    ctx.report("OSV / GitHub Advisories", &format!("{total} package advisories"), 1.0);
    Ok(total)
}

fn import_zip(ctx: &Ctx, path: &std::path::Path, eco: &str) -> Result<usize> {
    let f = std::fs::File::open(path)?;
    let mut z = zip::ZipArchive::new(std::io::BufReader::new(f))?;
    // Re-import this ecosystem's package rows from scratch.
    ctx.conn.execute(
        "DELETE FROM packages WHERE ecosystem = ?1",
        [eco],
    )?;
    let mut b = Batch::begin(ctx.conn, 3000)?;
    let mut n = 0;
    let len = z.len();
    let mut buf = String::new();
    for i in 0..len {
        let mut e = match z.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        // zip 9 validates entry names; skip an entry whose name it rejects.
        let Ok(name) = e.name().map(|n| n.to_string()) else { continue };
        // Malicious-package reports are not vulnerabilities in code you run.
        if name.starts_with("MAL-") || !name.ends_with(".json") {
            continue;
        }
        buf.clear();
        if e.read_to_string(&mut buf).is_err() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&buf) else { continue };
        if v["withdrawn"].is_string() {
            continue;
        }
        n += import_entry(ctx, &v, eco)?;
        b.tick()?;
        if i % 2000 == 0 {
            ctx.report("OSV / GitHub Advisories", &format!("{eco} — {i}/{len}"), -1.0);
        }
    }
    b.commit()?;
    Ok(n)
}

fn import_entry(ctx: &Ctx, v: &Value, eco: &str) -> Result<usize> {
    let osv_id = v["id"].as_str().unwrap_or("").to_string();
    let aliases: Vec<String> = v["aliases"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let mut cves: Vec<String> = aliases.iter().filter(|a| a.starts_with("CVE-")).cloned().collect();
    if osv_id.starts_with("CVE-") {
        cves.push(osv_id.clone());
    }
    // Advisory without CVE: give it a stable canonical id (GHSA preferred).
    let canonical = if cves.is_empty() {
        let ghsa = if osv_id.starts_with("GHSA-") {
            Some(osv_id.clone())
        } else {
            aliases.iter().find(|a| a.starts_with("GHSA-")).cloned()
        };
        vec![ghsa.unwrap_or_else(|| osv_id.clone())]
    } else {
        cves
    };

    let summary = v["summary"].as_str().unwrap_or("").trim().to_string();
    let details = v["details"].as_str().unwrap_or("").trim().to_string();
    let description = match (summary.is_empty(), details.is_empty()) {
        (false, false) if !details.starts_with(&summary) => format!("{summary}. {details}"),
        (_, false) => details.clone(),
        _ => summary.clone(),
    };

    // Severity: CVSS vector -> computed base score; else GHSA's label.
    let mut cvss: Option<f64> = None;
    let mut vector = String::new();
    let mut version = String::new();
    if let Some(sev) = v["severity"].as_array() {
        for s in sev {
            let score = s["score"].as_str().unwrap_or("");
            if score.starts_with("CVSS:3") {
                cvss = cvss3_base(score);
                vector = score.to_string();
                version = score[5..8].to_string();
                break;
            } else if score.starts_with("CVSS:4") && vector.is_empty() {
                vector = score.to_string();
                version = "4.0".into();
            }
        }
    }
    let mut severity = cvss.map(|s| super::nvd::sev_from_score(s).to_string()).unwrap_or_default();
    if severity.is_empty() {
        severity = match v["database_specific"]["severity"].as_str().unwrap_or("").to_uppercase().as_str() {
            "MODERATE" => "MEDIUM".into(),
            s @ ("CRITICAL" | "HIGH" | "MEDIUM" | "LOW") => s.into(),
            _ => String::new(),
        };
    }
    let cwes: Vec<String> = v["database_specific"]["cwe_ids"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let refs: Vec<Value> = v["references"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(60)
                .map(|r| json!({ "url": r["url"], "tags": [r["type"].as_str().unwrap_or("WEB")], "source": "osv" }))
                .collect()
        })
        .unwrap_or_default();

    let mut pkgs: Vec<Range> = Vec::new();
    let mut first_pkg = String::new();
    if let Some(aff) = v["affected"].as_array() {
        for a in aff {
            let pe = a["package"]["ecosystem"].as_str().unwrap_or(eco).to_string();
            let pn = a["package"]["name"].as_str().unwrap_or("").to_string();
            if pn.is_empty() {
                continue;
            }
            if first_pkg.is_empty() {
                first_pkg = pn.clone();
            }
            let notice = a["database_specific"]["informational"].as_str().unwrap_or("").to_string();
            let symbols = symbols(&a["ecosystem_specific"]);
            let before = pkgs.len();
            for r in a["ranges"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
                if r["type"].as_str() == Some("GIT") {
                    continue; // commit hashes, not versions
                }
                for (intro, fixed) in segments(r["events"].as_array().map(Vec::as_slice).unwrap_or(&[])) {
                    pkgs.push(Range { ecosystem: pe.clone(), name: pn.clone(), introduced: intro, fixed, versions: String::new(), notice: notice.clone(), symbols: symbols.clone() });
                }
            }
            if pkgs.len() == before {
                // No usable range: keep the explicit version list when there is one
                // (an empty list means "unknown", which the scanner reports as such).
                let versions: Vec<&str> = a["versions"].as_array().map(|l| l.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                pkgs.push(Range { ecosystem: pe, name: pn, introduced: String::new(), fixed: String::new(), versions: versions.join(" "), notice, symbols });
            }
        }
    }

    let mut written = 0;
    for id in &canonical {
        let vin = VulnIn {
            id: id.clone(),
            description: description.clone(),
            published: super::norm_date(v["published"].as_str().unwrap_or("")),
            modified: super::norm_date(v["modified"].as_str().unwrap_or("")),
            status: "OSV".into(),
            cvss,
            cvss_vector: vector.clone(),
            cvss_version: version.clone(),
            severity: severity.clone(),
            vendor: eco.to_string(),
            product: first_pkg.clone(),
            cwes: cwes.clone(),
            cpes: vec![],
            refs: refs.clone(),
            affected: vec![],
            aliases: {
                let mut a = aliases.clone();
                a.push(osv_id.clone());
                a.retain(|x| x != id);
                a.sort();
                a.dedup();
                a
            },
            kev_name: String::new(),
            alt_title: summary.clone(),
            source: "osv".into(),
        };
        if id.starts_with("CVE-") {
            // NVD stays authoritative for CVEs; only create the row if NVD lacks it,
            // and remember the advisory's short summary + aliases.
            if !db::insert_vuln_if_missing(ctx.conn, &vin)? {
                ctx.conn.execute(
                    "UPDATE vulns SET
                        aliases = TRIM(aliases || ' ' || ?2),
                        cwes = CASE WHEN cwes = '' OR cwes LIKE 'NVD-%' THEN ?3 ELSE cwes END,
                        cvss = COALESCE(cvss, ?4),
                        severity = CASE WHEN severity = '' THEN ?5 ELSE severity END
                     WHERE id = ?1 AND instr(aliases, ?6) = 0",
                    rusqlite::params![id, vin.aliases.join(" "), cwes.join(" "), cvss, severity, osv_id],
                )?;
            }
            if !summary.is_empty() {
                ctx.conn.execute(
                    "UPDATE vulns SET alt_title = ?2 WHERE id = ?1 AND alt_title = ''",
                    rusqlite::params![id, summary],
                )?;
            }
        } else {
            db::upsert_vuln(ctx.conn, &vin)?;
        }
        for r in &pkgs {
            let range = db::PackageRange { ecosystem: &r.ecosystem, name: &r.name, introduced: &r.introduced, fixed: &r.fixed, versions: &r.versions, notice: &r.notice, symbols: &r.symbols };
            db::upsert_package(ctx.conn, id, &osv_id, &range)?;
            written += 1;
        }
    }
    Ok(written)
}

/// CVSS v3.x base score from a vector string (FIRST specification).
struct Range {
    ecosystem: String,
    name: String,
    introduced: String,
    fixed: String,
    versions: String,
    /// RustSec "informational" kind: unmaintained, unsound or notice.
    notice: String,
    /// The vulnerable functions, space separated (see `symbols`).
    symbols: String,
}

/// The code an advisory names as vulnerable, when it does: Go
/// (`imports[].path` + `symbols`, as "path.Symbol", or the bare path when
/// the whole package is affected) and RustSec (`affects.functions`).
/// Space separated; empty when the advisory does not say.
fn symbols(es: &Value) -> String {
    let mut out: Vec<String> = Vec::new();
    for imp in es["imports"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let Some(path) = imp["path"].as_str() else { continue };
        let syms: Vec<&str> = imp["symbols"].as_array().map(|l| l.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        if syms.is_empty() {
            out.push(path.to_string());
        } else {
            out.extend(syms.iter().map(|s| format!("{path}.{s}")));
        }
    }
    for f in es["affects"]["functions"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        if let Some(f) = f.as_str() {
            out.push(f.to_string());
        }
    }
    out.retain(|s| !s.is_empty() && !s.contains(char::is_whitespace));
    out.dedup();
    out.join(" ")
}

/// Split an OSV range's events into (introduced, fixed) segments. A segment
/// closed by `last_affected: X` gets fixed = "> X"; one never closed gets
/// fixed = "" (no fix). Events are in order per the OSV schema.
fn segments(events: &[Value]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut open: Option<String> = None;
    for e in events {
        if let Some(x) = e["introduced"].as_str() {
            if let Some(start) = open.take() {
                out.push((start, String::new()));
            }
            open = Some(x.to_string());
        } else if let Some(x) = e["fixed"].as_str() {
            out.push((open.take().unwrap_or_default(), x.to_string()));
        } else if let Some(x) = e["last_affected"].as_str() {
            out.push((open.take().unwrap_or_default(), format!("> {x}")));
        }
    }
    if let Some(start) = open {
        out.push((start, String::new()));
    }
    out
}

pub fn cvss3_base(vector: &str) -> Option<f64> {
    let mut m = std::collections::HashMap::new();
    for part in vector.split('/').skip(1) {
        let (k, v) = part.split_once(':')?;
        m.insert(k, v);
    }
    let av = match *m.get("AV")? { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, _ => return None };
    let ac = match *m.get("AC")? { "L" => 0.77, "H" => 0.44, _ => return None };
    let ui = match *m.get("UI")? { "N" => 0.85, "R" => 0.62, _ => return None };
    let changed = *m.get("S")? == "C";
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        Some(match *m.get(k)? { "H" => 0.56, "L" => 0.22, "N" => 0.0, _ => return None })
    };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let expl = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if changed { (1.08 * (impact + expl)).min(10.0) } else { (impact + expl).min(10.0) };
    Some(roundup(raw))
}

fn roundup(x: f64) -> f64 {
    let i = (x * 100000.0).round() as i64;
    if i % 10000 == 0 {
        i as f64 / 100000.0
    } else {
        ((i / 10000) as f64 + 1.0) / 10.0
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn range_segments() {
        use serde_json::json;
        let seg = |e: serde_json::Value| super::segments(e.as_array().unwrap());
        let s = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(seg(json!([{"introduced": "0"}, {"fixed": "1.2"}])), [s("0", "1.2")]);
        assert_eq!(
            seg(json!([{"introduced": "1.0"}, {"fixed": "1.4"}, {"introduced": "2.0"}, {"fixed": "2.3"}])),
            [s("1.0", "1.4"), s("2.0", "2.3")]
        );
        assert_eq!(seg(json!([{"introduced": "3.0"}, {"last_affected": "3.1"}])), [s("3.0", "> 3.1")]);
        assert_eq!(seg(json!([{"introduced": "5.0"}])), [s("5.0", "")]);
        assert_eq!(seg(json!([{"introduced": "1"}, {"introduced": "2"}, {"fixed": "3"}])), [s("1", ""), s("2", "3")]);
    }

    #[test]
    fn cvss() {
        assert_eq!(super::cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some(10.0));
        assert_eq!(super::cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(super::cvss3_base("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:L"), Some(8.5));
        assert_eq!(super::cvss3_base("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(8.1));
    }

    #[test]
    fn symbols_from_go_and_rustsec() {
        let go = serde_json::json!({"imports": [
            {"path": "golang.org/x/net/http2", "symbols": ["Server.ServeConn", "serverConn.serve"]},
            {"path": "golang.org/x/net/html"}
        ]});
        assert_eq!(super::symbols(&go), "golang.org/x/net/http2.Server.ServeConn golang.org/x/net/http2.serverConn.serve golang.org/x/net/html");
        let rs = serde_json::json!({"affects": {"functions": ["tokio::sync::oneshot::Receiver::close"], "os": [], "arch": []}});
        assert_eq!(super::symbols(&rs), "tokio::sync::oneshot::Receiver::close");
        assert_eq!(super::symbols(&serde_json::json!({"affects": {"functions": []}})), "");
        assert_eq!(super::symbols(&serde_json::Value::Null), "");
    }
}
