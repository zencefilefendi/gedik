//! MITRE CWE (weaknesses) and CAPEC (attack patterns) catalogs. They turn a
//! bare "CWE-89" into the explanation layer: root cause, consequences, how it
//! is detected, how it is mitigated, and the step-by-step attack flow.
//!
//! The CSV exports pack structured lists into one cell, e.g.
//!   ::PHASE:Implementation:STRATEGY:Parameterization:DESCRIPTION:Use ...::PHASE:...
//! Records are separated by "::" and each record is a sequence of KEY:value
//! pairs from a known key set (values may themselves contain ':').

use super::Ctx;
use anyhow::Result;
use rusqlite::params;
use serde_json::{Map, Value};
use std::io::Read;

const CWE_URL: &str = "https://cwe.mitre.org/data/csv/1000.csv.zip";
const CAPEC_URL: &str = "https://capec.mitre.org/data/csv/1000.csv.zip";

/// Split a packed cell into records of (KEY, value) pairs. Repeated keys
/// (e.g. SCOPE:...:SCOPE:...) are kept in order.
pub fn records(cell: &str, keys: &[&str]) -> Vec<Vec<(String, String)>> {
    let mut out = Vec::new();
    for rec in cell.split("::") {
        let rec = rec.trim();
        if rec.is_empty() {
            continue;
        }
        // Find every position where one of `keys` followed by ':' starts at a
        // token boundary (start of record or right after ':').
        let mut marks: Vec<(usize, &str)> = Vec::new();
        for k in keys {
            let pat = format!("{k}:");
            let mut from = 0;
            while let Some(p) = rec[from..].find(&pat) {
                let at = from + p;
                if at == 0 || rec.as_bytes()[at - 1] == b':' {
                    marks.push((at, k));
                }
                from = at + pat.len();
            }
        }
        marks.sort_by_key(|m| m.0);
        let mut pairs = Vec::new();
        if marks.is_empty() || marks[0].0 != 0 {
            // Plain record without keys (CAPEC prerequisites, mitigations, ...)
            pairs.push((String::new(), rec.to_string()));
        } else {
            for (i, (at, k)) in marks.iter().enumerate() {
                let start = at + k.len() + 1;
                let end = marks.get(i + 1).map(|m| m.0 - 1).unwrap_or(rec.len());
                let val = if end > start { rec[start..end].trim() } else { "" };
                pairs.push((k.to_string(), val.to_string()));
            }
        }
        out.push(pairs);
    }
    out
}

/// Records -> JSON objects; repeated keys become arrays (lowercased keys).
fn to_json(recs: Vec<Vec<(String, String)>>, multi: &[&str]) -> Value {
    Value::Array(
        recs.into_iter()
            .map(|pairs| {
                if pairs.len() == 1 && pairs[0].0.is_empty() {
                    return Value::String(pairs[0].1.clone());
                }
                let mut m = Map::new();
                for (k, v) in pairs {
                    let key = k.to_lowercase().replace(' ', "_");
                    if multi.contains(&k.as_str()) {
                        let e = m.entry(key).or_insert_with(|| Value::Array(vec![]));
                        if let Value::Array(a) = e {
                            a.push(Value::String(v));
                        }
                    } else {
                        m.insert(key, Value::String(v));
                    }
                }
                Value::Object(m)
            })
            .collect(),
    )
}

fn plain_list(cell: &str) -> Value {
    Value::Array(
        cell.split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Value::String(s.to_string()))
            .collect(),
    )
}

fn unzip_first(path: &std::path::Path) -> Result<String> {
    let mut z = zip::ZipArchive::new(std::fs::File::open(path)?)?;
    let mut e = z.by_index(0)?;
    let mut s = String::new();
    e.read_to_string(&mut s)?;
    Ok(s)
}

pub fn sync(ctx: &Ctx) -> Result<(usize, usize)> {
    let mut n_cwe = 0;
    let mut n_capec = 0;
    ctx.report("MITRE CWE / CAPEC", "weakness catalog", -1.0);
    if let Some(p) = ctx.fetch(CWE_URL, "MITRE CWE / CAPEC", "CWE catalog")? {
        n_cwe = import_cwe(ctx, &unzip_first(&p)?)?;
        ctx.commit_meta();
    }
    ctx.report("MITRE CWE / CAPEC", "attack pattern catalog", -1.0);
    if let Some(p) = ctx.fetch(CAPEC_URL, "MITRE CWE / CAPEC", "CAPEC catalog")? {
        n_capec = import_capec(ctx, &unzip_first(&p)?)?;
        ctx.commit_meta();
    }
    ctx.report(
        "MITRE CWE / CAPEC",
        &format!("{n_cwe} weaknesses, {n_capec} attack patterns"),
        1.0,
    );
    Ok((n_cwe, n_capec))
}

fn import_cwe(ctx: &Ctx, csv_text: &str) -> Result<usize> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(csv_text.as_bytes());
    let h = rdr.headers()?.clone();
    let col = |name: &str| h.iter().position(|x| x.trim_start_matches('\'') == name);
    let c = |n: &str| col(n);
    let (id, name, abs, desc, ext, alt, cons, det, mit, ex, plat, capec, like) = (
        c("CWE-ID"), c("Name"), c("Weakness Abstraction"), c("Description"),
        c("Extended Description"), c("Alternate Terms"), c("Common Consequences"),
        c("Detection Methods"), c("Potential Mitigations"), c("Observed Examples"),
        c("Applicable Platforms"), c("Related Attack Patterns"), c("Likelihood of Exploit"),
    );
    ctx.conn.execute_batch("BEGIN; DELETE FROM cwe;")?;
    let mut n = 0;
    for rec in rdr.records() {
        let Ok(r) = rec else { continue };
        let g = |i: Option<usize>| i.and_then(|i| r.get(i)).unwrap_or("").to_string();
        let Ok(cid) = g(id).parse::<i64>() else { continue };
        let consequences = to_json(records(&g(cons), &["SCOPE", "IMPACT", "NOTE", "LIKELIHOOD"]), &["SCOPE", "IMPACT"]);
        let detection = to_json(records(&g(det), &["METHOD", "DESCRIPTION", "EFFECTIVENESS", "EFFECTIVENESS NOTES", "DETECTION METHOD ID"]), &[]);
        let mitigations = to_json(records(&g(mit), &["PHASE", "STRATEGY", "DESCRIPTION", "EFFECTIVENESS", "EFFECTIVENESS NOTES", "MITIGATION ID"]), &["PHASE"]);
        let examples = to_json(records(&g(ex), &["REFERENCE", "DESCRIPTION", "LINK"]), &[]);
        let alt_terms = to_json(records(&g(alt), &["TERM", "DESCRIPTION"]), &[]);
        let platforms = to_json(
            records(&g(plat), &["LANGUAGE NAME", "LANGUAGE CLASS", "LANGUAGE PREVALENCE", "TECHNOLOGY NAME", "TECHNOLOGY CLASS", "TECHNOLOGY PREVALENCE", "OPERATING SYSTEM CLASS", "OPERATING SYSTEM NAME", "OPERATING SYSTEM PREVALENCE", "ARCHITECTURE CLASS", "ARCHITECTURE NAME", "ARCHITECTURE PREVALENCE"]),
            &[],
        );
        let capec_ids: Vec<String> = g(capec)
            .split("::")
            .map(str::trim)
            .filter(|s| s.parse::<i64>().is_ok())
            .map(str::to_string)
            .collect();
        ctx.conn.execute(
            "INSERT OR REPLACE INTO cwe (id, name, abstraction, description, extended, alt_terms,
                consequences, mitigations, detection, examples, platforms, capec, likelihood)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                cid, g(name), g(abs), g(desc), g(ext), alt_terms.to_string(),
                consequences.to_string(), mitigations.to_string(), detection.to_string(),
                examples.to_string(), platforms.to_string(), capec_ids.join(" "), g(like),
            ],
        )?;
        n += 1;
    }
    ctx.conn.execute_batch("COMMIT")?;
    Ok(n)
}

fn import_capec(ctx: &Ctx, csv_text: &str) -> Result<usize> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(csv_text.as_bytes());
    let h = rdr.headers()?.clone();
    let col = |name: &str| h.iter().position(|x| x.trim_start_matches('\'') == name);
    let (id, name, desc, like, sev, flow, pre, skills, mit, ex) = (
        col("ID"), col("Name"), col("Description"), col("Likelihood Of Attack"),
        col("Typical Severity"), col("Execution Flow"), col("Prerequisites"),
        col("Skills Required"), col("Mitigations"), col("Example Instances"),
    );
    let tax = col("Taxonomy Mappings");
    ctx.conn.execute_batch("BEGIN; DELETE FROM capec;")?;
    let mut n = 0;
    for rec in rdr.records() {
        let Ok(r) = rec else { continue };
        let g = |i: Option<usize>| i.and_then(|i| r.get(i)).unwrap_or("").to_string();
        let Ok(cid) = g(id).parse::<i64>() else { continue };
        let flow_v = to_json(records(&g(flow), &["STEP", "PHASE", "DESCRIPTION", "TECHNIQUE"]), &["TECHNIQUE"]);
        let skills_v = to_json(records(&g(skills), &["SKILL", "LEVEL"]), &[]);
        // "TAXONOMY NAME:ATTACK:ENTRY ID:1190:ENTRY NAME:..." -> T1190
        let attack: Vec<String> = records(&g(tax), &["TAXONOMY NAME", "ENTRY ID", "ENTRY NAME", "MAPPING FIT"])
            .into_iter()
            .filter(|r| r.iter().any(|(k, v)| k == "TAXONOMY NAME" && v == "ATTACK"))
            .filter_map(|r| r.into_iter().find(|(k, _)| k == "ENTRY ID").map(|(_, v)| format!("T{}", v.trim_start_matches('T'))))
            .collect();
        ctx.conn.execute(
            "INSERT OR REPLACE INTO capec (id, name, description, likelihood, severity, flow,
                prerequisites, skills, mitigations, examples, attack)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                cid, g(name), g(desc), g(like), g(sev), flow_v.to_string(),
                plain_list(&g(pre)).to_string(), skills_v.to_string(),
                plain_list(&g(mit)).to_string(), plain_list(&g(ex)).to_string(), attack.join(" "),
            ],
        )?;
        n += 1;
    }
    ctx.conn.execute_batch("COMMIT")?;
    Ok(n)
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_mitigations() {
        let cell = "::PHASE:Architecture and Design:STRATEGY:Parameterization:DESCRIPTION:Use structured mechanisms: e.g. prepared statements.::PHASE:Implementation:PHASE:Operation:DESCRIPTION:Validate.::";
        let v = to_json(records(cell, &["PHASE", "STRATEGY", "DESCRIPTION"]), &["PHASE"]);
        assert_eq!(v[0]["strategy"], "Parameterization");
        assert_eq!(v[0]["description"], "Use structured mechanisms: e.g. prepared statements.");
        assert_eq!(v[1]["phase"][1], "Operation");
    }
    #[test]
    fn parse_flow() {
        let cell = "::STEP:1:PHASE:Explore:DESCRIPTION:[Survey] Spider.:TECHNIQUE:Spider web sites:TECHNIQUE:Sniff with WireShark.::";
        let v = to_json(records(cell, &["STEP", "PHASE", "DESCRIPTION", "TECHNIQUE"]), &["TECHNIQUE"]);
        assert_eq!(v[0]["step"], "1");
        assert_eq!(v[0]["technique"][1], "Sniff with WireShark.");
    }
    #[test]
    fn links_keep_colons() {
        let cell = "::REFERENCE:CVE-2024-6847:DESCRIPTION:SQL injection:LINK:https://www.cve.org/CVERecord?id=CVE-2024-6847::";
        let v = to_json(records(cell, &["REFERENCE", "DESCRIPTION", "LINK"]), &[]);
        assert_eq!(v[0]["link"], "https://www.cve.org/CVERecord?id=CVE-2024-6847");
    }
}
