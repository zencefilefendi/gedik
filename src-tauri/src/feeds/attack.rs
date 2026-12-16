//! MITRE ATT&CK (Enterprise, Mobile, ICS) techniques + mitigations, and the
//! Center for Threat-Informed Defense KEV -> ATT&CK mappings. Together with
//! CAPEC's ATT&CK taxonomy mapping this answers "what does an attacker do
//! with this bug, and how is that detected?"

use super::{Batch, Ctx};
use anyhow::Result;
use rusqlite::params;
use serde_json::Value;
use std::collections::HashMap;

const DOMAINS: &[(&str, &str)] = &[
    ("enterprise", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"),
    ("mobile", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json"),
    ("ics", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"),
];
const KEV_MAPS: &[&str] = &[
    "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json",
    "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/kev/attack-16.1/kev-07.28.2025/mobile/kev-07.28.2025_attack-16.1-mobile.json",
];

fn ext_id(o: &Value) -> Option<(String, String)> {
    o["external_references"].as_array()?.iter().find_map(|r| {
        let src = r["source_name"].as_str()?;
        if src.starts_with("mitre") {
            Some((r["external_id"].as_str()?.to_string(), r["url"].as_str().unwrap_or("").to_string()))
        } else {
            None
        }
    })
}

fn truthy(v: &Value) -> bool {
    v.as_bool().unwrap_or(false) || v.as_str() == Some("True")
}

pub fn sync(ctx: &Ctx) -> Result<usize> {
    let mut n = 0;
    for (domain, url) in DOMAINS {
        if ctx.cancelled() {
            break;
        }
        ctx.report("MITRE ATT&CK", &format!("{domain} matrix"), -1.0);
        let Some(path) = ctx.fetch(url, "MITRE ATT&CK", &format!("ATT&CK {domain}"))? else { continue };
        let v: Value = serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(&path)?))?;
        let objs = v["objects"].as_array().cloned().unwrap_or_default();
        let mut stix_to_t: HashMap<String, String> = HashMap::new();
        let mut mitig: HashMap<String, (String, String, String)> = HashMap::new();
        let b = Batch::begin(ctx.conn, usize::MAX)?;
        let before = n;
        ctx.conn.execute("DELETE FROM attack WHERE domain = ?1", [domain])?;
        for o in &objs {
            if truthy(&o["revoked"]) || truthy(&o["x_mitre_deprecated"]) {
                continue;
            }
            match o["type"].as_str() {
                Some("attack-pattern") => {
                    let Some((tid, turl)) = ext_id(o) else { continue };
                    stix_to_t.insert(o["id"].as_str().unwrap_or("").to_string(), tid.clone());
                    let tactics: Vec<String> = o["kill_chain_phases"].as_array().map(|a| a.iter().filter_map(|p| p["phase_name"].as_str().map(str::to_string)).collect()).unwrap_or_default();
                    let platforms: Vec<String> = o["x_mitre_platforms"].as_array().map(|a| a.iter().filter_map(|p| p.as_str().map(str::to_string)).collect()).unwrap_or_default();
                    ctx.conn.execute(
                        "INSERT OR REPLACE INTO attack (id, name, domain, tactics, platforms, description, detection, url, sub)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                        params![tid, o["name"].as_str().unwrap_or(""), domain, tactics.join(" "), platforms.join(", "),
                            clean(o["description"].as_str().unwrap_or("")), clean(o["x_mitre_detection"].as_str().unwrap_or("")),
                            turl, truthy(&o["x_mitre_is_subtechnique"]) as i64],
                    )?;
                    n += 1;
                }
                Some("course-of-action") => {
                    let (mid, _) = ext_id(o).unwrap_or_default();
                    mitig.insert(o["id"].as_str().unwrap_or("").to_string(), (mid, o["name"].as_str().unwrap_or("").to_string(), clean(o["description"].as_str().unwrap_or(""))));
                }
                _ => {}
            }
        }
        for o in &objs {
            if o["type"] == "relationship" && o["relationship_type"] == "mitigates" && !truthy(&o["revoked"]) {
                let (Some(src), Some(dst)) = (o["source_ref"].as_str(), o["target_ref"].as_str()) else { continue };
                let (Some(m), Some(t)) = (mitig.get(src), stix_to_t.get(dst)) else { continue };
                ctx.conn.execute(
                    "INSERT OR REPLACE INTO attack_mitigation (technique, mid, name, description, how) VALUES (?1,?2,?3,?4,?5)",
                    params![t, m.0, m.1, m.2, clean(o["description"].as_str().unwrap_or(""))],
                )?;
            }
        }
        b.finish(n - before, &format!("ATT&CK {domain}"))?;
        ctx.commit_meta();
    }
    // CTID: KEV CVEs -> techniques
    for url in KEV_MAPS {
        let Some(path) = ctx.fetch(url, "MITRE ATT&CK", "KEV → ATT&CK mappings")? else { continue };
        let v: Value = serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(&path)?))?;
        ctx.conn.execute_batch("BEGIN")?;
        for m in v["mapping_objects"].as_array().cloned().unwrap_or_default() {
            let (Some(cve), Some(t)) = (m["capability_id"].as_str(), m["attack_object_id"].as_str()) else { continue };
            ctx.conn.execute(
                "INSERT OR REPLACE INTO vuln_attack (vuln_id, technique, kind, comment, source) VALUES (?1,?2,?3,?4,'ctid')",
                params![cve, t, m["mapping_type"].as_str().unwrap_or(""), m["comments"].as_str().unwrap_or("")],
            )?;
        }
        ctx.conn.execute_batch("COMMIT")?;
        ctx.commit_meta();
    }
    ctx.report("MITRE ATT&CK", &format!("{n} techniques"), 1.0);
    Ok(n)
}

/// Strip STIX citation markers "(Citation: X)".
fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("(Citation:") {
        out.push_str(&rest[..i]);
        match rest[i..].find(')') {
            Some(j) => rest = &rest[i + j + 1..],
            None => { rest = ""; }
        }
    }
    out.push_str(rest);
    out.replace("  ", " ").trim().to_string()
}
