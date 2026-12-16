//! ProjectDiscovery nuclei-templates — detection templates per CVE.

use super::{Batch, Ctx};
use crate::db::{self, ExploitIn};
use anyhow::Result;
use serde_json::{json, Value};
use std::io::BufRead;

const URL: &str = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json";

pub fn sync(ctx: &Ctx) -> Result<usize> {
    ctx.report("Nuclei", "detection templates", -1.0);
    let Some(path) = ctx.fetch(URL, "Nuclei", "nuclei CVE templates")? else {
        ctx.report("Nuclei", "up to date", 1.0);
        return Ok(0);
    };
    let r = std::io::BufReader::new(std::fs::File::open(&path)?);
    let mut b = Batch::begin(ctx.conn, 2000)?;
    ctx.conn.execute("DELETE FROM exploits WHERE source = 'nuclei'", [])?;
    let mut n = 0;
    for line in r.lines() {
        let Ok(line) = line else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        let id = v["ID"].as_str().unwrap_or("").to_uppercase();
        if !id.starts_with("CVE-") {
            continue;
        }
        let fp = v["file_path"].as_str().unwrap_or("").to_string();
        let info = &v["Info"];
        db::upsert_exploit(
            ctx.conn,
            &ExploitIn {
                vuln_id: id.clone(),
                source: "nuclei",
                reference: fp.clone(),
                title: info["Name"].as_str().unwrap_or("").to_string(),
                url: format!("https://github.com/projectdiscovery/nuclei-templates/blob/main/{fp}"),
                raw_url: format!("https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/{fp}"),
                kind: fp.split('/').next().unwrap_or("").to_string(),
                platform: String::new(),
                author: String::new(),
                date: String::new(),
                verified: true,
                screenshot: String::new(),
                rank: 0,
                detail: info["Description"].as_str().unwrap_or("").trim().to_string(),
                extra: json!({ "severity": info["Severity"], "cvss": info["Classification"]["CVSSScore"] }),
            },
        )?;
        n += 1;
        b.tick()?;
    }
    b.finish(n, "nuclei templates")?;
    ctx.commit_meta();
    ctx.report("Nuclei", &format!("{n} templates"), 1.0);
    Ok(n)
}
