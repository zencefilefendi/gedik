//! nomi-sec/PoC-in-GitHub — index of public proof-of-concept repositories per CVE.

use super::{Batch, Ctx};
use crate::db::{self, ExploitIn};
use anyhow::Result;
use serde_json::json;
use std::io::BufRead;

const URL: &str = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/README.md";

pub fn sync(ctx: &Ctx) -> Result<usize> {
    ctx.report("GitHub PoCs", "proof-of-concept index", -1.0);
    let Some(path) = ctx.fetch(URL, "GitHub PoCs", "PoC-in-GitHub index")? else {
        ctx.report("GitHub PoCs", "up to date", 1.0);
        return Ok(0);
    };
    let r = std::io::BufReader::new(std::fs::File::open(&path)?);
    let mut b = Batch::begin(ctx.conn, 5000)?;
    ctx.conn.execute("DELETE FROM exploits WHERE source = 'github'", [])?;
    let mut cur = String::new();
    let mut cur_date = String::new();
    let mut n = 0;
    for line in r.lines() {
        let Ok(line) = line else { continue };
        if let Some(h) = line.strip_prefix("### ") {
            // "### CVE-2026-0006 (2026-03-02)"
            let mut it = h.split_whitespace();
            cur = it.next().unwrap_or("").to_uppercase();
            cur_date = it.next().unwrap_or("").trim_matches(|c| c == '(' || c == ')').to_string();
            continue;
        }
        if !cur.starts_with("CVE-") {
            continue;
        }
        // "- [owner/repo](https://github.com/owner/repo)"
        let Some(rest) = line.strip_prefix("- [") else { continue };
        let Some((name, tail)) = rest.split_once("](") else { continue };
        let url = tail.trim_end_matches(')').to_string();
        if !url.starts_with("https://github.com/") {
            continue;
        }
        db::upsert_exploit(
            ctx.conn,
            &ExploitIn {
                vuln_id: cur.clone(),
                source: "github",
                reference: name.to_string(),
                title: name.rsplit('/').next().unwrap_or(name).to_string(),
                url,
                raw_url: String::new(),
                kind: "poc".into(),
                platform: String::new(),
                author: name.split('/').next().unwrap_or("").to_string(),
                date: String::new(),
                verified: false,
                screenshot: String::new(),
                rank: 0,
                detail: String::new(),
                extra: json!({ "cve_date": cur_date }),
            },
        )?;
        n += 1;
        b.tick()?;
    }
    b.finish(n, "PoC-in-GitHub")?;
    ctx.commit_meta();
    ctx.report("GitHub PoCs", &format!("{n} PoC repositories"), 1.0);
    Ok(n)
}
