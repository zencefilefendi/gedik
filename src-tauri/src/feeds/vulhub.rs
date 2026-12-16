//! Vulhub — ready-made docker-compose labs reproducing a CVE, each with a
//! write-up (README) of the exploitation. The CTF "practice it now" source.

use super::{Batch, Ctx};
use crate::db::{self, ExploitIn};
use anyhow::Result;
use serde_json::{json, Value};

const TREE: &str = "https://api.github.com/repos/vulhub/vulhub/git/trees/master?recursive=1";

pub fn sync(ctx: &Ctx) -> Result<usize> {
    ctx.report("Vulhub labs", "docker CVE environments", -1.0);
    let Some(path) = ctx.fetch(TREE, "Vulhub labs", "Vulhub index")? else { return Ok(0) };
    let v: Value = serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(&path)?))?;
    let tree = v["tree"].as_array().cloned().unwrap_or_default();
    let has = |p: &str| tree.iter().any(|t| t["path"].as_str() == Some(p));
    let b = Batch::begin(ctx.conn, usize::MAX)?;
    ctx.conn.execute("DELETE FROM exploits WHERE source = 'vulhub'", [])?;
    let mut n = 0;
    for t in &tree {
        if t["type"] != "tree" {
            continue;
        }
        let p = t["path"].as_str().unwrap_or("");
        let parts: Vec<&str> = p.split('/').collect();
        if parts.len() != 2 {
            continue;
        }
        let ids = super::cve_ids(parts[1]);
        if ids.is_empty() {
            continue;
        }
        let readme = if has(&format!("{p}/README.md")) { format!("{p}/README.md") } else { String::new() };
        for id in ids {
            db::upsert_exploit(ctx.conn, &ExploitIn {
                vuln_id: id,
                source: "vulhub",
                reference: p.to_string(),
                title: format!("{} lab — {}", parts[0], parts[1]),
                url: format!("https://github.com/vulhub/vulhub/tree/master/{p}"),
                raw_url: if readme.is_empty() { String::new() } else { format!("https://raw.githubusercontent.com/vulhub/vulhub/master/{readme}") },
                kind: "lab".into(),
                platform: "docker".into(),
                verified: true,
                extra: json!({ "app": parts[0] }),
                ..Default::default()
            })?;
            n += 1;
        }
    }
    b.finish(n, "Vulhub index")?;
    ctx.commit_meta();
    ctx.report("Vulhub labs", &format!("{n} labs"), 1.0);
    Ok(n)
}
