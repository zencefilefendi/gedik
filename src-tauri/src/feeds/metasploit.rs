//! Rapid7 Metasploit Framework module metadata — ready-to-run exploits.

use super::{Batch, Ctx};
use crate::db::{self, ExploitIn};
use anyhow::Result;
use serde_json::{json, Value};

const URL: &str =
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json";

pub fn sync(ctx: &Ctx) -> Result<usize> {
    ctx.report("Metasploit", "module metadata", -1.0);
    let Some(path) = ctx.fetch(URL, "Metasploit", "Metasploit modules")? else {
        ctx.report("Metasploit", "up to date", 1.0);
        return Ok(0);
    };
    let v: Value = serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(&path)?))?;
    let Some(map) = v.as_object() else { anyhow::bail!("unexpected Metasploit metadata") };
    let mut b = Batch::begin(ctx.conn, 2000)?;
    ctx.conn.execute("DELETE FROM exploits WHERE source = 'metasploit'", [])?;
    let mut n = 0;
    for m in map.values() {
        let refs: Vec<String> = m["references"]
            .as_array()
            .map(|a| a.iter().filter_map(|r| r.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let ids: Vec<String> = refs
            .iter()
            .filter_map(|r| r.strip_prefix("CVE-"))
            .map(|r| format!("CVE-{r}"))
            .collect();
        if ids.is_empty() {
            continue;
        }
        let s = |k: &str| m[k].as_str().unwrap_or("").to_string();
        let fullname = s("fullname");
        let desc: String = s("description").split_whitespace().collect::<Vec<_>>().join(" ");
        let path_rb = s("path");
        for id in &ids {
            db::upsert_exploit(
                ctx.conn,
                &ExploitIn {
                    vuln_id: id.clone(),
                    source: "metasploit",
                    reference: fullname.clone(),
                    title: s("name"),
                    url: format!("https://github.com/rapid7/metasploit-framework/blob/master{path_rb}"),
                    raw_url: format!("https://raw.githubusercontent.com/rapid7/metasploit-framework/master{path_rb}"),
                    kind: s("type"),
                    platform: s("platform"),
                    author: m["author"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str()).take(4).collect::<Vec<_>>().join(", "))
                        .unwrap_or_default(),
                    date: s("disclosure_date"),
                    verified: true,
                    screenshot: String::new(),
                    rank: m["rank"].as_i64().unwrap_or(0),
                    detail: desc.clone(),
                    extra: json!({
                        "rport": m["rport"], "check": m["check"], "arch": s("arch"),
                        "targets": m["targets"], "notes": m["notes"], "post_auth": m["post_auth"],
                        "references": refs, "privileged": m["privileged"],
                    }),
                },
            )?;
            n += 1;
            b.tick()?;
        }
    }
    b.finish(n, "Metasploit")?;
    ctx.commit_meta();
    ctx.report("Metasploit", &format!("{n} modules linked to CVEs"), 1.0);
    Ok(n)
}
