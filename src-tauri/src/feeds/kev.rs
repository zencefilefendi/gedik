//! CISA Known Exploited Vulnerabilities — confirmed in-the-wild exploitation.

use super::{Batch, Ctx};
use crate::db::{self, VulnIn};
use anyhow::Result;
use rusqlite::params;
use serde_json::Value;

const URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// CISA's own GitHub copy of the same catalog, used when the website refuses
/// the request (its CDN sometimes answers 403 to non-browser clients).
const MIRROR: &str = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";

pub fn sync(ctx: &Ctx) -> Result<usize> {
    ctx.report("CISA KEV", "Known Exploited Vulnerabilities catalog", -1.0);
    let fetched = match ctx.fetch(URL, "CISA KEV", "KEV catalog") {
        Ok(p) => p,
        Err(e) => {
            ctx.report("CISA KEV", &format!("cisa.gov failed ({e}); trying CISA's GitHub mirror"), -1.0);
            ctx.fetch(MIRROR, "CISA KEV", "KEV catalog (GitHub mirror)")?
        }
    };
    let Some(path) = fetched else {
        ctx.report("CISA KEV", "up to date", 1.0);
        return Ok(0);
    };
    let v: Value = serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(&path)?))?;
    let Some(items) = v["vulnerabilities"].as_array().cloned() else {
        anyhow::bail!("KEV catalog format changed: no \"vulnerabilities\" list");
    };
    let s = |x: &Value, k: &str| x[k].as_str().unwrap_or("").trim().to_string();
    // A catalog full of entries none of which we recognise means CISA changed
    // the format: fail loudly (and keep the ETag unrecorded) instead of
    // reporting success with nothing marked as exploited.
    let known = items.iter().filter(|x| !s(x, "cveID").is_empty()).count();
    if known == 0 && !items.is_empty() {
        anyhow::bail!("KEV catalog format changed: {} entries, none with a cveID", items.len());
    }
    let mut b = Batch::begin(ctx.conn, 1000)?;
    for x in &items {
        let id = s(x, "cveID");
        if id.is_empty() {
            continue;
        }
        // KEV entries normally exist in NVD; create a stub when NVD lags behind.
        let cwes: Vec<String> = x["cwes"]
            .as_array()
            .map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        db::insert_vuln_if_missing(
            ctx.conn,
            &VulnIn {
                id: id.clone(),
                description: s(x, "shortDescription"),
                published: super::norm_date(&s(x, "dateAdded")),
                modified: super::norm_date(&s(x, "dateAdded")),
                vendor: s(x, "vendorProject"),
                product: s(x, "product"),
                cwes,
                source: "kev".into(),
                ..Default::default()
            },
        )?;
        ctx.conn.execute(
            "UPDATE vulns SET kev = 1, kev_added = ?2, kev_due = ?3, kev_action = ?4,
                 kev_ransomware = ?5, kev_name = ?6, kev_notes = ?7 WHERE id = ?1",
            params![
                id,
                s(x, "dateAdded"),
                s(x, "dueDate"),
                s(x, "requiredAction"),
                s(x, "knownRansomwareCampaignUse"),
                s(x, "vulnerabilityName"),
                s(x, "notes"),
            ],
        )?;
        b.tick()?;
    }
    b.commit()?;
    ctx.commit_meta();
    ctx.report("CISA KEV", &format!("{known} actively exploited vulnerabilities"), 1.0);
    Ok(known)
}
