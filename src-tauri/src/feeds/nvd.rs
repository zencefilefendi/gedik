//! NIST NVD 2.0 JSON feeds — the complete CVE corpus.
//!
//! The yearly files (nvdcve-2.0-YYYY.json.gz, 2002 covers 1999-2002) hold every
//! CVE; `modified` holds the last 8 days of changes. We stream-parse them: the
//! `vulnerabilities` array is visited one element at a time, so even the
//! largest year never sits in memory as a whole.

use super::{norm_date, Batch, Ctx};
use crate::db::{self, VulnIn};
use anyhow::Result;
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::fmt;

const BASE: &str = "https://nvd.nist.gov/feeds/json/cve/2.0";

#[derive(Deserialize)]
struct Item {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    last_modified: String,
    #[serde(default)]
    vuln_status: String,
    #[serde(default)]
    descriptions: Vec<LangVal>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    weaknesses: Vec<Weakness>,
    #[serde(default)]
    configurations: Vec<Config>,
    #[serde(default)]
    references: Vec<Reference>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    cisa_vulnerability_name: Option<String>,
}

#[derive(Deserialize)]
struct LangVal {
    lang: String,
    value: String,
}

#[derive(Deserialize, Default)]
struct Metrics {
    #[serde(default, rename = "cvssMetricV40")]
    v40: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV30")]
    v30: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV2")]
    v2: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(default, rename = "type")]
    kind: String,
    cvss_data: CvssData,
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    #[serde(default)]
    version: String,
    #[serde(default)]
    vector_string: String,
    #[serde(default)]
    base_score: Option<f64>,
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Deserialize)]
struct Weakness {
    #[serde(default)]
    description: Vec<LangVal>,
}

#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    #[serde(default)]
    cpe_match: Vec<CpeMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    #[serde(default)]
    vulnerable: bool,
    criteria: String,
    #[serde(default)]
    version_start_including: Option<String>,
    #[serde(default)]
    version_start_excluding: Option<String>,
    #[serde(default)]
    version_end_including: Option<String>,
    #[serde(default)]
    version_end_excluding: Option<String>,
}

#[derive(Deserialize)]
struct Reference {
    url: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Affected {
    #[serde(default)]
    affected_data: Vec<AffectedData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AffectedData {
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    product: String,
    #[serde(default)]
    package_name: String,
    #[serde(default)]
    versions: Vec<Value>,
}

fn pick_cvss(m: &Metrics) -> (Option<f64>, String, String, String) {
    // Prefer the NVD "Primary" score, CVSS 3.1 first (what most tooling shows).
    for list in [&m.v31, &m.v40, &m.v30, &m.v2] {
        let best = list
            .iter()
            .find(|x| x.kind == "Primary")
            .or_else(|| list.first());
        if let Some(x) = best {
            let sev = x
                .cvss_data
                .base_severity
                .clone()
                .or_else(|| x.base_severity.clone())
                .unwrap_or_default()
                .to_uppercase();
            let ver = if x.cvss_data.version.is_empty() { "2.0".into() } else { x.cvss_data.version.clone() };
            return (x.cvss_data.base_score, x.cvss_data.vector_string.clone(), ver, sev);
        }
    }
    (None, String::new(), String::new(), String::new())
}

fn convert(c: Cve) -> Option<VulnIn> {
    if c.vuln_status.eq_ignore_ascii_case("Rejected") {
        return None;
    }
    let description = c
        .descriptions
        .iter()
        .find(|d| d.lang == "en")
        .or_else(|| c.descriptions.first())
        .map(|d| d.value.trim().to_string())
        .unwrap_or_default();
    if description.starts_with("** REJECT **") {
        return None;
    }
    let (cvss, vector, version, mut severity) = pick_cvss(&c.metrics);
    if severity.is_empty() {
        if let Some(s) = cvss {
            severity = sev_from_score(s).into();
        }
    }
    let mut cwes: Vec<String> = Vec::new();
    for w in &c.weaknesses {
        for d in &w.description {
            if !cwes.contains(&d.value) {
                cwes.push(d.value.clone());
            }
        }
    }
    let mut cpes: Vec<String> = Vec::new();
    let mut cpe_ranges: Vec<Value> = Vec::new();
    for cfg in &c.configurations {
        for n in &cfg.nodes {
            for m in &n.cpe_match {
                if m.vulnerable && !cpes.contains(&m.criteria) && cpes.len() < 60 {
                    cpes.push(m.criteria.clone());
                    if cpe_ranges.len() < 40 {
                        cpe_ranges.push(json!({
                            "cpe": m.criteria,
                            "from": m.version_start_including.clone().or(m.version_start_excluding.clone()).unwrap_or_default(),
                            "from_excl": m.version_start_excluding.is_some(),
                            "to": m.version_end_excluding.clone().or(m.version_end_including.clone()).unwrap_or_default(),
                            "to_incl": m.version_end_including.is_some(),
                        }));
                    }
                }
            }
        }
    }
    let refs: Vec<Value> = c
        .references
        .iter()
        .take(120)
        .map(|r| json!({ "url": r.url, "tags": r.tags, "source": r.source }))
        .collect();

    // Vendor / product: the CNA's own naming is the nicest; fall back to CPE.
    let mut vendor = String::new();
    let mut product = String::new();
    let mut affected: Vec<Value> = Vec::new();
    for a in &c.affected {
        for d in &a.affected_data {
            if vendor.is_empty() && !d.vendor.is_empty() && !d.vendor.eq_ignore_ascii_case("n/a") {
                vendor = d.vendor.clone();
            }
            if product.is_empty() && !d.product.is_empty() && !d.product.eq_ignore_ascii_case("n/a") {
                product = d.product.clone();
            }
            if affected.len() < 25 {
                affected.push(json!({
                    "vendor": d.vendor, "product": d.product, "package": d.package_name,
                    "versions": d.versions.iter().take(12).collect::<Vec<_>>(),
                }));
            }
        }
    }
    if let Some(first) = cpes.first() {
        let parts: Vec<&str> = first.split(':').collect();
        if parts.len() > 4 {
            if vendor.is_empty() {
                vendor = super::pretty(parts[3]);
            }
            if product.is_empty() {
                product = super::pretty(parts[4]);
            }
        }
    }
    if affected.is_empty() {
        affected = cpe_ranges;
    }
    Some(VulnIn {
        id: c.id,
        description,
        published: norm_date(&c.published),
        modified: norm_date(&c.last_modified),
        status: c.vuln_status,
        cvss,
        cvss_vector: vector,
        cvss_version: version,
        severity,
        vendor,
        product,
        cwes,
        cpes,
        refs,
        affected,
        aliases: vec![],
        kev_name: c.cisa_vulnerability_name.unwrap_or_default(),
        alt_title: String::new(),
        source: "nvd".into(),
    })
}

pub fn sev_from_score(s: f64) -> &'static str {
    if s >= 9.0 {
        "CRITICAL"
    } else if s >= 7.0 {
        "HIGH"
    } else if s >= 4.0 {
        "MEDIUM"
    } else if s > 0.0 {
        "LOW"
    } else {
        "NONE"
    }
}

/// One vulnerable CPE match: part, vendor, product, version, then the lower
/// bound (version, inclusive?) and the upper bound (version, inclusive?).
type CpeRow = (String, String, String, String, String, bool, String, bool);

/// Vulnerable CPE matches with their version bounds, for per-version lookups.
fn cpe_rows(c: &Cve) -> Vec<CpeRow> {
    let mut out = Vec::new();
    for cfg in &c.configurations {
        for n in &cfg.nodes {
            for m in &n.cpe_match {
                if !m.vulnerable || out.len() >= 300 {
                    continue;
                }
                let p: Vec<&str> = m.criteria.split(':').collect();
                if p.len() < 6 {
                    continue;
                }
                let (start, start_incl) = match (&m.version_start_including, &m.version_start_excluding) {
                    (Some(v), _) => (v.clone(), true),
                    (None, Some(v)) => (v.clone(), false),
                    _ => (String::new(), true),
                };
                let (end, end_incl) = match (&m.version_end_including, &m.version_end_excluding) {
                    (Some(v), _) => (v.clone(), true),
                    (None, Some(v)) => (v.clone(), false),
                    _ => (String::new(), false),
                };
                out.push((p[2].to_string(), p[3].to_string(), p[4].to_string(), p[5].to_string(), start, start_incl, end, end_incl));
            }
        }
    }
    out
}

/// Visits `{ ..., "vulnerabilities": [ item, item, ... ], ... }` and hands each
/// item to `f` as soon as it is parsed.
struct Feed<'f, F: FnMut(Item)>(&'f mut F);

impl<'de, 'f, F: FnMut(Item)> DeserializeSeed<'de> for Feed<'f, F> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de, 'f, F: FnMut(Item)> Visitor<'de> for Feed<'f, F> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an NVD 2.0 feed object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "vulnerabilities" {
                map.next_value_seed(Items(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct Items<'f, F: FnMut(Item)>(&'f mut F);

impl<'de, 'f, F: FnMut(Item)> DeserializeSeed<'de> for Items<'f, F> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de, 'f, F: FnMut(Item)> Visitor<'de> for Items<'f, F> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an array of CVE items")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(item) = seq.next_element::<Item>()? {
            (self.0)(item);
        }
        Ok(())
    }
}

/// Import one feed file. Returns (imported, rejected-removed).
fn import_file(ctx: &Ctx, path: &std::path::Path, label: &str) -> Result<(usize, usize)> {
    let reader = std::io::BufReader::with_capacity(1 << 20, super::gz_reader(path)?);
    let mut de = serde_json::Deserializer::from_reader(reader);
    let mut batch = Batch::begin(ctx.conn, 2000)?;
    let mut n = 0usize;
    let mut removed = 0usize;
    let mut err: Option<anyhow::Error> = None;
    let mut on_item = |it: Item| {
        if err.is_some() {
            return;
        }
        let id = it.cve.id.clone();
        let rows = cpe_rows(&it.cve);
        match convert(it.cve) {
            Some(v) => {
                if let Err(e) = db::upsert_vuln(ctx.conn, &v) {
                    err = Some(e);
                    return;
                }
                if let Err(e) = db::replace_cpe_rows(ctx.conn, &v.id, &rows) {
                    err = Some(e);
                    return;
                }
                if !v.kev_name.is_empty() {
                    let _ = ctx.conn.execute(
                        "UPDATE vulns SET kev_name = ?2 WHERE id = ?1 AND kev_name = ''",
                        rusqlite::params![v.id, v.kev_name],
                    );
                }
                n += 1;
            }
            None => {
                let _ = ctx.conn.execute("DELETE FROM vulns WHERE id = ?1", [&id]);
                removed += 1;
            }
        }
        let _ = batch.tick();
        if n.is_multiple_of(5000) && n > 0 {
            ctx.report("NVD", &format!("{label} — {n} CVEs parsed"), -1.0);
        }
    };
    Feed(&mut on_item).deserialize(&mut de)?;
    if let Some(e) = err {
        return Err(e);
    }
    batch.commit()?;
    Ok((n, removed))
}

/// Import the full corpus (first run / rebuild) or just the recent changes.
pub fn sync(ctx: &Ctx, full: bool) -> Result<usize> {
    let this_year = chrono::Utc::now().format("%Y").to_string().parse::<i32>().unwrap_or(2026);
    let mut feeds: Vec<String> = Vec::new();
    if full {
        for y in 2002..=this_year {
            feeds.push(format!("{y}"));
        }
    } else {
        // The current and previous year change constantly (new CVEs, NVD analysis).
        feeds.push(format!("{}", this_year - 1));
        feeds.push(format!("{this_year}"));
    }
    feeds.push("modified".into());
    let total = feeds.len() as f64;
    let mut count = 0;
    for (i, f) in feeds.iter().enumerate() {
        if ctx.cancelled() {
            break;
        }
        let url = format!("{BASE}/nvdcve-2.0-{f}.json.gz");
        let label = format!("NVD {f}");
        ctx.report("NVD", &format!("{label} ({}/{})", i + 1, feeds.len()), i as f64 / total);
        match ctx.fetch(&url, "NVD", &label)? {
            Some(path) => {
                let (n, _) = import_file(ctx, &path, &label)?;
                count += n;
                ctx.commit_meta();
            }
            None => ctx.report("NVD", &format!("{label} — up to date"), (i + 1) as f64 / total),
        }
    }
    Ok(count)
}
