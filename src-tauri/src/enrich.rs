//! Live enrichment, fetched when a vulnerability page is opened and cached
//! locally. These are the sources too large or too dynamic to bulk-sync:
//!
//!   cve.org (CVE Services)  the CNA's own record: official title, affected
//!                           versions, solutions, workarounds, credits, timeline,
//!                           and CISA's ADP "Vulnrichment" (SSVC decision points)
//!   FIRST EPSS API          30-day exploitation-probability history
//!   GitHub search           PoC / exploit / scanner repositories, by stars
//!   OSV API                 the advisory record for non-CVE ids
//!   GitHub commits          the functions the fix commit changed (fixfuncs)

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const DAY: i64 = 86_400;

pub struct Sources {
    pub cve: Option<Value>,
    pub epss: Option<Value>,
    pub github: Option<Value>,
    pub osv: Option<Value>,
    pub cvedetails: Option<Value>,
    pub virustotal: Option<Value>,
    pub fixfn: Option<Value>,
}

/// Optional API keys for the sources that require one.
pub struct Keys {
    pub github: String,
    pub cvedetails: String,
    pub virustotal: String,
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(crate::feeds::UA)
        .timeout(std::time::Duration::from_secs(25))
        .build()?)
}

async fn get(c: &reqwest::Client, url: &str, token: Option<&str>) -> Result<Value> {
    let mut req = c.get(url).header("Accept", "application/json");
    if let Some(t) = token.filter(|t| !t.is_empty()) {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Value::Null);
    }
    if !status.is_success() {
        return Err(anyhow!("HTTP {status}"));
    }
    Ok(resp.json().await?)
}

/// Max cache age per source (seconds).
pub fn max_age(source: &str) -> i64 {
    match source {
        "github" => DAY / 2,
        "epss" => DAY,
        "fixfn" => 30 * DAY, // a commit does not change
        _ => 3 * DAY,
    }
}

/// Fetch what is missing from the cache, concurrently.
/// `ref_urls`: the vulnerability's reference URLs (fix commits are among them).
pub async fn fetch(id: &str, need: &[&str], keys: &Keys, ref_urls: &[String]) -> (Sources, Vec<String>) {
    let mut errors = Vec::new();
    let github_token = keys.github.as_str();
    let c = match client() {
        Ok(c) => c,
        Err(e) => return (Sources { cve: None, epss: None, github: None, osv: None, cvedetails: None, virustotal: None, fixfn: None }, vec![e.to_string()]),
    };
    let is_cve = id.starts_with("CVE-");
    let want = |s: &str| need.contains(&s);
    let cve_f = async {
        if is_cve && want("cve") {
            Some(get(&c, &format!("https://cveawg.mitre.org/api/cve/{id}"), None).await.map(shape_cve))
        } else {
            None
        }
    };
    let epss_f = async {
        if is_cve && want("epss") {
            Some(
                get(&c, &format!("https://api.first.org/data/v1/epss?cve={id}&scope=time-series"), None)
                    .await
                    .map(shape_epss),
            )
        } else {
            None
        }
    };
    let gh_f = async {
        if want("github") {
            let q = format!("\"{id}\"");
            Some(
                get(
                    &c,
                    &format!(
                        "https://api.github.com/search/repositories?q={}&sort=stars&order=desc&per_page=30",
                        urlencode(&q)
                    ),
                    Some(github_token),
                )
                .await
                .map(shape_github),
            )
        } else {
            None
        }
    };
    let osv_f = async {
        if !is_cve && want("osv") {
            Some(get(&c, &format!("https://api.osv.dev/v1/vulns/{id}"), None).await)
        } else {
            None
        }
    };
    let cd_f = async {
        if is_cve && want("cvedetails") && !keys.cvedetails.is_empty() {
            Some(get(&c, &format!("https://www.cvedetails.com/api/v1/vulnerability/info?cveId={id}"), Some(&keys.cvedetails)).await)
        } else {
            None
        }
    };
    let vt_f = async {
        if is_cve && want("virustotal") && !keys.virustotal.is_empty() {
            let q = format!("tag:{}", id.to_lowercase());
            let r = c
                .get(format!("https://www.virustotal.com/api/v3/intelligence/search?query={}&limit=20", urlencode(&q)))
                .header("x-apikey", &keys.virustotal)
                .send()
                .await;
            Some(match r {
                Ok(resp) if resp.status().as_u16() == 403 || resp.status().as_u16() == 401 => {
                    Ok(json!({ "error": "VirusTotal CVE search requires a VirusTotal Intelligence (Premium) key." }))
                }
                Ok(resp) if resp.status().is_success() => resp.json::<Value>().await.map(shape_vt).map_err(|e| anyhow!(e)),
                Ok(resp) => Err(anyhow!("HTTP {}", resp.status())),
                Err(e) => Err(anyhow!(e)),
            })
        } else {
            None
        }
    };
    let fx_f = async {
        if want("fixfn") {
            Some(crate::fixfuncs::fetch(&c, ref_urls, github_token).await)
        } else {
            None
        }
    };
    let (a, b, g, o, cd, vt, fx) = tokio::join!(cve_f, epss_f, gh_f, osv_f, cd_f, vt_f, fx_f);
    let mut take = |name: &str, r: Option<Result<Value>>| -> Option<Value> {
        match r {
            Some(Ok(v)) => Some(v),
            Some(Err(e)) => {
                errors.push(format!("{name}: {e}"));
                None
            }
            None => None,
        }
    };
    let s = Sources {
        cve: take("cve.org", a),
        epss: take("EPSS", b),
        github: take("GitHub", g),
        osv: take("OSV", o),
        cvedetails: take("CVE Details", cd),
        virustotal: take("VirusTotal", vt),
        fixfn: take("GitHub commits", fx),
    };
    (s, errors)
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn en(list: &Value) -> String {
    list.as_array()
        .and_then(|a| a.iter().find(|d| d["lang"].as_str().is_some_and(|l| l.starts_with("en"))).or(a.first()))
        .and_then(|d| d["value"].as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn texts(list: &Value) -> Vec<String> {
    list.as_array()
        .map(|a| {
            a.iter()
                .filter(|d| d["lang"].as_str().is_none_or(|l| l.starts_with("en")))
                .filter_map(|d| d["value"].as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Keep what the UI shows from a CVE JSON 5 record.
fn shape_cve(v: Value) -> Value {
    if v.is_null() {
        return Value::Null;
    }
    let cna = &v["containers"]["cna"];
    let mut ssvc = Value::Null;
    let mut adp_cwes: Vec<String> = Vec::new();
    let mut adp_cvss = Value::Null;
    if let Some(adps) = v["containers"]["adp"].as_array() {
        for a in adps {
            if let Some(ms) = a["metrics"].as_array() {
                for m in ms {
                    if m["other"]["type"] == "ssvc" {
                        let mut o = serde_json::Map::new();
                        if let Some(opts) = m["other"]["content"]["options"].as_array() {
                            for opt in opts {
                                if let Some((k, val)) = opt.as_object().and_then(|x| x.iter().next()) {
                                    o.insert(k.clone(), val.clone());
                                }
                            }
                        }
                        o.insert("timestamp".into(), m["other"]["content"]["timestamp"].clone());
                        ssvc = Value::Object(o);
                    }
                    if m["cvssV3_1"].is_object() && adp_cvss.is_null() {
                        adp_cvss = m["cvssV3_1"].clone();
                    }
                }
            }
            if let Some(pts) = a["problemTypes"].as_array() {
                for p in pts {
                    if let Some(ds) = p["descriptions"].as_array() {
                        for d in ds {
                            if let Some(c) = d["cweId"].as_str() {
                                adp_cwes.push(c.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    let affected: Vec<Value> = cna["affected"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(30)
                .map(|x| {
                    json!({
                        "vendor": x["vendor"], "product": x["product"], "package": x["packageName"],
                        "repo": x["repo"], "platforms": x["platforms"], "default": x["defaultStatus"],
                        "versions": x["versions"].as_array().map(|v| v.iter().take(20).cloned().collect::<Vec<_>>()).unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let problem: Vec<Value> = cna["problemTypes"]
        .as_array()
        .map(|a| {
            a.iter()
                .flat_map(|p| p["descriptions"].as_array().cloned().unwrap_or_default())
                .map(|d| json!({ "cwe": d["cweId"], "text": d["description"] }))
                .collect()
        })
        .unwrap_or_default();
    let refs: Vec<Value> = cna["references"]
        .as_array()
        .map(|a| a.iter().take(80).map(|r| json!({ "url": r["url"], "name": r["name"], "tags": r["tags"] })).collect())
        .unwrap_or_default();
    json!({
        "title": cna["title"].as_str().unwrap_or(""),
        "assigner": cna["providerMetadata"]["shortName"],
        "state": v["cveMetadata"]["state"],
        "reserved": v["cveMetadata"]["dateReserved"],
        "published": v["cveMetadata"]["datePublished"],
        "updated": v["cveMetadata"]["dateUpdated"],
        "description": en(&cna["descriptions"]),
        "affected": affected,
        "problem_types": problem,
        "solutions": texts(&cna["solutions"]),
        "workarounds": texts(&cna["workarounds"]),
        "exploits": texts(&cna["exploits"]),
        "configurations": texts(&cna["configurations"]),
        "credits": cna["credits"].as_array().map(|a| a.iter().filter_map(|c| c["value"].as_str().map(str::to_string)).collect::<Vec<_>>()).unwrap_or_default(),
        "timeline": cna["timeline"].as_array().map(|a| a.iter().map(|t| json!({"time": t["time"], "value": t["value"]})).collect::<Vec<_>>()).unwrap_or_default(),
        "references": refs,
        "ssvc": ssvc,
        "adp_cwes": adp_cwes,
        "adp_cvss": adp_cvss,
    })
}

fn shape_epss(v: Value) -> Value {
    let d = &v["data"][0];
    if d.is_null() {
        return Value::Null;
    }
    let f = |x: &Value| x.as_str().and_then(|s| s.parse::<f64>().ok()).or(x.as_f64());
    let mut series: Vec<Value> = d["time-series"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|p| json!({ "date": p["date"], "epss": f(&p["epss"]), "pct": f(&p["percentile"]) }))
                .collect()
        })
        .unwrap_or_default();
    series.insert(0, json!({ "date": d["date"], "epss": f(&d["epss"]), "pct": f(&d["percentile"]) }));
    series.reverse(); // oldest first
    json!({ "epss": f(&d["epss"]), "pct": f(&d["percentile"]), "date": d["date"], "series": series })
}

/// VirusTotal Intelligence: files tagged with the CVE (exploits, malware using it).
fn shape_vt(v: Value) -> Value {
    let items: Vec<Value> = v["data"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| {
                    let at = &f["attributes"];
                    json!({
                        "sha256": f["id"], "name": at["meaningful_name"], "type": at["type_description"],
                        "malicious": at["last_analysis_stats"]["malicious"], "undetected": at["last_analysis_stats"]["undetected"],
                        "first_seen": at["first_submission_date"], "tags": at["tags"],
                        "label": at["popular_threat_classification"]["suggested_threat_label"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({ "items": items, "total": v["meta"]["total_hits"] })
}

fn shape_github(v: Value) -> Value {
    let items: Vec<Value> = v["items"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|r| {
                    json!({
                        "name": r["full_name"], "url": r["html_url"], "desc": r["description"],
                        "stars": r["stargazers_count"], "forks": r["forks_count"],
                        "lang": r["language"], "updated": r["pushed_at"], "created": r["created_at"],
                        "topics": r["topics"], "archived": r["archived"], "owner_avatar": r["owner"]["avatar_url"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({ "total": v["total_count"], "items": items })
}
