//! "Ask Gedik": a chat assistant (Claude) that answers from the local
//! library through tools, instead of from memory.
//!
//! The frontend sends the visible conversation (user/assistant text turns).
//! For the new turn we run a manual tool loop: Claude calls the tools below,
//! we execute them against SQLite and send the results back, until it answers.
//! Each tool call is reported to the UI as a "chat-step" event.

use crate::{ai, db, versions};
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::sync::Mutex;

const SYSTEM: &str = "You are the assistant built into Gedik, an offline vulnerability library for CTF players and penetration testers. \
The library holds the full NVD history plus CISA KEV, EPSS, Exploit-DB, Metasploit, nuclei, GitHub PoCs, OSV advisories, \
MITRE CWE/CAPEC/ATT&CK and Vulhub labs. Answer from that data: use the tools to look things up before answering \
any question about specific vulnerabilities, products, versions, exploits or categories, and cite the CVE ids you used. \
When you mention a vulnerability write its id plainly (e.g. CVE-2021-44228) so the app can link it. \
For exploitation questions, explain the technique, point to the public exploit / Metasploit module / nuclei template / lab \
recorded in the library, and give the exact commands to use them. This assistant serves education, CTF practice and authorized testing. \
Be direct and practical; use Markdown with short sections, code blocks for commands. Never invent ids, URLs, versions or modules: \
if the library does not have it, say so.";

fn tools() -> Vec<Value> {
    vec![
        json!({
            "name": "search_vulnerabilities",
            "description": "Full-text search over the library (ids, titles, descriptions, vendors, products, CWE, categories). Returns the best matches with severity, CVSS, EPSS, KEV status and exploit counts. Use filters to narrow: kev (exploited in the wild), exploit (public exploit exists), msf (Metasploit module), rce (remote code execution), category slug (e.g. pwn, web, sqli, lang-php, active-directory), year.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search words; may be empty when filters are enough." },
                    "kev": { "type": "boolean" }, "exploit": { "type": "boolean" }, "msf": { "type": "boolean" }, "rce": { "type": "boolean" },
                    "category": { "type": "string" }, "year": { "type": "integer" },
                    "sort": { "type": "string", "enum": ["heat", "new", "cvss", "epss"] },
                    "limit": { "type": "integer", "description": "1-25, default 10" }
                },
                "required": ["query"]
            }
        }),
        json!({
            "name": "get_vulnerability",
            "description": "Everything the library knows about one vulnerability: description, scores, KEV details, weaknesses, ATT&CK techniques, exploits (Exploit-DB, Metasploit modules, nuclei templates, GitHub PoCs, Vulhub labs), affected packages with fixed versions, references.",
            "input_schema": { "type": "object", "properties": { "id": { "type": "string", "description": "CVE-YYYY-NNNN or GHSA/OSV id" } }, "required": ["id"] }
        }),
        json!({
            "name": "product_versions",
            "description": "Vulnerabilities affecting a product, per version, from NVD CPE ranges. Give vendor and product as CPE names (e.g. php/php, oracle/mysql, postgresql/postgresql, apache/http_server, linux/linux_kernel, python/python, openssl/openssl). Without a version: the version table. With a version: the vulnerabilities affecting it.",
            "input_schema": {
                "type": "object",
                "properties": { "vendor": { "type": "string" }, "product": { "type": "string" }, "version": { "type": "string" } },
                "required": ["vendor", "product"]
            }
        }),
        json!({
            "name": "find_product",
            "description": "Find the CPE vendor/product names for a software name (e.g. 'mysql', 'exchange', 'nginx').",
            "input_schema": { "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] }
        }),
        json!({
            "name": "library_stats",
            "description": "Size of the library and the list of category slugs with counts.",
            "input_schema": { "type": "object", "properties": {} }
        }),
    ]
}

fn card_json(c: &db::Card) -> Value {
    json!({
        "id": c.id, "title": c.title, "published": c.published.get(..10).unwrap_or(""), "severity": c.severity, "cvss": c.cvss,
        "epss": c.epss, "kev": c.kev, "exploitdb": c.n_edb, "metasploit": c.n_msf, "nuclei": c.n_nuclei, "github_poc": c.n_poc,
        "categories": c.cats,
    })
}

fn run_tool(conn: &Connection, name: &str, input: &Value) -> Result<Value> {
    let s = |k: &str| input[k].as_str().unwrap_or("").trim().to_string();
    match name {
        "search_vulnerabilities" => {
            let f = db::Filters {
                kev: input["kev"].as_bool().unwrap_or(false),
                exploit: input["exploit"].as_bool().unwrap_or(false),
                msf: input["msf"].as_bool().unwrap_or(false),
                rce: input["rce"].as_bool().unwrap_or(false),
                category: Some(s("category")).filter(|c| !c.is_empty()),
                year: input["year"].as_i64().map(|y| y as i32),
                sort: Some(s("sort")).filter(|x| !x.is_empty()).unwrap_or_else(|| "heat".into()),
                ..Default::default()
            };
            let limit = input["limit"].as_i64().unwrap_or(10).clamp(1, 25);
            let q = s("query");
            let rows = if q.is_empty() { db::list(conn, &f, 0, limit)?.0 } else { db::search(conn, &q, &f, limit)? };
            Ok(json!({ "results": rows.iter().map(card_json).collect::<Vec<_>>() }))
        }
        "get_vulnerability" => {
            let id = s("id").to_uppercase();
            let ctx = ai::context(conn, &id).ok_or_else(|| anyhow!("{id} is not in the library"))?;
            Ok(json!({ "entry": ctx }))
        }
        "product_versions" => {
            let (vendor, product) = (s("vendor").to_lowercase(), s("product").to_lowercase());
            let idx = versions::load(conn, &vendor, &product)?;
            if idx.vuln_ids.is_empty() {
                return Err(anyhow!("no CPE data for {vendor}/{product}; use find_product first"));
            }
            let version = s("version");
            if version.is_empty() {
                let t = idx.table(conn, 60)?;
                return Ok(json!({ "vendor": vendor, "product": product, "vulnerabilities": idx.vuln_ids.len(), "newest_versions": t }));
            }
            let ids = idx.affecting(&version);
            let mut cards = Vec::new();
            {
                let mut st = conn.prepare_cached("SELECT id FROM vulns WHERE id = ?1")?;
                for id in &ids {
                    if st.exists(params![id])? {
                        cards.push(id.clone());
                    }
                }
            }
            // the hottest 25 with details
            let mut hot = db::cards(
                conn,
                &format!("WHERE v.id IN ({}) ORDER BY v.heat DESC LIMIT 25", cards.iter().map(|i| format!("'{}'", i.replace('\'', ""))).collect::<Vec<_>>().join(",")),
                &[],
            )?;
            hot.truncate(25);
            Ok(json!({ "vendor": vendor, "product": product, "version": version, "affecting": cards.len(), "most_dangerous": hot.iter().map(card_json).collect::<Vec<_>>() }))
        }
        "find_product" => {
            let q = s("name").to_lowercase().replace(' ', "_");
            let mut st = conn.prepare_cached(
                "SELECT vendor, product, n, kev FROM products WHERE product LIKE '%' || ?1 || '%' OR vendor LIKE '%' || ?1 || '%' ORDER BY n DESC LIMIT 12",
            )?;
            let rows: Vec<Value> = st
                .query_map(params![q], |r| Ok(json!({ "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)?, "vulnerabilities": r.get::<_, i64>(2)?, "kev": r.get::<_, i64>(3)? })))?
                .filter_map(|x| x.ok())
                .collect();
            Ok(json!({ "products": rows }))
        }
        "library_stats" => {
            let st = db::stats(conn)?;
            let cats: Vec<Value> = db::category_counts(conn)?.into_iter().map(|(k, n, x)| json!({ "slug": k, "vulnerabilities": n, "with_exploit": x })).collect();
            Ok(json!({ "stats": st, "categories": cats }))
        }
        _ => Err(anyhow!("unknown tool {name}")),
    }
}

/// Run one assistant turn. `history` is [{role, content: string}, ...] ending with the user message.
pub async fn turn(db: &Mutex<Connection>, history: Vec<Value>, step: impl Fn(&str, &Value)) -> Result<String> {
    let (key, model, system) = {
        let conn = db.lock().map_err(|_| anyhow!("database busy"))?;
        let (provider, key, model) = ai::settings(&conn);
        if provider != "anthropic" || key.is_empty() {
            return Err(anyhow!("The assistant uses Claude: choose Anthropic and paste an API key in Settings → AI."));
        }
        (key, model, format!("{SYSTEM}{}", ai::language_rule(&ai::answer_lang(&conn))))
    };
    let tools = tools();
    let mut messages: Vec<Value> = history
        .into_iter()
        .filter(|m| (m["role"] == "user" || m["role"] == "assistant") && m["content"].as_str().is_some_and(|c| !c.trim().is_empty()))
        .map(|m| json!({ "role": m["role"], "content": m["content"] }))
        .collect();
    if messages.last().map(|m| m["role"] != "user").unwrap_or(true) {
        return Err(anyhow!("empty question"));
    }
    for _ in 0..10 {
        let resp = ai::anthropic_call(&key, &model, &system, &messages, &tools).await?;
        let content = resp["content"].clone();
        // Append the full content (thinking + tool_use blocks) unchanged.
        messages.push(json!({ "role": "assistant", "content": content }));
        if resp["stop_reason"] != "tool_use" {
            return Ok(ai::text_of(&resp));
        }
        let mut results = Vec::new();
        for b in content.as_array().into_iter().flatten().filter(|b| b["type"] == "tool_use") {
            let name = b["name"].as_str().unwrap_or("");
            step(name, &b["input"]);
            let out = {
                let conn = db.lock().map_err(|_| anyhow!("database busy"))?;
                run_tool(&conn, name, &b["input"])
            };
            results.push(match out {
                Ok(v) => json!({ "type": "tool_result", "tool_use_id": b["id"], "content": v.to_string() }),
                Err(e) => json!({ "type": "tool_result", "tool_use_id": b["id"], "content": e.to_string(), "is_error": true }),
            });
        }
        messages.push(json!({ "role": "user", "content": results }));
    }
    Err(anyhow!("The assistant needed too many lookups; try a narrower question."))
}
