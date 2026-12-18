//! Gedik: the vulnerability library. Shared by the command line (cli.rs,
//! always built) and the desktop app (app.rs, feature "gui").

// Without the app, the helpers only it calls (notes, history, enrichment…)
// are unused; they stay compiled so both builds share one source.
#![cfg_attr(not(feature = "gui"), allow(dead_code))]

mod ai;
mod db;
mod enrich;
mod feeds;
mod fixfuncs;
mod ignore;
mod playbook;
#[cfg(all(feature = "gui", target_os = "macos"))]
mod menu;
#[cfg(feature = "gui")]
mod app;
mod sarif;
mod scan;
mod scandb;
mod secrets;
mod sync;
mod taxonomy;
mod update;
mod versions;
mod chat;
mod cli;

use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::path::PathBuf;

type Res<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}


/// Everything the vulnerability page shows, without side effects (the app
/// also records history; `gedik show --page-json` does not).
pub(crate) fn vuln_page(conn: &Connection, id: &str) -> Res<Value> {
    let Some(full) = db::vuln_full(conn, id).map_err(err)? else {
        return Err(format!("{id} is not in the local database yet"));
    };
    let exploits = db::exploits_for(conn, id).map_err(err)?;
    let packages = db::packages_for(conn, id).map_err(err)?;
    let mut cwes = Vec::new();
    for c in &full.cwes {
        if let Some(n) = c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()) {
            if let Some(row) = db::cwe(conn, n, 4).map_err(err)? {
                cwes.push(row);
            }
        }
    }
    let all = taxonomy::categories();
    let cats: Vec<&taxonomy::Category> = full
        .card
        .cats
        .iter()
        .filter_map(|s| all.iter().find(|c| c.slug == s))
        .collect();
    let slugs: Vec<&str> = full.card.cats.iter().map(|s| s.as_str()).collect();
    let msf = exploits.iter().find(|e| e.source == "metasploit").map(|e| e.reference.clone());
    let nuc = exploits.iter().find(|e| e.source == "nuclei").map(|e| e.reference.clone());
    let edb_ids: Vec<i64> = exploits
        .iter()
        .filter(|e| e.source == "exploitdb")
        .filter_map(|e| e.reference.parse().ok())
        .collect();
    let pk: Vec<(String, String, String)> = packages
        .iter()
        .map(|p| (p.ecosystem.clone(), p.name.clone(), p.fixed.clone()))
        .collect();
    let pin = playbook::PlaybookInput {
        cve: id,
        slugs: &slugs,
        cwes: &full.cwes,
        has_msf: msf.as_deref(),
        has_nuclei: nuc.as_deref(),
        edb_ids: &edb_ids,
        packages: &pk,
    };
    let tools = playbook::tools_for(&pin);
    let fix = playbook::fix_steps(&pin);
    let primers: Vec<playbook::ClassPrimer> = slugs.iter().filter_map(|s| playbook::class_primer(s)).take(4).collect();
    let related = if !full.card.product.is_empty() {
        db::cards(
            conn,
            "WHERE v.product = ?1 AND v.vendor = ?2 AND v.id <> ?3 ORDER BY v.heat DESC LIMIT 16",
            &[&full.card.product, &full.card.vendor, &id],
        )
        .unwrap_or_default()
    } else {
        vec![]
    };
    let similar = match full.cwes.first() {
        Some(cwe) if cwe.starts_with("CWE-") => db::cards(
            conn,
            "WHERE (' ' || v.cwes || ' ') LIKE ?1 AND v.id <> ?2 AND (v.kev = 1 OR v.n_msf > 0 OR v.n_edb > 0)
             ORDER BY v.heat DESC LIMIT 16",
            &[&format!("% {cwe} %"), &id],
        )
        .unwrap_or_default(),
        _ => vec![],
    };
    let attack = db::attack_for(conn, id, &full.cwes).unwrap_or_default();
    let cpe_products: Vec<Value> = conn
        .prepare_cached("SELECT DISTINCT vendor, product FROM cpe_match WHERE vuln_id = ?1 LIMIT 12")
        .and_then(|mut st| {
            st.query_map(params![id], |r| Ok(json!({ "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)? })))
                .map(|it| it.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();
    Ok(json!({
        "vuln": full,
        "attack": attack,
        "cpe_products": cpe_products,
        "exploits": exploits,
        "packages": packages,
        "cwes": cwes,
        "categories": cats,
        "tools": tools,
        "fix": fix,
        "primers": primers,
        "note": db::note(conn, id),
        "saved": db::is_saved(conn, id),
        "related": related,
        "similar": similar,
    }))
}

/// One line per new finding, most urgent first (as scan sorts them).
pub(crate) fn news_lines(news: &[(String, scan::Finding)], max: usize) -> Vec<String> {
    news.iter()
        .take(max)
        .map(|(stack, f)| {
            let kev = if f.vuln.kev { " [KEV]" } else { "" };
            format!("{}{kev} · {}@{} · {stack}", f.vuln.id, f.dep.name, f.dep.version)
        })
        .collect()
}

pub(crate) fn data_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|b| b.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
        .join("io.github.zencefilefendi.gedik")
}

pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = cli::dispatch(&args) {
        std::process::exit(code);
    }
    #[cfg(feature = "gui")]
    app::run_gui();
    #[cfg(not(feature = "gui"))]
    {
        eprintln!("gedik: this build has no window (built without the \"gui\" feature); see `gedik help`");
        std::process::exit(2);
    }
}
