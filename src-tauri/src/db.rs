//! Local SQLite store. Everything the UI shows is read from here, so the app is
//! fully usable offline once a sync has run.
//!
//! Tables
//!   vulns        one row per vulnerability (CVE, or GHSA/RUSTSEC/... without a CVE)
//!   exploits     public exploits / PoCs / detection templates linked to a vuln
//!   packages     affected packages + fixed versions (from OSV / GitHub advisories)
//!   vuln_cats    vuln <-> category (many-to-many, ranked)
//!   cwe, capec   MITRE weakness + attack-pattern catalogs (the "explanation" layer)
//!   enrich       cached live lookups (cve.org, OSV API, GitHub, EPSS history)
//!   saved, notes, collections, settings, feeds_meta

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub fn open(path: &std::path::Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=OFF;
         PRAGMA cache_size=-64000; PRAGMA temp_store=MEMORY;",
    )?;
    init(&conn)?;
    Ok(conn)
}

const SCHEMA_VERSION: i64 = 6;

pub fn init(conn: &Connection) -> Result<()> {
    let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if v == 1 {
        // v1 (the MVP) had a different vulns layout; its data is re-synced anyway.
        // User data (notes/settings) is preserved.
        conn.execute_batch(
            "DROP TABLE IF EXISTS vulns_fts; DROP TABLE IF EXISTS vulns;",
        )?;
    }
    if v == 2 {
        // v3 adds per-version CPE ranges: re-read the NVD feeds once (data is kept).
        conn.execute_batch(
            "DELETE FROM feeds_meta WHERE url LIKE '%nvdcve%' OR url LIKE '%capec%';
             DELETE FROM settings WHERE key = 'nvd_full_done';",
        )
        .ok();
    }
    if (2..4).contains(&v) {
        // v4 keeps every affected range of a package (the old key kept one per
        // advisory) plus explicit version lists and a normalised name for
        // lockfile matching: rebuild the table and re-read the OSV feeds once.
        conn.execute_batch(
            "DROP TABLE IF EXISTS packages;
             DELETE FROM feeds_meta WHERE url LIKE '%osv-vulnerabilities%';",
        )
        .ok();
    }
    if v == 4 {
        // v5 records RustSec "informational" advisories (unmaintained,
        // unsound, notice) per range: add the column and re-read crates.io.
        conn.execute_batch(
            "ALTER TABLE packages ADD COLUMN notice TEXT NOT NULL DEFAULT '';
             DELETE FROM feeds_meta WHERE url LIKE '%osv-vulnerabilities%crates.io%';",
        )
        .ok();
    }
    if v == 5 {
        // v6 records the vulnerable functions (Go symbols, RustSec
        // functions) per range: add the column and re-read Go and crates.io.
        conn.execute_batch(
            "ALTER TABLE packages ADD COLUMN symbols TEXT NOT NULL DEFAULT '';
             DELETE FROM feeds_meta WHERE url LIKE '%osv-vulnerabilities%crates.io%' OR url LIKE '%osv-vulnerabilities/Go/%';",
        )
        .ok();
    }
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS vulns (
            id            TEXT PRIMARY KEY,
            title         TEXT NOT NULL DEFAULT '',
            description   TEXT NOT NULL DEFAULT '',
            published     TEXT NOT NULL DEFAULT '',
            modified      TEXT NOT NULL DEFAULT '',
            status        TEXT NOT NULL DEFAULT '',
            cvss          REAL,
            cvss_vector   TEXT NOT NULL DEFAULT '',
            cvss_version  TEXT NOT NULL DEFAULT '',
            severity      TEXT NOT NULL DEFAULT '',
            epss          REAL,
            epss_pct      REAL,
            kev           INTEGER NOT NULL DEFAULT 0,
            kev_added     TEXT NOT NULL DEFAULT '',
            kev_due       TEXT NOT NULL DEFAULT '',
            kev_action    TEXT NOT NULL DEFAULT '',
            kev_ransomware TEXT NOT NULL DEFAULT '',
            kev_name      TEXT NOT NULL DEFAULT '',
            kev_notes     TEXT NOT NULL DEFAULT '',
            alt_title     TEXT NOT NULL DEFAULT '',
            vendor        TEXT NOT NULL DEFAULT '',
            product       TEXT NOT NULL DEFAULT '',
            cwes          TEXT NOT NULL DEFAULT '',
            cpes          TEXT NOT NULL DEFAULT '[]',
            refs          TEXT NOT NULL DEFAULT '[]',
            affected      TEXT NOT NULL DEFAULT '[]',
            aliases       TEXT NOT NULL DEFAULT '',
            cats          TEXT NOT NULL DEFAULT '',
            n_edb         INTEGER NOT NULL DEFAULT 0,
            n_msf         INTEGER NOT NULL DEFAULT 0,
            n_nuclei      INTEGER NOT NULL DEFAULT 0,
            n_poc         INTEGER NOT NULL DEFAULT 0,
            n_pkg         INTEGER NOT NULL DEFAULT 0,
            heat          REAL NOT NULL DEFAULT 0,
            source        TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS ix_v_pub   ON vulns(published DESC);
        CREATE INDEX IF NOT EXISTS ix_v_kev   ON vulns(kev, kev_added DESC);
        CREATE INDEX IF NOT EXISTS ix_v_epss  ON vulns(epss DESC);
        CREATE INDEX IF NOT EXISTS ix_v_heat  ON vulns(heat DESC);
        CREATE INDEX IF NOT EXISTS ix_v_cvss  ON vulns(cvss DESC);
        CREATE INDEX IF NOT EXISTS ix_v_prod  ON vulns(vendor, product);

        CREATE TABLE IF NOT EXISTS exploits (
            vuln_id    TEXT NOT NULL,
            source     TEXT NOT NULL,   -- exploitdb | metasploit | nuclei | github
            ref        TEXT NOT NULL,   -- EDB id, module fullname, template path, repo full_name
            title      TEXT NOT NULL DEFAULT '',
            url        TEXT NOT NULL DEFAULT '',
            raw_url    TEXT NOT NULL DEFAULT '',
            kind       TEXT NOT NULL DEFAULT '',   -- remote/local/webapps/dos, exploit/auxiliary, http/network...
            platform   TEXT NOT NULL DEFAULT '',
            author     TEXT NOT NULL DEFAULT '',
            date       TEXT NOT NULL DEFAULT '',
            verified   INTEGER NOT NULL DEFAULT 0,
            screenshot TEXT NOT NULL DEFAULT '',
            rank       INTEGER NOT NULL DEFAULT 0,
            detail     TEXT NOT NULL DEFAULT '',
            extra      TEXT NOT NULL DEFAULT '{}',
            PRIMARY KEY (vuln_id, source, ref)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS ix_x_src ON exploits(source, date DESC);

        -- One row per affected range of a package in an advisory.
        -- introduced: first affected version ("" or "0" = from the start)
        -- fixed: first fixed version, "> X" when OSV only gives last_affected X,
        --        "" when there is no fix
        -- versions: explicit affected versions (space separated) for advisories
        --        without ranges; empty otherwise
        -- nname: normalised name for matching lockfiles (see scan::norm_name)
        CREATE TABLE IF NOT EXISTS packages (
            vuln_id    TEXT NOT NULL,
            ecosystem  TEXT NOT NULL,
            name       TEXT NOT NULL,
            introduced TEXT NOT NULL DEFAULT '',
            fixed      TEXT NOT NULL DEFAULT '',
            advisory   TEXT NOT NULL DEFAULT '',
            versions   TEXT NOT NULL DEFAULT '',
            nname      TEXT NOT NULL DEFAULT '',
            notice     TEXT NOT NULL DEFAULT '',
            symbols    TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (vuln_id, ecosystem, name, advisory, introduced, fixed)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS ix_pkg_match ON packages(ecosystem, nname);

        CREATE TABLE IF NOT EXISTS cpe_match (
            vuln_id    TEXT NOT NULL,
            part       TEXT NOT NULL,      -- a (application) | o (OS) | h (hardware)
            vendor     TEXT NOT NULL,
            product    TEXT NOT NULL,
            version    TEXT NOT NULL,      -- exact version or * / -
            v_start    TEXT NOT NULL DEFAULT '',
            start_incl INTEGER NOT NULL DEFAULT 1,
            v_end      TEXT NOT NULL DEFAULT '',
            end_incl   INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS ix_cpe_prod ON cpe_match(vendor, product);
        CREATE INDEX IF NOT EXISTS ix_cpe_v ON cpe_match(vuln_id);

        CREATE TABLE IF NOT EXISTS products (
            vendor  TEXT NOT NULL,
            product TEXT NOT NULL,
            part    TEXT NOT NULL,
            n       INTEGER NOT NULL,
            kev     INTEGER NOT NULL DEFAULT 0,
            crit    INTEGER NOT NULL DEFAULT 0,
            latest  TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (vendor, product)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS vuln_cats (
            slug    TEXT NOT NULL,
            vuln_id TEXT NOT NULL,
            rank    INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (slug, vuln_id)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS ix_vc_v ON vuln_cats(vuln_id);

        CREATE TABLE IF NOT EXISTS cwe (
            id           INTEGER PRIMARY KEY,
            name         TEXT NOT NULL,
            abstraction  TEXT NOT NULL DEFAULT '',
            description  TEXT NOT NULL DEFAULT '',
            extended     TEXT NOT NULL DEFAULT '',
            alt_terms    TEXT NOT NULL DEFAULT '[]',
            consequences TEXT NOT NULL DEFAULT '[]',
            mitigations  TEXT NOT NULL DEFAULT '[]',
            detection    TEXT NOT NULL DEFAULT '[]',
            examples     TEXT NOT NULL DEFAULT '[]',
            platforms    TEXT NOT NULL DEFAULT '[]',
            capec        TEXT NOT NULL DEFAULT '',
            likelihood   TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS capec (
            id            INTEGER PRIMARY KEY,
            name          TEXT NOT NULL,
            description   TEXT NOT NULL DEFAULT '',
            likelihood    TEXT NOT NULL DEFAULT '',
            severity      TEXT NOT NULL DEFAULT '',
            flow          TEXT NOT NULL DEFAULT '[]',
            prerequisites TEXT NOT NULL DEFAULT '[]',
            skills        TEXT NOT NULL DEFAULT '[]',
            mitigations   TEXT NOT NULL DEFAULT '[]',
            examples      TEXT NOT NULL DEFAULT '[]'
        );

        CREATE TABLE IF NOT EXISTS attack (
            id          TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            domain      TEXT NOT NULL,
            tactics     TEXT NOT NULL DEFAULT '',
            platforms   TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            detection   TEXT NOT NULL DEFAULT '',
            url         TEXT NOT NULL DEFAULT '',
            sub         INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS attack_mitigation (
            technique   TEXT NOT NULL,
            mid         TEXT NOT NULL,
            name        TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            how         TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (technique, mid)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS vuln_attack (
            vuln_id   TEXT NOT NULL,
            technique TEXT NOT NULL,
            kind      TEXT NOT NULL DEFAULT '',
            comment   TEXT NOT NULL DEFAULT '',
            source    TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (vuln_id, technique, kind)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS enrich (
            vuln_id TEXT NOT NULL,
            source  TEXT NOT NULL,
            fetched INTEGER NOT NULL,
            body    TEXT NOT NULL,
            PRIMARY KEY (vuln_id, source)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS notes (
            vuln_id TEXT PRIMARY KEY,
            body    TEXT NOT NULL,
            updated TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS saved (
            vuln_id TEXT PRIMARY KEY,
            added   TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS history (
            vuln_id TEXT PRIMARY KEY,
            seen    TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS feeds_meta (
            url           TEXT PRIMARY KEY,
            etag          TEXT NOT NULL DEFAULT '',
            last_modified TEXT NOT NULL DEFAULT '',
            fetched       TEXT NOT NULL DEFAULT ''
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS vulns_fts USING fts5(
            id, title, description, vendor, product, cwes, cats, aliases,
            content='vulns', content_rowid='rowid', tokenize='unicode61 remove_diacritics 2'
        );
        "#,
    )?;
    // v3 columns added to existing tables
    let _ = conn.execute("ALTER TABLE capec ADD COLUMN attack TEXT NOT NULL DEFAULT ''", []);
    crate::scan::init_tables(conn)?;
    conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Write side (used by sync)
// ---------------------------------------------------------------------------

/// A vulnerability as produced by the NVD / OSV importers.
#[derive(Default, Debug, Clone)]
pub struct VulnIn {
    pub id: String,
    pub description: String,
    pub published: String,
    pub modified: String,
    pub status: String,
    pub cvss: Option<f64>,
    pub cvss_vector: String,
    pub cvss_version: String,
    pub severity: String,
    pub vendor: String,
    pub product: String,
    pub cwes: Vec<String>,
    pub cpes: Vec<String>,
    pub refs: Vec<Value>,
    pub affected: Vec<Value>,
    pub aliases: Vec<String>,
    pub kev_name: String,
    pub alt_title: String,
    pub source: String,
}

/// Insert or refresh a vulnerability from a primary source. Fields owned by
/// other importers (KEV, EPSS, exploit counters, categories) are preserved.
pub fn upsert_vuln(conn: &Connection, v: &VulnIn) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO vulns (id, description, published, modified, status, cvss, cvss_vector,
             cvss_version, severity, vendor, product, cwes, cpes, refs, affected, aliases, source, alt_title)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
         ON CONFLICT(id) DO UPDATE SET
             description = CASE WHEN excluded.description <> '' THEN excluded.description ELSE vulns.description END,
             published   = CASE WHEN excluded.published <> '' THEN excluded.published ELSE vulns.published END,
             modified    = excluded.modified,
             status      = excluded.status,
             cvss        = COALESCE(excluded.cvss, vulns.cvss),
             cvss_vector = CASE WHEN excluded.cvss_vector <> '' THEN excluded.cvss_vector ELSE vulns.cvss_vector END,
             cvss_version= CASE WHEN excluded.cvss_version <> '' THEN excluded.cvss_version ELSE vulns.cvss_version END,
             severity    = CASE WHEN excluded.severity <> '' THEN excluded.severity ELSE vulns.severity END,
             vendor      = CASE WHEN excluded.vendor <> '' THEN excluded.vendor ELSE vulns.vendor END,
             product     = CASE WHEN excluded.product <> '' THEN excluded.product ELSE vulns.product END,
             cwes        = CASE WHEN excluded.cwes <> '' THEN excluded.cwes ELSE vulns.cwes END,
             cpes        = CASE WHEN excluded.cpes <> '[]' THEN excluded.cpes ELSE vulns.cpes END,
             refs        = CASE WHEN excluded.refs <> '[]' THEN excluded.refs ELSE vulns.refs END,
             affected    = CASE WHEN excluded.affected <> '[]' THEN excluded.affected ELSE vulns.affected END,
             aliases     = CASE WHEN excluded.aliases <> '' THEN excluded.aliases ELSE vulns.aliases END,
             source      = excluded.source,
             alt_title   = CASE WHEN excluded.alt_title <> '' THEN excluded.alt_title ELSE vulns.alt_title END",
    )?
    .execute(params![
        v.id,
        v.description,
        v.published,
        v.modified,
        v.status,
        v.cvss,
        v.cvss_vector,
        v.cvss_version,
        v.severity,
        v.vendor,
        v.product,
        v.cwes.join(" "),
        serde_json::to_string(&v.cpes)?,
        serde_json::to_string(&v.refs)?,
        serde_json::to_string(&v.affected)?,
        v.aliases.join(" "),
        v.source,
        v.alt_title,
    ])?;
    Ok(())
}

/// Insert a vulnerability only if we do not have it yet (secondary sources such
/// as OSV for ids NVD does not know).
pub fn insert_vuln_if_missing(conn: &Connection, v: &VulnIn) -> Result<bool> {
    let exists: bool = conn
        .prepare_cached("SELECT 1 FROM vulns WHERE id = ?1")?
        .exists(params![v.id])?;
    if exists {
        return Ok(false);
    }
    upsert_vuln(conn, v)?;
    Ok(true)
}

#[derive(Default, Debug, Clone)]
pub struct ExploitIn {
    pub vuln_id: String,
    pub source: &'static str,
    pub reference: String,
    pub title: String,
    pub url: String,
    pub raw_url: String,
    pub kind: String,
    pub platform: String,
    pub author: String,
    pub date: String,
    pub verified: bool,
    pub screenshot: String,
    pub rank: i64,
    pub detail: String,
    pub extra: Value,
}

pub fn upsert_exploit(conn: &Connection, e: &ExploitIn) -> Result<()> {
    conn.prepare_cached(
        "INSERT OR REPLACE INTO exploits (vuln_id, source, ref, title, url, raw_url, kind, platform,
             author, date, verified, screenshot, rank, detail, extra)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
    )?
    .execute(params![
        e.vuln_id,
        e.source,
        e.reference,
        e.title,
        e.url,
        e.raw_url,
        e.kind,
        e.platform,
        e.author,
        e.date,
        e.verified as i64,
        e.screenshot,
        e.rank,
        e.detail,
        if e.extra.is_null() { "{}".to_string() } else { e.extra.to_string() },
    ])?;
    Ok(())
}

pub type CpeRow = (String, String, String, String, String, bool, String, bool);

pub fn replace_cpe_rows(conn: &Connection, vuln_id: &str, rows: &[CpeRow]) -> Result<()> {
    conn.prepare_cached("DELETE FROM cpe_match WHERE vuln_id = ?1")?.execute(params![vuln_id])?;
    let mut st = conn.prepare_cached(
        "INSERT INTO cpe_match (vuln_id, part, vendor, product, version, v_start, start_incl, v_end, end_incl)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    )?;
    for (part, vendor, product, version, s, si, e, ei) in rows {
        st.execute(params![vuln_id, part, vendor, product, version, s, *si as i64, e, *ei as i64])?;
    }
    Ok(())
}

/// One affected range (or explicit version list) of a package.
pub struct PackageRange<'a> {
    pub ecosystem: &'a str,
    pub name: &'a str,
    pub introduced: &'a str,
    pub fixed: &'a str,
    pub versions: &'a str,
    pub notice: &'a str,
    /// Vulnerable functions, space separated; "" when the advisory names none.
    pub symbols: &'a str,
}

pub fn upsert_package(conn: &Connection, vuln_id: &str, advisory: &str, p: &PackageRange) -> Result<()> {
    conn.prepare_cached(
        "INSERT OR REPLACE INTO packages (vuln_id, ecosystem, name, introduced, fixed, advisory, versions, nname, notice, symbols)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
    )?
    .execute(params![
        vuln_id,
        p.ecosystem,
        p.name,
        p.introduced,
        p.fixed,
        advisory,
        p.versions,
        crate::scan::norm_name(p.ecosystem, p.name),
        p.notice,
        p.symbols
    ])?;
    Ok(())
}

/// A vulnerability's reference URLs, in order.
pub fn ref_urls(conn: &Connection, id: &str) -> Vec<String> {
    let refs: String = conn.query_row("SELECT refs FROM vulns WHERE id = ?1", params![id], |r| r.get(0)).unwrap_or_default();
    serde_json::from_str::<Vec<Value>>(&refs)
        .unwrap_or_default()
        .iter()
        .filter_map(|r| r["url"].as_str().map(str::to_string))
        .collect()
}

pub fn feed_meta(conn: &Connection, url: &str) -> (String, String) {
    conn.query_row(
        "SELECT etag, last_modified FROM feeds_meta WHERE url = ?1",
        params![url],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    )
    .unwrap_or_default()
}

pub fn set_feed_meta(conn: &Connection, url: &str, etag: &str, lm: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO feeds_meta (url, etag, last_modified, fetched) VALUES (?1,?2,?3,?4)
         ON CONFLICT(url) DO UPDATE SET etag=excluded.etag, last_modified=excluded.last_modified,
         fetched=excluded.fetched",
        params![url, etag, lm, now()],
    )?;
    Ok(())
}

pub fn clear_feed_meta(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM feeds_meta", [])?;
    Ok(())
}

pub fn now() -> String {
    let f = time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
    time::OffsetDateTime::now_utc().format(f).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Read side (used by the UI)
// ---------------------------------------------------------------------------

/// Compact row used by cards, shelves and track lists.
#[derive(Serialize, Debug, Clone)]
pub struct Card {
    pub id: String,
    pub title: String,
    pub vendor: String,
    pub product: String,
    pub published: String,
    pub cvss: Option<f64>,
    pub severity: String,
    pub epss: Option<f64>,
    pub epss_pct: Option<f64>,
    pub kev: bool,
    pub kev_added: String,
    pub ransomware: bool,
    pub n_edb: i64,
    pub n_msf: i64,
    pub n_nuclei: i64,
    pub n_poc: i64,
    pub cats: Vec<String>,
    pub summary: String,
}

pub const CARD_COLS: &str = "v.id, v.title, v.vendor, v.product, v.published, v.cvss, v.severity,
    v.epss, v.epss_pct, v.kev, v.kev_added, v.kev_ransomware, v.n_edb, v.n_msf, v.n_nuclei,
    v.n_poc, v.cats, substr(v.description, 1, 260)";

pub fn card_from(r: &rusqlite::Row) -> rusqlite::Result<Card> {
    let cats: String = r.get(16)?;
    Ok(Card {
        id: r.get(0)?,
        title: r.get(1)?,
        vendor: r.get(2)?,
        product: r.get(3)?,
        published: r.get(4)?,
        cvss: r.get(5)?,
        severity: r.get(6)?,
        epss: r.get(7)?,
        epss_pct: r.get(8)?,
        kev: r.get::<_, i64>(9)? != 0,
        kev_added: r.get(10)?,
        ransomware: r.get::<_, String>(11)?.eq_ignore_ascii_case("known"),
        n_edb: r.get(12)?,
        n_msf: r.get(13)?,
        n_nuclei: r.get(14)?,
        n_poc: r.get(15)?,
        cats: cats.split_whitespace().map(str::to_string).collect(),
        summary: r.get(17)?,
    })
}

/// One vulnerability's card, if it is in the library.
pub fn card(conn: &Connection, id: &str) -> Result<Option<Card>> {
    Ok(cards(conn, "WHERE v.id = ?1", &[&id])?.into_iter().next())
}

pub fn cards(conn: &Connection, sql_tail: &str, p: &[&dyn rusqlite::ToSql]) -> Result<Vec<Card>> {
    let sql = format!("SELECT {CARD_COLS} FROM vulns v {sql_tail}");
    let mut st = conn.prepare_cached(&sql)?;
    let rows = st.query_map(p, card_from)?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

/// Filters shared by category pages, search and "see all" lists.
#[derive(Deserialize, Default, Debug, Clone)]
#[serde(default)]
pub struct Filters {
    pub severity: Vec<String>, // CRITICAL HIGH MEDIUM LOW
    pub kev: bool,
    pub exploit: bool,         // any public exploit / PoC / module / template
    pub msf: bool,
    pub nuclei: bool,
    pub poc: bool,
    pub rce: bool,
    pub year: Option<i32>,
    pub min_epss: Option<f64>,
    pub category: Option<String>,
    pub sort: String,          // new | heat | cvss | epss | kev | updated | id
}

/// Builds `JOIN ... WHERE ...` for the filters. Extra conditions (already
/// using placeholders pushed into `args`) are AND-ed in.
pub fn filter_sql(
    f: &Filters,
    args: &mut Vec<Box<dyn rusqlite::ToSql>>,
    extra: &[String],
) -> String {
    let mut w: Vec<String> = extra.to_vec();
    let mut join = String::new();
    if let Some(c) = f.category.as_ref().filter(|c| !c.is_empty()) {
        join = "JOIN vuln_cats vc ON vc.vuln_id = v.id".into();
        args.push(Box::new(c.clone()));
        w.push(format!("vc.slug = ?{}", args.len()));
    }
    let sev: Vec<String> = f
        .severity
        .iter()
        .filter(|s| ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"].contains(&s.as_str()))
        .map(|s| format!("'{s}'"))
        .collect();
    if !sev.is_empty() {
        w.push(format!("v.severity IN ({})", sev.join(",")));
    }
    if f.kev {
        w.push("v.kev = 1".into());
    }
    if f.exploit {
        w.push("(v.n_edb + v.n_msf + v.n_nuclei + v.n_poc) > 0".into());
    }
    if f.msf {
        w.push("v.n_msf > 0".into());
    }
    if f.nuclei {
        w.push("v.n_nuclei > 0".into());
    }
    if f.poc {
        w.push("v.n_poc > 0".into());
    }
    if f.rce {
        w.push("(' ' || v.cats || ' ') LIKE '% rce %'".into());
    }
    if let Some(y) = f.year {
        args.push(Box::new(format!("{y}")));
        w.push(format!("substr(v.published,1,4) = ?{}", args.len()));
    }
    if let Some(e) = f.min_epss {
        args.push(Box::new(e));
        w.push(format!("v.epss >= ?{}", args.len()));
    }
    if w.is_empty() {
        join
    } else {
        format!("{join} WHERE {}", w.join(" AND "))
    }
}

pub fn order_sql(sort: &str) -> &'static str {
    match sort {
        "heat" => "ORDER BY v.heat DESC, v.published DESC",
        "cvss" => "ORDER BY v.cvss IS NULL, v.cvss DESC, v.published DESC",
        "epss" => "ORDER BY v.epss IS NULL, v.epss DESC",
        "kev" => "ORDER BY v.kev_added DESC",
        "updated" => "ORDER BY v.modified DESC",
        "id" => "ORDER BY v.id DESC",
        "old" => "ORDER BY v.published ASC",
        _ => "ORDER BY v.published DESC",
    }
}

pub fn list(conn: &Connection, f: &Filters, offset: i64, limit: i64) -> Result<(Vec<Card>, i64)> {
    list_where(conn, f, "", offset, limit)
}

/// `list` with an extra raw SQL condition (no placeholders).
pub fn list_where(conn: &Connection, f: &Filters, extra: &str, offset: i64, limit: i64) -> Result<(Vec<Card>, i64)> {
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    let ex: Vec<String> = if extra.is_empty() { vec![] } else { vec![extra.to_string()] };
    let wh = filter_sql(f, &mut args, &ex);
    let ord = order_sql(&f.sort);
    let total: i64 = {
        let sql = format!("SELECT COUNT(*) FROM vulns v {wh}");
        let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
        conn.prepare_cached(&sql)?.query_row(refs.as_slice(), |r| r.get(0))?
    };
    args.push(Box::new(limit));
    let li = args.len();
    args.push(Box::new(offset));
    let oi = args.len();
    let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    let rows = cards(conn, &format!("{wh} {ord} LIMIT ?{li} OFFSET ?{oi}"), refs.as_slice())?;
    Ok((rows, total))
}

/// Full-text search. Accepts CVE ids, products, bug classes, free text.
/// Names the security world uses for famous vulnerabilities; NVD's own
/// descriptions rarely contain them. Keys are lower case without spaces,
/// hyphens or dots.
const NICKNAMES: &[(&str, &[&str])] = &[
    ("log4shell", &["CVE-2021-44228", "CVE-2021-45046"]),
    ("heartbleed", &["CVE-2014-0160"]),
    ("shellshock", &["CVE-2014-6271", "CVE-2014-7169"]),
    ("eternalblue", &["CVE-2017-0144"]),
    ("bluekeep", &["CVE-2019-0708"]),
    ("spring4shell", &["CVE-2022-22965"]),
    ("text4shell", &["CVE-2022-42889"]),
    ("proxylogon", &["CVE-2021-26855"]),
    ("proxyshell", &["CVE-2021-34473", "CVE-2021-34523", "CVE-2021-31207"]),
    ("printnightmare", &["CVE-2021-34527"]),
    ("zerologon", &["CVE-2020-1472"]),
    ("dirtycow", &["CVE-2016-5195"]),
    ("dirtypipe", &["CVE-2022-0847"]),
    ("pwnkit", &["CVE-2021-4034"]),
    ("smbghost", &["CVE-2020-0796"]),
    ("follina", &["CVE-2022-30190"]),
    ("poodle", &["CVE-2014-3566"]),
    ("ghost", &["CVE-2015-0235"]),
    ("meltdown", &["CVE-2017-5754"]),
    ("spectre", &["CVE-2017-5753", "CVE-2017-5715"]),
    ("baronsamedit", &["CVE-2021-3156"]),
    ("regresshion", &["CVE-2024-6387"]),
    ("citrixbleed", &["CVE-2023-4966"]),
    ("looneytunables", &["CVE-2023-4911"]),
    ("xzbackdoor", &["CVE-2024-3094"]),
    ("drupalgeddon2", &["CVE-2018-7600"]),
    ("sambacry", &["CVE-2017-7494"]),
    ("imagetragick", &["CVE-2016-3714"]),
    ("stagefright", &["CVE-2015-1538"]),
];

fn nickname_ids(q: &str) -> &'static [&'static str] {
    let key: String = q.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    NICKNAMES.iter().find(|(k, _)| *k == key).map(|(_, ids)| *ids).unwrap_or(&[])
}

pub fn search(conn: &Connection, q: &str, f: &Filters, limit: i64) -> Result<Vec<Card>> {
    let q = q.trim();
    if q.is_empty() {
        return Ok(vec![]);
    }
    // A famous nickname (log4shell, heartbleed…): its vulnerabilities first.
    let nick = nickname_ids(q);
    if !nick.is_empty() {
        let mut out: Vec<Card> = nick.iter().filter_map(|id| cards(conn, "WHERE v.id = ?1", &[id]).ok()?.into_iter().next()).collect();
        let seen: std::collections::HashSet<String> = out.iter().map(|c| c.id.clone()).collect();
        let rest = search_text(conn, q, f, limit)?;
        out.extend(rest.into_iter().filter(|c| !seen.contains(&c.id)));
        out.truncate(limit.max(1) as usize);
        return Ok(out);
    }
    search_text(conn, q, f, limit)
}

fn search_text(conn: &Connection, q: &str, f: &Filters, limit: i64) -> Result<Vec<Card>> {
    // Exact id first (CVE-2021-44228, GHSA-xxxx...).
    let up = q.to_uppercase();
    if up.starts_with("CVE-") || up.starts_with("GHSA-") || (up.contains('-') && up.len() > 8) {
        let exact = cards(conn, "WHERE v.id = ?1", &[&up])?;
        if !exact.is_empty() {
            return Ok(exact);
        }
    }
    let fts: String = q
        .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_' && c != '.')
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{}\"*", t.replace('"', "")))
        .collect::<Vec<_>>()
        .join(" ");
    if fts.is_empty() {
        return Ok(vec![]);
    }
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(fts)];
    let cond = "v.rowid IN (SELECT rowid FROM vulns_fts WHERE vulns_fts MATCH ?1 ORDER BY rank LIMIT 5000)".to_string();
    let wh = filter_sql(f, &mut args, &[cond]);
    args.push(Box::new(limit));
    let li = args.len();
    let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    let ord = if f.sort.is_empty() { "ORDER BY v.heat DESC, v.published DESC" } else { order_sql(&f.sort) };
    cards(conn, &format!("{wh} {ord} LIMIT ?{li}"), refs.as_slice())
}

#[derive(Serialize, Debug, Clone)]
pub struct ExploitRow {
    pub source: String,
    pub reference: String,
    pub title: String,
    pub url: String,
    pub raw_url: String,
    pub kind: String,
    pub platform: String,
    pub author: String,
    pub date: String,
    pub verified: bool,
    pub screenshot: String,
    pub rank: i64,
    pub detail: String,
    pub extra: Value,
}

#[derive(Serialize, Debug, Clone)]
pub struct PackageRow {
    pub ecosystem: String,
    pub name: String,
    pub introduced: String,
    pub fixed: String,
    pub advisory: String,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct CweRow {
    pub id: i64,
    pub name: String,
    pub abstraction: String,
    pub description: String,
    pub extended: String,
    pub alt_terms: Value,
    pub consequences: Value,
    pub mitigations: Value,
    pub detection: Value,
    pub examples: Value,
    pub platforms: Value,
    pub likelihood: String,
    pub capec: Vec<CapecRow>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct CapecRow {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub likelihood: String,
    pub severity: String,
    pub flow: Value,
    pub prerequisites: Value,
    pub skills: Value,
    pub mitigations: Value,
    pub examples: Value,
}

#[derive(Serialize, Debug, Clone)]
pub struct VulnFull {
    pub card: Card,
    pub description: String,
    pub modified: String,
    pub status: String,
    pub cvss_vector: String,
    pub cvss_version: String,
    pub kev_due: String,
    pub kev_action: String,
    pub kev_name: String,
    pub kev_notes: String,
    pub cwes: Vec<String>,
    pub cpes: Value,
    pub refs: Value,
    pub affected: Value,
    pub aliases: Vec<String>,
    pub source: String,
}

fn parse_json(s: String) -> Value {
    serde_json::from_str(&s).unwrap_or(Value::Array(vec![]))
}

pub fn vuln_full(conn: &Connection, id: &str) -> Result<Option<VulnFull>> {
    let sql = format!(
        "SELECT {CARD_COLS}, v.description, v.modified, v.status, v.cvss_vector, v.cvss_version,
                v.kev_due, v.kev_action, v.kev_name, v.kev_notes, v.cwes, v.cpes, v.refs,
                v.affected, v.aliases, v.source
         FROM vulns v WHERE v.id = ?1"
    );
    let r = conn
        .query_row(&sql, params![id], |r| {
            Ok(VulnFull {
                card: card_from(r)?,
                description: r.get(18)?,
                modified: r.get(19)?,
                status: r.get(20)?,
                cvss_vector: r.get(21)?,
                cvss_version: r.get(22)?,
                kev_due: r.get(23)?,
                kev_action: r.get(24)?,
                kev_name: r.get(25)?,
                kev_notes: r.get(26)?,
                cwes: r.get::<_, String>(27)?.split_whitespace().map(str::to_string).collect(),
                cpes: parse_json(r.get(28)?),
                refs: parse_json(r.get(29)?),
                affected: parse_json(r.get(30)?),
                aliases: r.get::<_, String>(31)?.split_whitespace().map(str::to_string).collect(),
                source: r.get(32)?,
            })
        })
        .optional()?;
    Ok(r)
}

pub fn exploits_for(conn: &Connection, id: &str) -> Result<Vec<ExploitRow>> {
    let mut st = conn.prepare_cached(
        "SELECT source, ref, title, url, raw_url, kind, platform, author, date, verified,
                screenshot, rank, detail, extra
         FROM exploits WHERE vuln_id = ?1
         ORDER BY CASE source WHEN 'metasploit' THEN 0 WHEN 'exploitdb' THEN 1
                  WHEN 'nuclei' THEN 2 WHEN 'vulhub' THEN 3 ELSE 4 END, rank DESC, verified DESC, date DESC",
    )?;
    let rows = st.query_map(params![id], |r| {
        Ok(ExploitRow {
            source: r.get(0)?,
            reference: r.get(1)?,
            title: r.get(2)?,
            url: r.get(3)?,
            raw_url: r.get(4)?,
            kind: r.get(5)?,
            platform: r.get(6)?,
            author: r.get(7)?,
            date: r.get(8)?,
            verified: r.get::<_, i64>(9)? != 0,
            screenshot: r.get(10)?,
            rank: r.get(11)?,
            detail: r.get(12)?,
            extra: serde_json::from_str(&r.get::<_, String>(13)?).unwrap_or(Value::Null),
        })
    })?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

pub fn packages_for(conn: &Connection, id: &str) -> Result<Vec<PackageRow>> {
    let mut st = conn.prepare_cached(
        "SELECT ecosystem, name, introduced, fixed, advisory FROM packages WHERE vuln_id = ?1
         ORDER BY ecosystem, name",
    )?;
    let rows = st.query_map(params![id], |r| {
        Ok(PackageRow {
            ecosystem: r.get(0)?,
            name: r.get(1)?,
            introduced: r.get(2)?,
            fixed: r.get(3)?,
            advisory: r.get(4)?,
        })
    })?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

pub fn capec(conn: &Connection, id: i64) -> Result<Option<CapecRow>> {
    Ok(conn
        .query_row(
            "SELECT id, name, description, likelihood, severity, flow, prerequisites, skills,
                    mitigations, examples FROM capec WHERE id = ?1",
            params![id],
            |r| {
                Ok(CapecRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    description: r.get(2)?,
                    likelihood: r.get(3)?,
                    severity: r.get(4)?,
                    flow: parse_json(r.get(5)?),
                    prerequisites: parse_json(r.get(6)?),
                    skills: parse_json(r.get(7)?),
                    mitigations: parse_json(r.get(8)?),
                    examples: parse_json(r.get(9)?),
                })
            },
        )
        .optional()?)
}

pub fn cwe(conn: &Connection, id: i64, with_capec: usize) -> Result<Option<CweRow>> {
    let row = conn
        .query_row(
            "SELECT id, name, abstraction, description, extended, alt_terms, consequences,
                    mitigations, detection, examples, platforms, capec, likelihood
             FROM cwe WHERE id = ?1",
            params![id],
            |r| {
                Ok((
                    CweRow {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        abstraction: r.get(2)?,
                        description: r.get(3)?,
                        extended: r.get(4)?,
                        alt_terms: parse_json(r.get(5)?),
                        consequences: parse_json(r.get(6)?),
                        mitigations: parse_json(r.get(7)?),
                        detection: parse_json(r.get(8)?),
                        examples: parse_json(r.get(9)?),
                        platforms: parse_json(r.get(10)?),
                        likelihood: r.get(12)?,
                        capec: vec![],
                    },
                    r.get::<_, String>(11)?,
                ))
            },
        )
        .optional()?;
    let Some((mut c, capec_ids)) = row else { return Ok(None) };
    for cid in capec_ids
        .split_whitespace()
        .filter_map(|s| s.parse::<i64>().ok())
        .take(with_capec)
    {
        if let Some(p) = capec(conn, cid)? {
            c.capec.push(p);
        }
    }
    Ok(Some(c))
}

pub fn cwe_name(conn: &Connection, id: i64) -> Option<String> {
    conn.query_row("SELECT name FROM cwe WHERE id = ?1", params![id], |r| r.get(0)).ok()
}

pub fn get_setting(conn: &Connection, key: &str) -> String {
    conn.query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0))
        .unwrap_or_default()
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub fn note(conn: &Connection, id: &str) -> String {
    conn.query_row("SELECT body FROM notes WHERE vuln_id = ?1", params![id], |r| r.get(0))
        .unwrap_or_default()
}

pub fn save_note(conn: &Connection, id: &str, body: &str) -> Result<()> {
    if body.trim().is_empty() {
        conn.execute("DELETE FROM notes WHERE vuln_id = ?1", params![id])?;
    } else {
        conn.execute(
            "INSERT INTO notes (vuln_id, body, updated) VALUES (?1, ?2, ?3)
             ON CONFLICT(vuln_id) DO UPDATE SET body = excluded.body, updated = excluded.updated",
            params![id, body, now()],
        )?;
    }
    Ok(())
}

pub fn is_saved(conn: &Connection, id: &str) -> bool {
    conn.query_row("SELECT 1 FROM saved WHERE vuln_id = ?1", params![id], |_| Ok(()))
        .is_ok()
}

pub fn toggle_saved(conn: &Connection, id: &str) -> Result<bool> {
    if is_saved(conn, id) {
        conn.execute("DELETE FROM saved WHERE vuln_id = ?1", params![id])?;
        Ok(false)
    } else {
        conn.execute("INSERT INTO saved (vuln_id, added) VALUES (?1, ?2)", params![id, now()])?;
        Ok(true)
    }
}

pub fn touch_history(conn: &Connection, id: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO history (vuln_id, seen) VALUES (?1, ?2)
         ON CONFLICT(vuln_id) DO UPDATE SET seen = excluded.seen",
        params![id, now()],
    )?;
    // keep the last 300
    conn.execute(
        "DELETE FROM history WHERE vuln_id NOT IN (SELECT vuln_id FROM history ORDER BY seen DESC LIMIT 300)",
        [],
    )?;
    Ok(())
}

pub fn enrich_get(conn: &Connection, id: &str, source: &str, max_age_s: i64) -> Option<Value> {
    let (fetched, body): (i64, String) = conn
        .query_row(
            "SELECT fetched, body FROM enrich WHERE vuln_id = ?1 AND source = ?2",
            params![id, source],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()?;
    if time::OffsetDateTime::now_utc().unix_timestamp() - fetched > max_age_s {
        return None;
    }
    serde_json::from_str(&body).ok()
}

pub fn enrich_put(conn: &Connection, id: &str, source: &str, body: &Value) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO enrich (vuln_id, source, fetched, body) VALUES (?1,?2,?3,?4)",
        params![id, source, time::OffsetDateTime::now_utc().unix_timestamp(), body.to_string()],
    )?;
    Ok(())
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Stats {
    pub total: i64,
    pub kev: i64,
    pub with_exploit: i64,
    pub msf: i64,
    pub nuclei: i64,
    pub poc: i64,
    pub edb: i64,
    pub critical: i64,
    pub packages: i64,
    pub cwe: i64,
    pub capec: i64,
    pub last_sync: String,
    pub newest: String,
    pub db_bytes: i64,
}

pub fn stats(conn: &Connection) -> Result<Stats> {
    let one = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
    let page_count = one("PRAGMA page_count");
    let page_size = one("PRAGMA page_size");
    Ok(Stats {
        total: one("SELECT COUNT(*) FROM vulns"),
        kev: one("SELECT COUNT(*) FROM vulns WHERE kev = 1"),
        with_exploit: one("SELECT COUNT(*) FROM vulns WHERE n_edb + n_msf + n_nuclei + n_poc > 0"),
        msf: one("SELECT COUNT(*) FROM vulns WHERE n_msf > 0"),
        nuclei: one("SELECT COUNT(*) FROM vulns WHERE n_nuclei > 0"),
        poc: one("SELECT COUNT(*) FROM vulns WHERE n_poc > 0"),
        edb: one("SELECT COUNT(*) FROM vulns WHERE n_edb > 0"),
        critical: one("SELECT COUNT(*) FROM vulns WHERE severity = 'CRITICAL'"),
        packages: one("SELECT COUNT(*) FROM packages"),
        cwe: one("SELECT COUNT(*) FROM cwe"),
        capec: one("SELECT COUNT(*) FROM capec"),
        last_sync: get_setting(conn, "last_sync"),
        newest: conn
            .query_row("SELECT MAX(published) FROM vulns", [], |r| r.get::<_, Option<String>>(0))
            .ok()
            .flatten()
            .unwrap_or_default(),
        db_bytes: page_count * page_size,
    })
}

pub fn category_counts(conn: &Connection) -> Result<Vec<(String, i64, i64)>> {
    let mut st = conn.prepare(
        "SELECT vc.slug, COUNT(*), SUM(v.kev) FROM vuln_cats vc JOIN vulns v ON v.id = vc.vuln_id
         GROUP BY vc.slug",
    )?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<i64>>(2)?.unwrap_or(0))))?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

/// ATT&CK techniques for a vulnerability: direct CTID mappings (KEV) first,
/// then techniques reached through its CWEs -> CAPEC attack patterns.
pub fn attack_for(conn: &Connection, id: &str, cwes: &[String]) -> Result<Vec<Value>> {
    let mut out: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let tech = |tid: &str| -> Option<Value> {
        conn.query_row(
            "SELECT id, name, domain, tactics, platforms, description, detection, url FROM attack WHERE id = ?1",
            params![tid],
            |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "domain": r.get::<_, String>(2)?,
                    "tactics": r.get::<_, String>(3)?.split_whitespace().collect::<Vec<_>>(), "platforms": r.get::<_, String>(4)?,
                    "description": r.get::<_, String>(5)?, "detection": r.get::<_, String>(6)?, "url": r.get::<_, String>(7)?,
                }))
            },
        )
        .ok()
    };
    let mitigations = |tid: &str| -> Vec<Value> {
        let mut st = match conn.prepare_cached("SELECT mid, name, how, description FROM attack_mitigation WHERE technique = ?1 LIMIT 8") {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        st.query_map(params![tid], |r| {
            Ok(serde_json::json!({ "id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "how": r.get::<_, String>(2)?, "description": r.get::<_, String>(3)? }))
        })
        .map(|it| it.filter_map(|x| x.ok()).collect())
        .unwrap_or_default()
    };
    {
        let mut st = conn.prepare_cached("SELECT technique, kind, comment FROM vuln_attack WHERE vuln_id = ?1")?;
        let rows: Vec<(String, String, String)> = st
            .query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .filter_map(|x| x.ok())
            .collect();
        for (t, kind, comment) in rows {
            if let Some(mut v) = tech(&t) {
                if seen.insert(t.clone()) {
                    v["why"] = Value::String(format!("{} (CTID mapping)", kind.replace('_', " ")));
                    v["comment"] = Value::String(comment);
                    v["mitigations"] = Value::Array(mitigations(&t));
                    out.push(v);
                }
            }
        }
    }
    for c in cwes {
        let Some(n) = c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()) else { continue };
        let capecs: String = conn.query_row("SELECT capec FROM cwe WHERE id = ?1", params![n], |r| r.get(0)).unwrap_or_default();
        for cid in capecs.split_whitespace().filter_map(|x| x.parse::<i64>().ok()).take(8) {
            let (cname, attack): (String, String) = conn
                .query_row("SELECT name, attack FROM capec WHERE id = ?1", params![cid], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap_or_default();
            for t in attack.split_whitespace() {
                if out.len() >= 14 || !seen.insert(t.to_string()) {
                    continue;
                }
                if let Some(mut v) = tech(t) {
                    v["why"] = Value::String(format!("via {c} → CAPEC-{cid} {cname}"));
                    v["mitigations"] = Value::Array(mitigations(t));
                    out.push(v);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod search_tests {
    #[test]
    fn now_is_second_precision_utc() {
        // stored timestamps (last_sync, saved items) keep the old chrono shape
        let n = super::now();
        assert_eq!(n.len(), 20, "{n}");
        assert!(n.ends_with('Z') && n.as_bytes()[10] == b'T', "{n}");
        assert!(time::OffsetDateTime::parse(&n, &time::format_description::well_known::Rfc3339).is_ok());
    }

    #[test]
    fn nicknames_ignore_case_spaces_and_hyphens() {
        assert_eq!(super::nickname_ids("Log4Shell"), ["CVE-2021-44228", "CVE-2021-45046"]);
        assert_eq!(super::nickname_ids("Dirty Pipe"), ["CVE-2022-0847"]);
        assert_eq!(super::nickname_ids("dirty-cow"), ["CVE-2016-5195"]);
        assert_eq!(super::nickname_ids("XZ backdoor"), ["CVE-2024-3094"]);
        assert!(super::nickname_ids("log4j").is_empty());
        let mut keys: Vec<_> = super::NICKNAMES.iter().map(|(k, _)| *k).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), super::NICKNAMES.len());
        assert!(super::NICKNAMES.iter().all(|(k, ids)| k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) && ids.iter().all(|i| i.starts_with("CVE-"))));
    }
}
