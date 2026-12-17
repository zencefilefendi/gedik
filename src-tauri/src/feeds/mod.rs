//! Public intelligence feeds. Each importer downloads (with HTTP caching, so an
//! unchanged feed is not downloaded or parsed again) and writes into SQLite.
//!
//! Sources
//!   nvd        NIST NVD 2.0 yearly + modified feeds (every CVE since 1999)
//!   kev        CISA Known Exploited Vulnerabilities
//!   epss       FIRST EPSS exploit-prediction scores (daily)
//!   exploitdb  Exploit-DB (OffSec) exploit archive
//!   metasploit Rapid7 Metasploit module metadata
//!   nuclei     ProjectDiscovery nuclei CVE templates
//!   pocgithub  nomi-sec PoC-in-GitHub index
//!   osv        OSV.dev bulk exports (GitHub Security Advisories, PyPI, npm, Go, crates.io, ...)
//!   mitre      MITRE CWE + CAPEC catalogs
//!   attack     MITRE ATT&CK (enterprise/mobile/ics) + CTID KEV mappings
//!   vulhub     Vulhub docker labs per CVE

pub mod attack;
pub mod epss;
pub mod exploitdb;
pub mod kev;
pub mod metasploit;
pub mod mitre;
pub mod nuclei;
pub mod nvd;
pub mod osv;
pub mod pocgithub;
pub mod vulhub;

use anyhow::{anyhow, Result};
use rusqlite::Connection;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const UA: &str = concat!("Gedik/", env!("CARGO_PKG_VERSION"), " (open-source vulnerability library)");

/// Progress sink: (stage, detail, fraction 0..1 or negative for indeterminate).
pub type Progress<'a> = &'a (dyn Fn(&str, &str, f64) + Send + Sync);

pub struct Ctx<'a> {
    pub rt: &'a tokio::runtime::Runtime,
    pub http: reqwest::Client,
    pub conn: &'a Connection,
    pub cache: PathBuf,
    pub force: bool,
    pub progress: Progress<'a>,
    pub cancel: &'a std::sync::atomic::AtomicBool,
    /// Tests only: serve files from this directory instead of the network. A
    /// fixture has the cache's file name for its URL; a missing one reads as
    /// "unchanged", so a test can feed just the feeds it cares about.
    pub fixtures: Option<PathBuf>,
}

impl<'a> Ctx<'a> {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn report(&self, stage: &str, detail: &str, frac: f64) {
        (self.progress)(stage, detail, frac)
    }

    /// Download `url` into the cache. Returns `Some(path)` when there is new
    /// content to import, `None` when the server says it has not changed and
    /// we already imported it (HTTP 304 / same ETag).
    pub fn fetch(&self, url: &str, stage: &str, label: &str) -> Result<Option<PathBuf>> {
        let name: String = url
            .trim_start_matches("https://")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
            .collect();
        if let Some(dir) = &self.fixtures {
            let p = dir.join(&name);
            return Ok(p.exists().then_some(p));
        }
        let path = self.cache.join(name);
        let (etag, lm) = crate::db::feed_meta(self.conn, url);
        let have = path.exists();
        let url_s = url.to_string();
        let mut last_err = String::new();
        for attempt in 1..=4u64 {
            if self.cancelled() {
                return Err(anyhow!("cancelled"));
            }
            let res: Result<Option<(String, String)>> = self.rt.block_on(async {
                let mut req = self.http.get(&url_s);
                if have && !self.force {
                    if !etag.is_empty() {
                        req = req.header("If-None-Match", &etag);
                    }
                    if !lm.is_empty() {
                        req = req.header("If-Modified-Since", &lm);
                    }
                }
                let mut resp = req.send().await?;
                let status = resp.status();
                if status == reqwest::StatusCode::NOT_MODIFIED {
                    return Ok(None);
                }
                if !status.is_success() {
                    return Err(anyhow!("HTTP {status}"));
                }
                let new_etag = header(&resp, "etag");
                let new_lm = header(&resp, "last-modified");
                let total = resp.content_length().unwrap_or(0) as f64;
                let tmp = path.with_extension("part");
                let mut f = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
                let mut got = 0f64;
                let mut last_tick = std::time::Instant::now();
                while let Some(chunk) = resp.chunk().await? {
                    f.write_all(&chunk)?;
                    got += chunk.len() as f64;
                    if last_tick.elapsed().as_millis() > 250 {
                        last_tick = std::time::Instant::now();
                        let mb = got / 1_048_576.0;
                        let detail = if total > 0.0 {
                            format!("{label} — downloading {mb:.1} / {:.1} MB", total / 1_048_576.0)
                        } else {
                            format!("{label} — downloading {mb:.1} MB")
                        };
                        (self.progress)(stage, &detail, if total > 0.0 { got / total } else { -1.0 });
                    }
                    if self.cancelled() {
                        return Err(anyhow!("cancelled"));
                    }
                }
                f.flush()?;
                drop(f);
                std::fs::rename(&tmp, &path)?;
                Ok(Some((new_etag, new_lm)))
            });
            match res {
                Ok(None) => return Ok(None),
                Ok(Some((e, l))) => {
                    // An unchanged ETag means the same bytes: nothing to import.
                    if have && !self.force && !e.is_empty() && e == etag {
                        return Ok(None);
                    }
                    self.pending_meta(url, &e, &l);
                    return Ok(Some(path));
                }
                Err(e) => {
                    last_err = e.to_string();
                    if last_err == "cancelled" {
                        return Err(e);
                    }
                    if attempt < 4 {
                        (self.progress)(stage, &format!("{label} — retry {attempt} ({last_err})"), -1.0);
                        std::thread::sleep(std::time::Duration::from_secs(4 * attempt));
                    }
                }
            }
        }
        Err(anyhow!("{label}: {last_err}"))
    }

    /// The ETag is only recorded once the import succeeded (see `commit_meta`),
    /// so a crash mid-import makes the next sync import again.
    fn pending_meta(&self, url: &str, etag: &str, lm: &str) {
        PENDING.with(|p| p.borrow_mut().push((url.to_string(), etag.to_string(), lm.to_string())));
    }

    pub fn commit_meta(&self) {
        PENDING.with(|p| {
            for (u, e, l) in p.borrow_mut().drain(..) {
                let _ = crate::db::set_feed_meta(self.conn, &u, &e, &l);
            }
        });
    }
}

thread_local! {
    static PENDING: std::cell::RefCell<Vec<(String, String, String)>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn header(resp: &reqwest::Response, name: &str) -> String {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

pub fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(UA)
        .connect_timeout(std::time::Duration::from_secs(20))
        .timeout(std::time::Duration::from_secs(900))
        .build()?)
}

pub fn gz_reader(path: &Path) -> Result<impl std::io::Read> {
    Ok(flate2::read::GzDecoder::new(std::io::BufReader::with_capacity(
        1 << 20,
        std::fs::File::open(path)?,
    )))
}

/// One import transaction, committed every `every` calls of `tick`. Dropped
/// without `commit`/`finish` (an error mid-import) it rolls back, so the
/// connection is never left inside an open transaction.
pub struct Batch<'c> {
    conn: &'c Connection,
    n: usize,
    every: usize,
    done: bool,
}

impl<'c> Batch<'c> {
    pub fn begin(conn: &'c Connection, every: usize) -> Result<Self> {
        conn.execute_batch("BEGIN")?;
        Ok(Self { conn, n: 0, every, done: false })
    }
    pub fn tick(&mut self) -> Result<()> {
        self.n += 1;
        if self.n.is_multiple_of(self.every) {
            self.conn.execute_batch("COMMIT; BEGIN")?;
        }
        Ok(())
    }
    pub fn commit(mut self) -> Result<()> {
        self.done = true;
        self.conn.execute_batch("COMMIT")?;
        Ok(())
    }
    /// Commit, unless the import recognised nothing: then roll back (keeping
    /// the previous data, which the import may have deleted first) and fail
    /// loudly, because the source has most likely changed its format.
    pub fn finish(mut self, recognised: usize, what: &str) -> Result<()> {
        self.done = true;
        if recognised == 0 {
            self.conn.execute_batch("ROLLBACK")?;
            return Err(anyhow!("{what}: the feed changed format, nothing was recognised; the previous data is kept"));
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(())
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

/// Normalise "2021-12-10T10:15:09.143" / "2021-12-10" to "YYYY-MM-DDTHH:MM:SS".
pub fn norm_date(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 19 {
        s[..19].to_string()
    } else if s.len() >= 10 {
        format!("{}T00:00:00", &s[..10])
    } else {
        s.to_string()
    }
}

/// Extract CVE ids from free text ("CVE-2021-44228;OSVDB-1").
pub fn cve_ids(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let up = s.to_uppercase();
    let b = up.as_bytes();
    let mut i = 0;
    while let Some(p) = up[i..].find("CVE-") {
        let start = i + p;
        let mut j = start + 4;
        let mut digits = 0;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
            digits += 1;
        }
        if digits == 4 && j < b.len() && b[j] == b'-' {
            let mut k = j + 1;
            let mut d2 = 0;
            while k < b.len() && b[k].is_ascii_digit() {
                k += 1;
                d2 += 1;
            }
            if d2 >= 4 {
                let id = up[start..k].to_string();
                if !out.contains(&id) {
                    out.push(id);
                }
            }
            i = k;
        } else {
            i = start + 4;
        }
    }
    out
}

/// "exchange_server" -> "Exchange Server", "node.js" -> "Node.js"
pub fn pretty(s: &str) -> String {
    let s = s.replace(['_', '\\'], " ");
    s.split_whitespace()
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) if w.len() > 3 || !w.chars().all(|c| c.is_ascii_alphabetic()) => {
                    f.to_uppercase().collect::<String>() + c.as_str()
                }
                Some(_) => {
                    // short words like "ios", "php", "vpn" read better uppercased,
                    // except common lowercase words
                    if ["of", "for", "and", "the", "to", "on", "in"].contains(&w) {
                        w.to_string()
                    } else {
                        w.to_uppercase()
                    }
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids() {
        assert_eq!(cve_ids("CVE-2009-3699;OSVDB-58726"), vec!["CVE-2009-3699"]);
        assert_eq!(cve_ids("cve-2021-44228 and CVE-2021-45046."), vec!["CVE-2021-44228", "CVE-2021-45046"]);
        assert!(cve_ids("CVE-21-1").is_empty());
    }
    #[test]
    fn pretty_names() {
        assert_eq!(pretty("exchange_server"), "Exchange Server");
        assert_eq!(pretty("ios"), "IOS");
        assert_eq!(pretty("node.js"), "Node.js");
    }
}

/// End-to-end: every feed parser runs on real (trimmed) feed files, then the
/// indexer, and the cross-links between sources are checked. Fixtures are cut
/// from a real sync by tools/make-fixtures.py.
#[cfg(test)]
mod pipeline_tests {
    use super::*;
    use rusqlite::params;

    fn q(c: &Connection, sql: &str, id: &str) -> i64 {
        c.query_row(sql, params![id], |r| r.get(0)).unwrap()
    }

    #[test]
    fn feeds_import_and_cross_link() {
        let dir = std::env::temp_dir().join(format!("gedik-pipeline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conn = crate::db::open(&dir.join("t.db")).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let progress = |_: &str, _: &str, _: f64| {};
        let ctx = Ctx {
            rt: &rt,
            http: http_client().unwrap(),
            conn: &conn,
            cache: dir.join("cache"),
            force: false,
            progress: &progress,
            cancel: &cancel,
            fixtures: Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/feeds")),
        };

        let (cwe, capec) = mitre::sync(&ctx).unwrap();
        assert!(cwe >= 1 && capec >= 1, "cwe {cwe} capec {capec}");
        assert_eq!(nvd::sync(&ctx, false).unwrap(), 3);
        assert_eq!(kev::sync(&ctx).unwrap(), 3);
        assert_eq!(epss::sync(&ctx).unwrap(), 3);
        assert!(exploitdb::sync(&ctx).unwrap() >= 2);
        assert!(metasploit::sync(&ctx).unwrap() >= 2);
        assert!(nuclei::sync(&ctx).unwrap() >= 1);
        assert!(pocgithub::sync(&ctx).unwrap() >= 3);
        assert!(vulhub::sync(&ctx).unwrap() >= 1);
        assert!(attack::sync(&ctx).unwrap() >= 1);
        assert!(osv::sync(&ctx, &["Maven".to_string()]).unwrap() >= 1);
        crate::sync::finalize(&conn, &progress).unwrap();

        let log4shell = "CVE-2021-44228";
        // NVD core fields
        assert_eq!(q(&conn, "SELECT count(*) FROM vulns WHERE id = ?1 AND severity = 'CRITICAL' AND title != ''", log4shell), 1);
        assert!(q(&conn, "SELECT count(*) FROM cpe_match WHERE vuln_id = ?1", log4shell) > 0);
        // exploitation intelligence lands on the same row
        assert_eq!(q(&conn, "SELECT kev FROM vulns WHERE id = ?1", log4shell), 1);
        assert_eq!(q(&conn, "SELECT count(*) FROM vulns WHERE id = ?1 AND epss > 0.5", log4shell), 1);
        for src in ["metasploit", "nuclei", "github", "vulhub"] {
            let n: i64 = conn
                .query_row("SELECT count(*) FROM exploits WHERE vuln_id = ?1 AND source = ?2", params![log4shell, src], |r| r.get(0))
                .unwrap();
            assert!(n > 0, "no {src} exploit for {log4shell}");
        }
        assert!(q(&conn, "SELECT count(*) FROM exploits WHERE source = 'exploitdb' AND vuln_id = ?1", "CVE-2014-0160") > 0);
        // packages with a fixed version (OSV / GitHub advisory)
        assert!(q(&conn, "SELECT count(*) FROM packages WHERE vuln_id = ?1 AND ecosystem = 'Maven' AND fixed != ''", log4shell) > 0);
        // catalogs it points to
        assert!(q(&conn, "SELECT count(*) FROM cwe, vulns v WHERE v.id = ?1 AND instr(' ' || v.cwes || ' ', ' CWE-' || cwe.id || ' ') > 0", log4shell) > 0);
        assert!(q(&conn, "SELECT count(*) FROM vuln_attack WHERE vuln_id = ?1", log4shell) > 0);
        // the indexer put it somewhere in the taxonomy
        assert!(q(&conn, "SELECT count(*) FROM vuln_cats WHERE vuln_id = ?1", log4shell) > 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A feed whose format changed must fail loudly, keep the data from the
    /// last good import, and leave no transaction open.
    #[test]
    fn format_change_keeps_previous_data() {
        let dir = std::env::temp_dir().join(format!("gedik-format-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bad")).unwrap();
        let conn = crate::db::open(&dir.join("t.db")).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let progress = |_: &str, _: &str, _: f64| {};
        let good = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/feeds");
        let ctx = |fixtures: PathBuf| Ctx {
            rt: &rt,
            http: http_client().unwrap(),
            conn: &conn,
            cache: dir.join("cache"),
            force: false,
            progress: &progress,
            cancel: &cancel,
            fixtures: Some(fixtures),
        };
        let g = ctx(good.clone());
        nvd::sync(&g, false).unwrap();
        epss::sync(&g).unwrap();
        exploitdb::sync(&g).unwrap();
        metasploit::sync(&g).unwrap();
        nuclei::sync(&g).unwrap();
        pocgithub::sync(&g).unwrap();
        vulhub::sync(&g).unwrap();

        let count = |src: &str| -> i64 { conn.query_row("SELECT count(*) FROM exploits WHERE source = ?1", [src], |r| r.get(0)).unwrap() };
        let gz = |text: &str| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(text.as_bytes()).unwrap();
            e.finish().unwrap()
        };
        // (fixture file, changed-format content, source in `exploits` or "" for EPSS)
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("gitlab.com_exploit-database_exploitdb_-_raw_main_files_exploits.csv", b"edb_id,path,title\n1,x,y\n".to_vec(), "exploitdb"),
            ("raw.githubusercontent.com_rapid7_metasploit-framework_master_db_modules_metadata_base.json", br#"{"modules": []}"#.to_vec(), "metasploit"),
            ("raw.githubusercontent.com_projectdiscovery_nuclei-templates_main_cves.json", b"{\"template\":\"CVE-2021-44228\"}\n".to_vec(), "nuclei"),
            ("raw.githubusercontent.com_nomi-sec_PoC-in-GitHub_master_README.md", b"# moved to https://example.org\n".to_vec(), "github"),
            ("api.github.com_repos_vulhub_vulhub_git_trees_master_recursive_1", br#"{"entries": []}"#.to_vec(), "vulhub"),
            ("epss.empiricalsecurity.com_epss_scores-current.csv.gz", gz("#model\ncve_id;score\n"), ""),
        ];
        for (file, content, src) in cases {
            let bad = dir.join("bad").join(file);
            std::fs::write(&bad, content).unwrap();
            let before = if src.is_empty() { -1 } else { count(src) };
            let b = ctx(dir.join("bad"));
            let r = match src {
                "exploitdb" => exploitdb::sync(&b),
                "metasploit" => metasploit::sync(&b),
                "nuclei" => nuclei::sync(&b),
                "github" => pocgithub::sync(&b),
                "vulhub" => vulhub::sync(&b),
                _ => epss::sync(&b),
            };
            let err = r.expect_err(file).to_string();
            assert!(err.contains("changed"), "{file}: {err}");
            if !src.is_empty() {
                assert_eq!(count(src), before, "{src} data lost");
                assert!(before > 0);
            }
            assert!(conn.is_autocommit(), "{file}: transaction left open");
            std::fs::remove_file(&bad).unwrap();
        }
        let epss: i64 = conn.query_row("SELECT count(*) FROM vulns WHERE epss IS NOT NULL", [], |r| r.get(0)).unwrap();
        assert_eq!(epss, 3, "EPSS scores lost");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
