//! The scan library: the part of a full library that `gedik scan` needs
//! (every package range, and a card for each vulnerability they name), as a
//! small standalone SQLite file for CI runners: ~30 MB instead of ~1.8 GB.
//! It has the full schema, so every reading command opens it like a library
//! (`--library` / `GEDIK_LIBRARY`); search and product pages see only these
//! vulnerabilities.

use crate::db;
use anyhow::{bail, Context, Result};
use std::path::Path;

/// Columns kept per vulnerability: what cards, scans and `gedik show`
/// summaries read. References, CPE lists and affected-product JSON are left
/// out; the description is cut to the card's 260 characters.
const COLS: &[&str] = &[
    "id", "title", "published", "modified", "status", "cvss", "cvss_vector", "cvss_version", "severity", "epss", "epss_pct", "kev",
    "kev_added", "kev_due", "kev_ransomware", "alt_title", "vendor", "product", "cwes", "aliases", "cats", "n_edb", "n_msf",
    "n_nuclei", "n_poc", "n_pkg", "heat", "source",
];

pub struct Exported {
    pub vulns: usize,
    pub ranges: usize,
    pub bytes: u64,
}

pub fn export(library: &Path, out: &Path) -> Result<Exported> {
    if !library.exists() {
        bail!("no library at {}", library.display());
    }
    let tmp = out.with_extension("part");
    let _ = std::fs::remove_file(&tmp);
    let conn = db::open(&tmp)?;
    let uri = format!("file:{}?mode=ro", library.display().to_string().replace('%', "%25").replace('?', "%3f").replace('#', "%23"));
    conn.execute("ATTACH DATABASE ?1 AS src", [&uri]).context("cannot open the library read-only")?;
    let cols = COLS.join(", ");
    conn.execute_batch(&format!(
        "BEGIN;
         INSERT INTO packages (vuln_id, ecosystem, name, introduced, fixed, advisory, versions, nname, notice, symbols)
           SELECT vuln_id, ecosystem, name, introduced, fixed, advisory, versions, nname, notice, symbols FROM src.packages;
         INSERT INTO vulns ({cols}, description)
           SELECT {cols}, substr(description, 1, 260) FROM src.vulns WHERE id IN (SELECT vuln_id FROM src.packages);
         INSERT OR REPLACE INTO settings (key, value)
           SELECT key, value FROM src.settings WHERE key = 'last_sync';
         INSERT OR REPLACE INTO settings (key, value) VALUES ('library_kind', 'scan');
         COMMIT;"
    ))?;
    conn.execute_batch("DETACH DATABASE src;")?;
    let vulns: i64 = conn.query_row("SELECT count(*) FROM vulns", [], |r| r.get(0))?;
    let ranges: i64 = conn.query_row("SELECT count(*) FROM packages", [], |r| r.get(0))?;
    if ranges == 0 {
        bail!("the library has no package advisories: sync with at least one OSV ecosystem first");
    }
    conn.execute_batch("PRAGMA journal_mode = DELETE; VACUUM;")?;
    drop(conn);
    std::fs::rename(&tmp, out)?;
    Ok(Exported { vulns: vulns as usize, ranges: ranges as usize, bytes: std::fs::metadata(out)?.len() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{self, Dep};

    #[test]
    fn exported_library_scans_like_the_full_one() {
        let dir = std::env::temp_dir().join(format!("gedik-scandb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = dir.join("lib.db");
        let out = dir.join("scan.db");
        let _ = std::fs::remove_file(&lib);
        {
            let c = db::open(&lib).unwrap();
            c.execute("INSERT INTO vulns (id, title, severity, cvss, kev, description, refs, source) VALUES ('CVE-1', 'zip slip', 'HIGH', 7.5, 1, ?1, '[\"https://x\"]', 'nvd')", [&"d".repeat(1000)]).unwrap();
            c.execute("INSERT INTO vulns (id, title, source) VALUES ('CVE-2', 'not a package', 'nvd')", []).unwrap();
            db::upsert_package(&c, "CVE-1", "GHSA-1", &db::PackageRange { ecosystem: "crates.io", name: "zip", introduced: "0", fixed: "2.3.0", versions: "", notice: "", symbols: "" }).unwrap();
            db::set_setting(&c, "last_sync", "2026-12-17T10:00:00Z").unwrap();
        }
        let e = export(&lib, &out).unwrap();
        assert_eq!((e.vulns, e.ranges), (1, 1));
        let s = db::open(&out).unwrap();
        assert_eq!(db::get_setting(&s, "last_sync"), "2026-12-17T10:00:00Z");
        assert_eq!(db::get_setting(&s, "library_kind"), "scan");
        let desc: i64 = s.query_row("SELECT length(description) FROM vulns", [], |r| r.get(0)).unwrap();
        assert_eq!(desc, 260);
        let deps = [Dep::new("crates.io", "zip", "2.2.0").unwrap()];
        let full = scan::scan(&db::open(&lib).unwrap(), &deps).unwrap();
        let slim = scan::scan(&s, &deps).unwrap();
        let ids = |r: &scan::Report| r.findings.iter().map(|f| (f.vuln.id.clone(), f.fix.clone(), f.vuln.kev, f.vuln.severity.clone())).collect::<Vec<_>>();
        assert_eq!(ids(&full), ids(&slim));
        assert_eq!(ids(&slim), [("CVE-1".to_string(), Some("2.3.0".to_string()), true, "HIGH".to_string())]);
        // nothing to export without package data
        let empty = dir.join("empty.db");
        let _ = std::fs::remove_file(&empty);
        db::open(&empty).unwrap();
        assert!(export(&empty, &dir.join("x.db")).is_err());
    }
}
