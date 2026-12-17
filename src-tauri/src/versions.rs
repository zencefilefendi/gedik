//! Products and their versions: "which vulnerabilities affect PHP 8.1.2?"
//!
//! NVD describes affected software as CPE matches, either an exact version
//! (cpe:2.3:a:php:php:8.1.2) or a wildcard with bounds
//! (versionStartIncluding 8.1.0, versionEndExcluding 8.1.14). We collect the
//! versions NVD mentions for a product and evaluate every match against them.

use anyhow::Result;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Version key. Numbers compare numerically and a missing number counts as
/// 0 (1.0 == 1.0.0). Words are either pre-release labels (1.0rc1 < 1.0) or
/// post-release ones (OpenSSL 1.1.1k > 1.1.1, OpenSSH 8.9p1 > 8.9, PEP 440
/// 1.0.post1 > 1.0); which is which depends on the version scheme, picked
/// from the ecosystem by [`Ver::parse_in`]. Semver pre-releases are kept
/// whole and ordered by the semver rules (1.2.4-0.2021… < 1.2.4); build
/// metadata (+incompatible, +cu118) is ignored.
#[derive(Clone, Debug)]
pub struct Ver(Vec<Seg>);

#[derive(Clone, Debug)]
enum Seg {
    /// Pre-release label: rank (dev < alpha < beta < milestone < rc <
    /// snapshot < other), then the word.
    Pre(u8, String),
    N(u64),
    /// Post-release label (patch letters, .post, sp, distro suffixes).
    Post(String),
    /// Semver pre-release identifiers, always the last segment.
    Sem(Vec<SemId>),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SemId {
    // numeric identifiers sort before alphanumeric ones (semver 11.4.3)
    N(u64),
    S(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    /// NVD / CPE and ecosystems without a stricter rule.
    Generic,
    Semver,
    Pep440,
    Maven,
    /// RubyGems: any letter makes a pre-release (1.0.0.pre, 1.0.0.rc1).
    Gem,
}

fn scheme(ecosystem: &str) -> Scheme {
    match ecosystem {
        "npm" | "crates.io" | "Go" | "NuGet" | "Hex" | "Pub" | "SwiftURL" | "GitHub Actions" => Scheme::Semver,
        "PyPI" => Scheme::Pep440,
        "Maven" => Scheme::Maven,
        "RubyGems" => Scheme::Gem,
        _ => Scheme::Generic,
    }
}

fn pre_rank(w: &str) -> Option<u8> {
    Some(match w {
        "dev" => 0,
        "alpha" => 1,
        "beta" => 2,
        "milestone" => 3,
        "rc" | "cr" | "pre" | "preview" => 4,
        "snapshot" => 5,
        _ => return None,
    })
}

/// Words that mean "the release itself" (Hibernate 5.4.24.Final).
fn is_release_word(w: &str) -> bool {
    matches!(w, "final" | "ga" | "release" | "stable")
}

impl Ver {
    /// Version as `ecosystem` orders it (OSV ecosystem names; anything else,
    /// such as NVD, gets the generic rules of [`Ver::parse`]).
    pub fn parse_in(ecosystem: &str, s: &str) -> Ver {
        Ver::with(scheme(ecosystem), s)
    }

    pub fn parse(s: &str) -> Ver {
        Ver::with(Scheme::Generic, s)
    }

    fn with(sc: Scheme, s: &str) -> Ver {
        let mut s = s.trim().trim_start_matches(['v', 'V']).to_lowercase();
        let mut out = Vec::new();
        if matches!(sc, Scheme::Semver | Scheme::Pep440) {
            if let Some(i) = s.find('+') {
                s.truncate(i);
            }
        }
        if sc == Scheme::Pep440 {
            let epoch = match s.split_once('!') {
                Some((e, rest)) if e.bytes().all(|b| b.is_ascii_digit()) => {
                    let n = e.parse().unwrap_or(u64::MAX);
                    s = rest.to_string();
                    n
                }
                _ => 0,
            };
            out.push(Seg::N(epoch));
        }
        let mut sem = None;
        if sc == Scheme::Semver {
            if let Some(i) = s.find('-') {
                let ids = s[i + 1..]
                    .split('.')
                    .map(|x| match x.parse() {
                        Ok(n) if x.bytes().all(|b| b.is_ascii_digit()) => SemId::N(n),
                        _ => SemId::S(x.to_string()),
                    })
                    .collect();
                sem = Some(Seg::Sem(ids));
                s.truncate(i);
            }
        }
        struct Tok {
            text: String,
            num: bool,
            /// separated from the previous token by '-'
            dash: bool,
            /// no separator before it ("a1" in 1.0a1)
            glued: bool,
        }
        let mut toks: Vec<Tok> = Vec::new();
        let mut cur = String::new();
        let mut num: Option<bool> = None;
        let (mut dash, mut glued) = (false, false);
        for ch in s.chars() {
            if !ch.is_ascii_alphanumeric() {
                if !cur.is_empty() {
                    toks.push(Tok { text: std::mem::take(&mut cur), num: num == Some(true), dash, glued });
                    dash = false;
                }
                dash |= ch == '-';
                glued = false;
                num = None;
                continue;
            }
            let d = ch.is_ascii_digit();
            if num.is_some() && num != Some(d) {
                toks.push(Tok { text: std::mem::take(&mut cur), num: num == Some(true), dash, glued });
                dash = false;
                glued = true;
            }
            num = Some(d);
            cur.push(ch);
        }
        if !cur.is_empty() {
            toks.push(Tok { text: cur, num: num == Some(true), dash, glued });
        }
        for (k, tok) in toks.iter().enumerate() {
            let (t, is_num, dash) = (&tok.text, &tok.num, &tok.dash);
            if *is_num {
                // PEP 440: "1.0-1" is the implicit post-release 1.0.post1
                if sc == Scheme::Pep440 && *dash && k > 0 && toks[k - 1].num {
                    out.push(Seg::Post("post".into()));
                }
                out.push(Seg::N(t.parse().unwrap_or(u64::MAX)));
                continue;
            }
            // 1.0a1 is an alpha; OpenSSL 1.0.2a and SAP 7.20a.253 are not
            let then_num = toks.get(k + 1).is_some_and(|n| n.num && n.glued);
            let w = t.as_str();
            let seg = match sc {
                Scheme::Pep440 => match w {
                    "a" | "alpha" => Seg::Pre(1, "a".into()),
                    "b" | "beta" => Seg::Pre(2, "b".into()),
                    "c" | "rc" | "pre" | "preview" => Seg::Pre(4, "rc".into()),
                    "dev" => Seg::Pre(0, "dev".into()),
                    "post" | "rev" | "r" => Seg::Post("post".into()),
                    _ => Seg::Pre(6, w.into()),
                },
                Scheme::Gem => match pre_rank(w) {
                    Some(r) => Seg::Pre(r, w.into()),
                    None if is_release_word(w) => continue,
                    None => Seg::Pre(6, w.into()),
                },
                Scheme::Maven | Scheme::Generic | Scheme::Semver => {
                    let short = match w {
                        "a" if then_num => Some(1),
                        "b" if then_num => Some(2),
                        "m" if then_num => Some(3),
                        "c" if then_num && sc != Scheme::Maven => Some(4),
                        _ => None,
                    };
                    match short.or_else(|| pre_rank(w)) {
                        Some(r) => Seg::Pre(r, w.into()),
                        None if is_release_word(w) => continue,
                        None => Seg::Post(w.into()),
                    }
                }
            };
            out.push(seg);
        }
        if sem.is_some() {
            // "2.10-rc2" is 2.10.0-rc2: pad before the pre-release sorts
            while out.len() < 3 {
                out.push(Seg::N(0));
            }
        }
        out.extend(sem);
        Ver(out)
    }
}

/// Where a segment sorts against a version that has already ended.
fn vs_end(s: &Seg) -> Ordering {
    match s {
        Seg::N(0) => Ordering::Equal,
        Seg::N(_) | Seg::Post(_) => Ordering::Greater,
        Seg::Pre(..) | Seg::Sem(_) => Ordering::Less,
    }
}

fn kind(s: &Seg) -> u8 {
    match s {
        Seg::Pre(..) => 0,
        Seg::Sem(_) => 1,
        Seg::Post(_) => 2,
        Seg::N(_) => 3,
    }
}

impl Ord for Ver {
    fn cmp(&self, o: &Self) -> Ordering {
        for i in 0..self.0.len().max(o.0.len()) {
            let c = match (self.0.get(i), o.0.get(i)) {
                (None, None) => Ordering::Equal,
                (None, Some(b)) => vs_end(b).reverse(),
                (Some(a), None) => vs_end(a),
                (Some(Seg::N(x)), Some(Seg::N(y))) => x.cmp(y),
                (Some(Seg::Pre(r, x)), Some(Seg::Pre(q, y))) => r.cmp(q).then_with(|| x.cmp(y)),
                (Some(Seg::Post(x)), Some(Seg::Post(y))) => x.cmp(y),
                (Some(Seg::Sem(x)), Some(Seg::Sem(y))) => x.cmp(y),
                (Some(a), Some(b)) => kind(a).cmp(&kind(b)),
            };
            if c != Ordering::Equal {
                return c;
            }
        }
        Ordering::Equal
    }
}
impl PartialOrd for Ver {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl PartialEq for Ver {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o) == Ordering::Equal
    }
}
impl Eq for Ver {}

struct Match {
    vuln: usize,
    exact: Option<Ver>,
    start: Option<(Ver, bool)>,
    end: Option<(Ver, bool)>,
}

impl Match {
    fn hits(&self, v: &Ver) -> bool {
        if let Some(e) = &self.exact {
            return e == v;
        }
        if let Some((s, incl)) = &self.start {
            if v < s || (!incl && v == s) {
                return false;
            }
        }
        if let Some((e, incl)) = &self.end {
            if v > e || (!incl && v == e) {
                return false;
            }
        }
        true
    }
}

/// Real release numbers start with a digit and are not dates (2021-05-18).
fn plausible(v: &str) -> bool {
    let first_digit = v.trim_start_matches(['v', 'V']).chars().next().is_some_and(|c| c.is_ascii_digit());
    let date = v.len() == 10 && v.as_bytes()[4] == b'-' && v.as_bytes()[7] == b'-';
    first_digit && !date && v.len() <= 24
}

fn wild(v: &str) -> bool {
    v.is_empty() || v == "*" || v == "-"
}

#[derive(Serialize, Clone)]
pub struct VersionRow {
    pub version: String,
    pub total: usize,
    pub critical: usize,
    pub kev: usize,
    pub exploit: usize,
}

pub struct ProductIndex {
    pub vuln_ids: Vec<String>,
    matches: Vec<Match>,
    pub versions: Vec<(String, Ver)>,
}

/// Load every CPE match for a product.
pub fn load(conn: &Connection, vendor: &str, product: &str) -> Result<ProductIndex> {
    let mut st = conn.prepare(
        "SELECT vuln_id, version, v_start, start_incl, v_end, end_incl FROM cpe_match
         WHERE vendor = ?1 AND product = ?2",
    )?;
    let mut ids: Vec<String> = Vec::new();
    let mut pos: HashMap<String, usize> = HashMap::new();
    let mut matches = Vec::new();
    let mut seen_versions: HashSet<String> = HashSet::new();
    let mut rows = st.query(params![vendor, product])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        let version: String = r.get(1)?;
        let vs: String = r.get(2)?;
        let si: i64 = r.get(3)?;
        let ve: String = r.get(4)?;
        let ei: i64 = r.get(5)?;
        // "cpe:...:*:*" with no bounds means "some version, unspecified":
        // matching it against every version only produces noise.
        if wild(&version) && vs.is_empty() && ve.is_empty() {
            continue;
        }
        let idx = *pos.entry(id.clone()).or_insert_with(|| {
            ids.push(id.clone());
            ids.len() - 1
        });
        for v in [&version, &vs, &ve] {
            if !wild(v) && plausible(v) {
                seen_versions.insert(v.clone());
            }
        }
        matches.push(Match {
            vuln: idx,
            exact: if wild(&version) { None } else { Some(Ver::parse(&version)) },
            start: if vs.is_empty() { None } else { Some((Ver::parse(&vs), si != 0)) },
            end: if ve.is_empty() { None } else { Some((Ver::parse(&ve), ei != 0)) },
        });
    }
    let mut versions: Vec<(String, Ver)> = seen_versions.into_iter().map(|v| { let p = Ver::parse(&v); (v, p) }).collect();
    versions.sort_by(|a, b| b.1.cmp(&a.1));
    versions.dedup_by(|a, b| a.1 == b.1);
    Ok(ProductIndex { vuln_ids: ids, matches, versions })
}

impl ProductIndex {
    pub fn affecting(&self, version: &str) -> Vec<String> {
        let v = Ver::parse(version);
        let mut hit = vec![false; self.vuln_ids.len()];
        for m in &self.matches {
            if !hit[m.vuln] && m.hits(&v) {
                hit[m.vuln] = true;
            }
        }
        hit.iter().enumerate().filter(|(_, h)| **h).map(|(i, _)| self.vuln_ids[i].clone()).collect()
    }

    /// Indices (into `self.versions`, newest first) hit by a match: a
    /// contiguous range since versions are sorted.
    fn span(&self, m: &Match) -> Option<(usize, usize)> {
        let vs = &self.versions;
        if let Some(e) = &m.exact {
            let i = vs.partition_point(|(_, v)| v > e);
            return (i < vs.len() && &vs[i].1 == e).then_some((i, i));
        }
        // newest first: first index whose version is <= end bound
        let lo = match &m.end {
            Some((e, true)) => vs.partition_point(|(_, v)| v > e),
            Some((e, false)) => vs.partition_point(|(_, v)| v >= e),
            None => 0,
        };
        let hi = match &m.start {
            Some((st, true)) => vs.partition_point(|(_, v)| v >= st),
            Some((st, false)) => vs.partition_point(|(_, v)| v > st),
            None => vs.len(),
        };
        (lo < hi).then(|| (lo, hi - 1))
    }

    /// Per-version counts for the newest `limit` versions.
    pub fn table(&self, conn: &Connection, limit: usize) -> Result<Vec<VersionRow>> {
        let n = self.versions.len().min(limit);
        let mut flags: Vec<(bool, bool, bool)> = vec![(false, false, false); self.vuln_ids.len()];
        let mut known = vec![false; self.vuln_ids.len()];
        {
            let mut st = conn.prepare_cached(
                "SELECT severity = 'CRITICAL', kev, n_edb + n_msf + n_nuclei + n_poc > 0 FROM vulns WHERE id = ?1",
            )?;
            for (i, id) in self.vuln_ids.iter().enumerate() {
                if let Ok(f) = st.query_row(params![id], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, bool>(2)?))) {
                    flags[i] = f;
                    known[i] = true;
                }
            }
        }
        // intervals per vuln, merged so a vuln counts once per version
        let mut per: Vec<Vec<(usize, usize)>> = vec![Vec::new(); self.vuln_ids.len()];
        for m in &self.matches {
            if let Some((a, b)) = self.span(m) {
                if a < n {
                    per[m.vuln].push((a, b.min(n - 1)));
                }
            }
        }
        let mut diff = vec![[0i64; 4]; n + 1];
        for (i, iv) in per.iter_mut().enumerate() {
            if iv.is_empty() || !known[i] {
                continue;
            }
            iv.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for &(a, b) in iv.iter() {
                match merged.last_mut() {
                    Some(l) if a <= l.1 + 1 => l.1 = l.1.max(b),
                    _ => merged.push((a, b)),
                }
            }
            let (c, k, e) = flags[i];
            let add = [1, c as i64, k as i64, e as i64];
            for (a, b) in merged {
                for j in 0..4 {
                    diff[a][j] += add[j];
                    diff[b + 1][j] -= add[j];
                }
            }
        }
        let mut acc = [0i64; 4];
        let mut out = Vec::with_capacity(n);
        for (idx, (raw, _)) in self.versions.iter().take(n).enumerate() {
            for j in 0..4 {
                acc[j] += diff[idx][j];
            }
            out.push(VersionRow { version: raw.clone(), total: acc[0] as usize, critical: acc[1] as usize, kev: acc[2] as usize, exploit: acc[3] as usize });
        }
        Ok(out)
    }
}

/// Rebuild the products table (called at the end of a sync).
pub fn rebuild_products(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "BEGIN;
         DELETE FROM products;
         INSERT INTO products (vendor, product, part, n, kev, crit, latest)
           SELECT c.vendor, c.product, MIN(c.part), COUNT(DISTINCT c.vuln_id),
                  COUNT(DISTINCT CASE WHEN v.kev = 1 THEN v.id END),
                  COUNT(DISTINCT CASE WHEN v.severity = 'CRITICAL' THEN v.id END),
                  MAX(v.published)
           FROM cpe_match c JOIN vulns v ON v.id = c.vuln_id
           GROUP BY c.vendor, c.product;
         COMMIT;",
    )?;
    Ok(())
}

/// Group versions into branches ("8.1", "8.2", ...) for the UI.
pub fn branches(rows: &[VersionRow]) -> Vec<(String, Vec<VersionRow>)> {
    let mut map: BTreeMap<String, Vec<VersionRow>> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for r in rows {
        let parts: Vec<&str> = r.version.split(['.', '-', '_']).collect();
        let b = if parts.len() >= 2 { format!("{}.{}", parts[0], parts[1]) } else { parts[0].to_string() };
        if !map.contains_key(&b) {
            order.push(b.clone());
        }
        map.entry(b).or_default().push(r.clone());
    }
    order.into_iter().map(|b| { let v = map.remove(&b).unwrap_or_default(); (b, v) }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn order() {
        assert!(Ver::parse("8.1.14") > Ver::parse("8.1.2"));
        assert!(Ver::parse("1.0") < Ver::parse("1.0.1"));
        assert!(Ver::parse("1.0-rc1") < Ver::parse("1.0"));
        assert!(Ver::parse("2.4.49") < Ver::parse("2.4.50"));
        assert!(Ver::parse("v1.10") > Ver::parse("1.9"));
    }
    #[test]
    fn schemes() {
        let lt = |eco: &str, a: &str, b: &str| {
            let (x, y) = (Ver::parse_in(eco, a), Ver::parse_in(eco, b));
            assert!(x < y, "{eco}: expected {a} < {b}");
        };
        let eq = |eco: &str, a: &str, b: &str| assert!(Ver::parse_in(eco, a) == Ver::parse_in(eco, b), "{eco}: expected {a} == {b}");
        // everywhere
        eq("", "1.0", "1.0.0");
        eq("npm", "v2.0", "2.0.0");
        // NVD / generic: patch letters come after the release
        lt("", "1.1.1", "1.1.1k");
        lt("", "1.1.1k", "1.1.2");
        lt("", "8.9", "8.9p1");
        lt("", "1.0a1", "1.0");
        lt("", "1.0-beta2", "1.0-rc1");
        lt("", "7.20", "7.20a.253");
        lt("", "5.0", "5.0\\(6p2\\)");
        // semver: numeric pre-releases, Go pseudo-versions, build metadata
        lt("Go", "1.2.4-0.20210101120000-abcdefabcdef", "1.2.4");
        lt("Go", "1.2.3", "1.2.4-0.20210101120000-abcdefabcdef");
        lt("Go", "0.0.0-20180523222229-09b5706aa936", "0.0.0-20191101214924-b1b5c44e050f");
        lt("Go", "0.0.0-20191101214924-b1b5c44e050f", "0.1.0");
        eq("Go", "2.0.14+incompatible", "2.0.14");
        lt("Go", "4.5.0-rc1+incompatible", "4.5.0+incompatible");
        lt("Go", "2.10.0-rc1", "2.10-rc2");
        lt("crates.io", "0.7.20-0", "0.7.20-alpha.1");
        lt("npm", "1.0.0-alpha", "1.0.0-alpha.1");
        lt("npm", "1.0.0-alpha.1", "1.0.0-alpha.beta");
        lt("npm", "1.0.0-beta.2", "1.0.0-beta.11");
        lt("npm", "1.0.0-rc.1", "1.0.0");
        lt("NuGet", "11.0.0-0", "11.0.0");
        // Julia JLL build numbers matter
        lt("Julia", "4.3.1+0", "4.3.1+2");
        // PEP 440
        lt("PyPI", "4.1.3", "4.1.3.post1");
        lt("PyPI", "4.1.3.post1", "4.1.4");
        lt("PyPI", "1.0.dev1", "1.0a1");
        lt("PyPI", "1.0a1", "1.0b1");
        lt("PyPI", "1.0b2", "1.0rc1");
        lt("PyPI", "1.0rc1", "1.0");
        lt("PyPI", "16.0.0.0rc1", "16.0.0");
        lt("PyPI", "1.0", "1.0-1");
        lt("PyPI", "1.0.post1.dev1", "1.0.post1");
        lt("PyPI", "2.0", "1!1.0");
        eq("PyPI", "2.0.1+cu118", "2.0.1");
        eq("PyPI", "1.0RC1", "1.0rc1");
        // Maven
        eq("Maven", "5.4.24.Final", "5.4.24");
        eq("Maven", "5.3.18.RELEASE", "5.3.18");
        lt("Maven", "1.0-alpha-1", "1.0-beta-1");
        lt("Maven", "1.0-M2", "1.0-RC1");
        lt("Maven", "1.0-SNAPSHOT", "1.0");
        lt("Maven", "1.0", "1.0-sp1");
        lt("Maven", "1.0", "1.0-1");
        // RubyGems: any word is a pre-release
        lt("RubyGems", "6.1.0.pre", "6.1.0");
        lt("RubyGems", "6.1.0.rc1", "6.1.0");
    }

    #[test]
    fn ranges() {
        let m = Match { vuln: 0, exact: None, start: Some((Ver::parse("8.1.0"), true)), end: Some((Ver::parse("8.1.14"), false)) };
        assert!(m.hits(&Ver::parse("8.1.0")));
        assert!(m.hits(&Ver::parse("8.1.13")));
        assert!(!m.hits(&Ver::parse("8.1.14")));
        assert!(!m.hits(&Ver::parse("8.0.30")));
    }

    /// Real-data invariant: every stored range starts below where it ends.
    /// `GEDIK_DB=… cargo test real_ranges_are_ordered -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn real_ranges_are_ordered() {
        let Ok(path) = std::env::var("GEDIK_DB") else { return };
        let c = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut bad: BTreeMap<String, (usize, usize, Vec<String>)> = BTreeMap::new();
        let mut st = c.prepare("SELECT ecosystem, introduced, fixed FROM packages WHERE introduced NOT IN ('', '0') AND fixed != ''").unwrap();
        let mut rows = st.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            let (eco, i, f): (String, String, String) = (r.get(0).unwrap(), r.get(1).unwrap(), r.get(2).unwrap());
            let e = bad.entry(eco.clone()).or_default();
            e.0 += 1;
            let ok = match f.strip_prefix("> ") {
                Some(last) => Ver::parse_in(&eco, &i) <= Ver::parse_in(&eco, last),
                None => Ver::parse_in(&eco, &i) < Ver::parse_in(&eco, &f),
            };
            if !ok {
                e.1 += 1;
                if e.2.len() < 6 {
                    e.2.push(format!("{i} .. {f}"));
                }
            }
        }
        let mut st = c.prepare("SELECT v_start, start_incl, v_end, end_incl FROM cpe_match WHERE v_start != '' AND v_end != ''").unwrap();
        let mut rows = st.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            let (s, si, e, ei): (String, i64, String, i64) = (r.get(0).unwrap(), r.get(1).unwrap(), r.get(2).unwrap(), r.get(3).unwrap());
            let x = bad.entry("NVD".into()).or_default();
            x.0 += 1;
            let (a, b) = (Ver::parse(&s), Ver::parse(&e));
            let ok = if si != 0 && ei != 0 { a <= b } else { a < b };
            if !ok {
                x.1 += 1;
                if x.2.len() < 6 {
                    x.2.push(format!("{s} .. {e}"));
                }
            }
        }
        for (eco, (n, b, ex)) in &bad {
            if *b > 0 {
                println!("{eco}: {b}/{n} inverted  e.g. {ex:?}");
            }
        }
    }
}
