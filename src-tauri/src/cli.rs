//! The `gedik` command line. With no command (or only flags the GUI ignores)
//! the desktop app starts; otherwise one command runs against the local
//! library and the process exits.
//!
//!   gedik search <query> [--kev] [--exploit] [--severity critical,high] [--limit N] [--json]
//!   gedik show <ID> [--json]
//!   gedik kev [--since 7d] [--limit N] [--json]
//!   gedik product <vendor> <product> [version] [--json]
//!   gedik scan <lockfile|sbom> [--json] [--fail-on kev|critical|high|any]
//!   gedik sync [--full]          (also: --sync [--full])
//!   gedik reindex                (also: --reindex)
//!   gedik help | --help | version | --version
//!
//! Exit codes: 0 ok, 1 error / bad usage, 2 sync finished with warnings,
//! 3 `scan --fail-on` threshold hit, 4 `show`: id not in the library.

use crate::{data_dir, db, news_lines, scan, sync, versions};
use serde_json::json;
use std::io::IsTerminal;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

const HELP: &str = "\
gedik — offline library of public vulnerabilities, exploits and patches

USAGE
  gedik                                   open the desktop app
  gedik search <query> [options]          full-text search (ids, products, CWE, categories)
      --kev  --exploit  --msf  --rce  --severity critical,high  --category <slug>
      --year <yyyy>  --limit <n>  --json
  gedik show <ID> [--json]                one vulnerability: scores, exploits, fixes, refs
  gedik kev [--since 7d] [--limit n] [--json]
                                          recent CISA KEV additions (h, d or w)
  gedik product <vendor> <product> [version] [--json]
                                          versions of a product and what hits them
  gedik scan <file|dir>... [--json | --sarif] [--fail-on kev|critical|high|any] [--library <db>]
                                          check lockfiles or SBOMs against the library;
                                          a directory means every one found under it
  gedik scan-db <out.db>                  write the small library `scan` needs (for CI)
  gedik fix-functions <ID> [--json]       functions the fix commit changed (asks GitHub;
                                          an estimate: fixes can also refactor)
  gedik sync [--full]                     download the feeds (headless)
  gedik reindex                           rebuild categories, ranking and search
  gedik help | version

ENVIRONMENT
  GEDIK_LIBRARY=<file>   read this library (a full one or a scan-db) instead
                         of the app's; sync and reindex still write the app's

EXIT CODES
  0 ok · 1 error · 2 sync with warnings · 3 scan threshold hit · 4 unknown id
";

/// Run a CLI command, or None when the GUI should start.
/// Rust ignores SIGPIPE, so `gedik search x | head` panicked on the first
/// write after head exited. A command-line tool should just stop, like cat.
fn default_sigpipe() {
    #[cfg(unix)]
    // SAFETY: called once before any output or thread; restores the default action.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

pub fn dispatch(args: &[String]) -> Option<i32> {
    // No argument: the app. Anything else is a command.
    args.get(1)?;
    default_sigpipe();
    let rest = args.get(2..).unwrap_or(&[]);
    // Flags kept from the upstream project, so old scripts still work.
    if args.iter().any(|a| a == "--sync") {
        return Some(cmd_sync(args.iter().any(|a| a == "--full")));
    }
    if args.iter().any(|a| a == "--reindex") {
        return Some(cmd_reindex());
    }
    if let Some(i) = args.iter().position(|a| a == "--versions") {
        return Some(cmd_product(args.get(i + 1..).unwrap_or(&[])));
    }
    let code = match args.get(1).map(String::as_str)? {
        "help" | "-h" | "--help" => {
            print!("{HELP}");
            0
        }
        "version" | "-V" | "--version" => {
            println!("gedik {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "sync" => cmd_sync(rest.iter().any(|a| a == "--full")),
        "reindex" => cmd_reindex(),
        "scan" => cmd_scan(rest),
        "scan-db" => cmd_scan_db(rest),
        "fix-functions" => cmd_fix_functions(rest),
        "search" => cmd_search(rest),
        "show" => cmd_show(rest),
        "kev" => cmd_kev(rest),
        "product" => cmd_product(rest),
        // Flags the system passes to apps (macOS -psn_…) start the GUI…
        flag if flag.starts_with('-') => return None,
        // …but a mistyped command must not silently open a window.
        other => {
            eprintln!("gedik: unknown command {other:?} (see `gedik help`)");
            1
        }
    };
    Some(code)
}

// ---------------------------------------------------------------- helpers

struct Style {
    on: bool,
}

impl Style {
    fn new() -> Style {
        Style { on: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
    }
    fn paint(&self, code: &str, s: &str) -> String {
        if self.on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    fn sev(&self, sev: &str) -> String {
        let label = format!("{:<8}", if sev.is_empty() { "-" } else { sev });
        match sev {
            "CRITICAL" => self.paint("1;31", &label),
            "HIGH" => self.paint("33", &label),
            "MEDIUM" => self.paint("93", &label),
            "LOW" => self.paint("32", &label),
            _ => self.paint("2", &label),
        }
    }
    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
}

/// Split args into positionals and `--flag [value]` options. Flags listed in
/// `valued` take the next argument as their value.
/// (positional arguments, `--flag` / `--flag value` options)
type Parsed<'a> = (Vec<&'a str>, Vec<(&'a str, &'a str)>);

fn parse_args<'a>(args: &'a [String], valued: &[&str]) -> Result<Parsed<'a>, String> {
    let (mut pos, mut opts) = (Vec::new(), Vec::new());
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        if let Some(flag) = a.strip_prefix("--") {
            if let Some((k, v)) = flag.split_once('=') {
                opts.push((k, v));
            } else if valued.contains(&flag) {
                opts.push((flag, it.next().ok_or(format!("--{flag} needs a value"))?));
            } else {
                opts.push((flag, ""));
            }
        } else {
            pos.push(a);
        }
    }
    Ok((pos, opts))
}

fn opt<'a>(opts: &[(&str, &'a str)], k: &str) -> Option<&'a str> {
    opts.iter().find(|(n, _)| *n == k).map(|(_, v)| *v)
}

fn has(opts: &[(&str, &str)], k: &str) -> bool {
    opts.iter().any(|(n, _)| *n == k)
}

fn check_known(opts: &[(&str, &str)], known: &[&str]) -> Result<(), String> {
    match opts.iter().find(|(n, _)| !known.contains(n)) {
        Some((n, _)) => Err(format!("unknown option --{n}")),
        None => Ok(()),
    }
}

/// The library reading commands use: GEDIK_LIBRARY, else the app's.
fn library_path() -> std::path::PathBuf {
    match std::env::var_os("GEDIK_LIBRARY") {
        Some(p) if !p.is_empty() => p.into(),
        _ => data_dir().join("gedik.db"),
    }
}

fn open_library() -> Result<rusqlite::Connection, String> {
    open_library_at(&library_path())
}

fn open_library_at(path: &std::path::Path) -> Result<rusqlite::Connection, String> {
    if !path.exists() {
        return Err(if std::env::var_os("GEDIK_LIBRARY").is_some() || path != data_dir().join("gedik.db") {
            format!("no library at {}", path.display())
        } else {
            "no library yet: run `gedik sync` (or open the app) first".into()
        });
    }
    db::open(path).map_err(|e| format!("cannot open the library: {e}"))
}

/// The functions a vulnerability's fix commit changed (fixfuncs): asks
/// GitHub, so only on request. Uses the GitHub token from Settings, or
/// GITHUB_TOKEN.
fn cmd_fix_functions(args: &[String]) -> i32 {
    let (pos, opts) = match parse_args(args, &[]) {
        Ok(x) => x,
        Err(e) => return fail("fix-functions", e),
    };
    if let Err(e) = check_known(&opts, &["json"]) {
        return fail("fix-functions", e);
    }
    let Some(id) = pos.first() else {
        return fail("fix-functions", "usage: gedik fix-functions <ID> [--json]");
    };
    let conn = match open_library_at(&library_path()) {
        Ok(c) => c,
        Err(e) => return fail("fix-functions", e),
    };
    let id = id.to_uppercase();
    let urls = db::ref_urls(&conn, &id);
    let mut token = crate::secrets::get(&conn, "github_token");
    if token.is_empty() {
        token = std::env::var("GITHUB_TOKEN").unwrap_or_default();
    }
    let run = || -> anyhow::Result<serde_json::Value> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let c = reqwest::Client::builder().user_agent(crate::feeds::UA).timeout(std::time::Duration::from_secs(25)).build()?;
        rt.block_on(crate::fixfuncs::fetch(&c, &urls, &token))
    };
    let v = match run() {
        Ok(v) => v,
        Err(e) => return fail("fix-functions", e),
    };
    if has(&opts, "json") {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return 0;
    }
    if v.is_null() {
        println!("{id}: no GitHub commit, pull request or line link among the references");
        return 0;
    }
    for c in v["commits"].as_array().into_iter().flatten() {
        let kind = match c["kind"].as_str() {
            Some("line") => "the advisory points at",
            Some("pull") => "fix pull request",
            _ => "fix commit",
        };
        println!("{kind}: {}", c["url"].as_str().unwrap_or(""));
        for f in c["files"].as_array().into_iter().flatten() {
            let funcs: Vec<&str> = f["functions"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
            let shown = if funcs.is_empty() { "(module level)".to_string() } else { funcs.join(", ") };
            println!("  {}: {shown}", f["path"].as_str().unwrap_or(""));
        }
    }
    println!("An estimate from the references: a fix can also touch code that was not vulnerable.");
    0
}

fn cmd_scan_db(args: &[String]) -> i32 {
    let (pos, opts) = match parse_args(args, &[]) {
        Ok(x) => x,
        Err(e) => return fail("scan-db", e),
    };
    if let Err(e) = check_known(&opts, &[]) {
        return fail("scan-db", e);
    }
    let Some(out) = pos.first() else {
        return fail("scan-db", "usage: gedik scan-db <out.db>");
    };
    match crate::scandb::export(&library_path(), std::path::Path::new(out)) {
        Ok(e) => {
            println!("{out}: {} package ranges, {} vulnerabilities, {:.1} MB", e.ranges, e.vulns, e.bytes as f64 / 1_048_576.0);
            0
        }
        Err(e) => fail("scan-db", format!("{e:#}")),
    }
}

fn fail(cmd: &str, e: impl std::fmt::Display) -> i32 {
    eprintln!("gedik {cmd}: {e}");
    1
}

/// "7d", "24h", "2w" -> hours.
fn duration_hours(s: &str) -> Option<i64> {
    let (n, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: i64 = n.parse().ok()?;
    match unit {
        "h" => Some(n),
        "d" => Some(n * 24),
        "w" => Some(n * 24 * 7),
        _ => None,
    }
}

fn card_line(st: &Style, c: &db::Card) -> String {
    let mut flags = Vec::new();
    if c.kev {
        flags.push(st.paint("1;31", "KEV"));
    }
    if c.n_msf > 0 {
        flags.push("msf".to_string());
    }
    if c.n_edb > 0 {
        flags.push("edb".to_string());
    }
    if c.n_nuclei > 0 {
        flags.push("nuclei".to_string());
    }
    if c.n_poc > 0 {
        flags.push("poc".to_string());
    }
    let epss = c.epss.map(|e| format!("EPSS {:.1}%", e * 100.0)).unwrap_or_default();
    format!(
        "{} {:<18} {:>4} {:<12} {}  {}",
        st.sev(&c.severity),
        c.id,
        c.cvss.map(|x| format!("{x:.1}")).unwrap_or_else(|| "-".into()),
        epss,
        flags.join(","),
        st.dim(&c.title.chars().take(90).collect::<String>())
    )
}

// ---------------------------------------------------------------- commands

fn cmd_search(args: &[String]) -> i32 {
    let (pos, opts) = match parse_args(args, &["severity", "category", "year", "limit"]) {
        Ok(x) => x,
        Err(e) => return fail("search", e),
    };
    if let Err(e) = check_known(&opts, &["kev", "exploit", "msf", "rce", "severity", "category", "year", "limit", "json"]) {
        return fail("search", e);
    }
    if pos.is_empty() {
        return fail("search", "usage: gedik search <query> [--kev] [--exploit] [--limit n] [--json]");
    }
    let f = db::Filters {
        kev: has(&opts, "kev"),
        exploit: has(&opts, "exploit"),
        msf: has(&opts, "msf"),
        rce: has(&opts, "rce"),
        severity: opt(&opts, "severity").map(|s| s.split(',').map(|x| x.trim().to_uppercase()).filter(|x| !x.is_empty()).collect()).unwrap_or_default(),
        category: opt(&opts, "category").map(str::to_string),
        year: opt(&opts, "year").and_then(|y| y.parse().ok()),
        sort: "heat".into(),
        ..Default::default()
    };
    let limit = opt(&opts, "limit").and_then(|n| n.parse().ok()).unwrap_or(20i64).clamp(1, 500);
    let conn = match open_library() {
        Ok(c) => c,
        Err(e) => return fail("search", e),
    };
    let rows = match db::search(&conn, &pos.join(" "), &f, limit) {
        Ok(r) => r,
        Err(e) => return fail("search", e),
    };
    if has(&opts, "json") {
        println!("{}", serde_json::to_string_pretty(&rows).unwrap_or_default());
    } else {
        let st = Style::new();
        for c in &rows {
            println!("{}", card_line(&st, c));
        }
        if rows.is_empty() {
            eprintln!("no results");
        }
    }
    0
}

fn cmd_show(args: &[String]) -> i32 {
    let (pos, opts) = match parse_args(args, &[]) {
        Ok(x) => x,
        Err(e) => return fail("show", e),
    };
    if let Err(e) = check_known(&opts, &["json", "page-json"]) {
        return fail("show", e);
    }
    let Some(id) = pos.first().map(|s| s.trim().to_uppercase()) else {
        return fail("show", "usage: gedik show <CVE-…|GHSA-…> [--json]");
    };
    let conn = match open_library() {
        Ok(c) => c,
        Err(e) => return fail("show", e),
    };
    let full = match db::vuln_full(&conn, &id) {
        Ok(Some(v)) => v,
        Ok(None) => {
            eprintln!("gedik show: {id} is not in the library");
            return 4;
        }
        Err(e) => return fail("show", e),
    };
    // The exact data the app's vulnerability page renders (for tooling such
    // as tools/ui-preview); not part of the documented interface.
    if has(&opts, "page-json") {
        return match crate::vuln_page(&conn, &id) {
            Ok(v) => {
                println!("{}", serde_json::to_string(&v).unwrap_or_default());
                0
            }
            Err(e) => fail("show", e),
        };
    }
    let exploits = db::exploits_for(&conn, &id).unwrap_or_default();
    let packages = db::packages_for(&conn, &id).unwrap_or_default();
    if has(&opts, "json") {
        println!("{}", serde_json::to_string_pretty(&json!({ "vuln": full, "exploits": exploits, "packages": packages })).unwrap_or_default());
        return 0;
    }
    let st = Style::new();
    let c = &full.card;
    println!("{}  {}", st.bold(&c.id), c.title);
    let mut line = vec![st.sev(&c.severity).trim_end().to_string()];
    if let Some(x) = c.cvss {
        line.push(format!("CVSS {x:.1}"));
    }
    if let (Some(e), Some(p)) = (c.epss, c.epss_pct) {
        line.push(format!("EPSS {:.2}% (top {:.1}%)", e * 100.0, (1.0 - p) * 100.0));
    }
    if !c.published.is_empty() {
        line.push(format!("published {}", &c.published[..c.published.len().min(10)]));
    }
    if !full.cwes.is_empty() {
        line.push(full.cwes.join(" "));
    }
    println!("{}", line.join(" · "));
    if !c.vendor.is_empty() || !c.product.is_empty() {
        println!("{}", st.dim(&format!("{} {}", c.vendor, c.product)));
    }
    if c.kev {
        println!(
            "{} added {} · due {}{}",
            st.paint("1;31", "Exploited in the wild (CISA KEV)"),
            c.kev_added,
            full.kev_due,
            if c.ransomware { " · used by ransomware" } else { "" }
        );
        if !full.kev_action.is_empty() {
            println!("  action: {}", full.kev_action);
        }
    }
    println!();
    println!("{}", textwrap(&full.description, 100));
    if !exploits.is_empty() {
        println!("\n{}", st.bold(&format!("Exploits ({})", exploits.len())));
        for e in exploits.iter().take(15) {
            let r: String = if e.reference.chars().count() > 52 { e.reference.chars().take(51).chain(['…']).collect() } else { e.reference.clone() };
            println!("  {:<10} {:<52} {}", e.source, r, st.dim(&e.url));
        }
    }
    let fixed: Vec<_> = packages.iter().filter(|p| !p.fixed.is_empty()).collect();
    if !fixed.is_empty() {
        println!("\n{}", st.bold("Fixed versions"));
        for p in fixed.iter().take(15) {
            let intro = if p.introduced.is_empty() { "0".to_string() } else { p.introduced.clone() };
            println!("  {:<10} {:<40} {} → {}", p.ecosystem, p.name, intro, p.fixed);
        }
    }
    if let Some(refs) = full.refs.as_array() {
        if !refs.is_empty() {
            println!("\n{}", st.bold("References"));
            for r in refs.iter().take(8) {
                println!("  {}", r["url"].as_str().unwrap_or(""));
            }
        }
    }
    0
}

fn textwrap(s: &str, width: usize) -> String {
    let mut out = String::new();
    let mut col = 0;
    for w in s.split_whitespace() {
        if col > 0 && col + 1 + w.chars().count() > width {
            out.push('\n');
            col = 0;
        } else if col > 0 {
            out.push(' ');
            col += 1;
        }
        out.push_str(w);
        col += w.chars().count();
    }
    out
}

fn cmd_kev(args: &[String]) -> i32 {
    let (_, opts) = match parse_args(args, &["since", "limit"]) {
        Ok(x) => x,
        Err(e) => return fail("kev", e),
    };
    if let Err(e) = check_known(&opts, &["since", "limit", "json"]) {
        return fail("kev", e);
    }
    let since = opt(&opts, "since").unwrap_or("30d");
    let Some(hours) = duration_hours(since) else {
        return fail("kev", format!("--since takes a duration like 24h, 7d or 2w, not {since}"));
    };
    let limit = opt(&opts, "limit").and_then(|n| n.parse().ok()).unwrap_or(100i64).clamp(1, 2000);
    let conn = match open_library() {
        Ok(c) => c,
        Err(e) => return fail("kev", e),
    };
    let cutoff = (time::OffsetDateTime::now_utc() - time::Duration::hours(hours)).date().to_string();
    let rows = match db::cards(&conn, "WHERE v.kev = 1 AND v.kev_added >= ?1 ORDER BY v.kev_added DESC, v.id LIMIT ?2", &[&cutoff, &limit]) {
        Ok(r) => r,
        Err(e) => return fail("kev", e),
    };
    if has(&opts, "json") {
        println!("{}", serde_json::to_string_pretty(&rows).unwrap_or_default());
        return 0;
    }
    let st = Style::new();
    for c in &rows {
        println!("{}  {}", st.dim(&c.kev_added), card_line(&st, c));
    }
    eprintln!("{} added to CISA KEV since {cutoff}", rows.len());
    0
}

fn cmd_product(args: &[String]) -> i32 {
    let (pos, opts) = match parse_args(args, &[]) {
        Ok(x) => x,
        Err(e) => return fail("product", e),
    };
    if let Err(e) = check_known(&opts, &["json"]) {
        return fail("product", e);
    }
    let (Some(vendor), Some(product)) = (pos.first(), pos.get(1)) else {
        return fail("product", "usage: gedik product <vendor> <product> [version] [--json]   e.g. gedik product php php 8.1.2");
    };
    let conn = match open_library() {
        Ok(c) => c,
        Err(e) => return fail("product", e),
    };
    let idx = match versions::load(&conn, vendor, product) {
        Ok(i) => i,
        Err(e) => return fail("product", e),
    };
    let table = match idx.table(&conn, 600) {
        Ok(t) => t,
        Err(e) => return fail("product", e),
    };
    if let Some(ver) = pos.get(2) {
        let ids = idx.affecting(ver);
        let cards = ids.iter().filter_map(|id| db::card(&conn, id).ok().flatten()).collect::<Vec<_>>();
        if has(&opts, "json") {
            println!("{}", serde_json::to_string_pretty(&json!({ "vendor": vendor, "product": product, "version": ver, "vulnerabilities": cards })).unwrap_or_default());
            return 0;
        }
        let st = Style::new();
        let mut cards = cards;
        cards.sort_by(|a, b| b.kev.cmp(&a.kev).then(b.cvss.partial_cmp(&a.cvss).unwrap_or(std::cmp::Ordering::Equal)));
        for c in &cards {
            println!("{}", card_line(&st, c));
        }
        eprintln!("{vendor} {product} {ver}: {} vulnerabilities", cards.len());
        return 0;
    }
    if has(&opts, "json") {
        println!("{}", serde_json::to_string_pretty(&json!({ "vendor": vendor, "product": product, "versions": table })).unwrap_or_default());
        return 0;
    }
    println!("{vendor} {product}: {} vulnerabilities across {} versions", idx.vuln_ids.len(), table.len());
    for r in table.iter().take(25) {
        println!("  {:<18} total {:>4}  critical {:>3}  kev {:>3}  exploit {:>3}", r.version, r.total, r.critical, r.kev, r.exploit);
    }
    0
}

fn cmd_reindex() -> i32 {
    let conn = match open_library() {
        Ok(c) => c,
        Err(e) => return fail("reindex", e),
    };
    let p = |s: &str, d: &str, f: f64| eprintln!("{s} {d} {:.0}%", f * 100.0);
    match sync::finalize(&conn, &p) {
        Ok(()) => 0,
        Err(e) => fail("reindex", e),
    }
}

/// Headless sync with progress on stderr.
fn cmd_sync(full: bool) -> i32 {
    let dir = data_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return fail("sync", format!("cannot create {}: {e}", dir.display()));
    }
    let db_path = dir.join("gedik.db");
    let opts = match db::open(&db_path) {
        Ok(c) => {
            crate::secrets::migrate(&c);
            sync::options_from_settings(&c, full)
        }
        Err(e) => return fail("sync", format!("cannot open database: {e}")),
    };
    let shared: sync::Shared = Arc::new(Mutex::new(sync::Status::default()));
    let cancel = AtomicBool::new(false);
    let last = Mutex::new((String::new(), std::time::Instant::now()));
    let emit = |s: &sync::Status| {
        let mut l = last.lock().unwrap();
        let line = format!("[{}/{}] {} — {}", s.step, s.steps, s.stage, s.detail);
        if line != l.0 && (l.1.elapsed().as_millis() > 1000 || s.stage != l.0.split(" — ").next().unwrap_or("")) {
            eprintln!("{line}");
            *l = (line, std::time::Instant::now());
        }
    };
    if let Err(e) = sync::run(&db_path, &dir.join("cache"), opts, &shared, &cancel, &emit) {
        return fail("sync", format!("sync failed: {e}"));
    }
    let s = shared.lock().unwrap();
    for l in &s.log {
        println!("  {l}");
    }
    for e in &s.errors {
        eprintln!("  ! {e}");
    }
    if let Ok(c) = db::open(&db_path) {
        if let Ok(news) = scan::new_findings(&c) {
            if !news.is_empty() {
                println!("New in your projects ({}):", news.len());
                for l in news_lines(&news, usize::MAX) {
                    println!("  {l}");
                }
            }
        }
        if let Ok(st) = db::stats(&c) {
            println!(
                "Gedik: {} vulnerabilities · {} actively exploited · {} with public exploits · {} Metasploit · {} nuclei · {} GitHub PoC",
                st.total, st.kev, st.with_exploit, st.msf, st.nuclei, st.poc
            );
        }
    }
    if s.errors.is_empty() { 0 } else { 2 }
}

/// `gedik scan <file> [--json] [--fail-on kev|critical|high|any]`.
fn cmd_scan(args: &[String]) -> i32 {
    let (pos, opts) = match parse_args(args, &["fail-on", "library", "ignore-file"]) {
        Ok(x) => x,
        Err(e) => return fail("scan", e),
    };
    if let Err(e) = check_known(&opts, &["json", "sarif", "fail-on", "library", "ignore-file"]) {
        return fail("scan", e);
    }
    if has(&opts, "json") && has(&opts, "sarif") {
        return fail("scan", "--json and --sarif cannot be combined");
    }
    let fail_on = opt(&opts, "fail-on").unwrap_or("");
    if !["", "kev", "critical", "high", "any"].contains(&fail_on) {
        return fail("scan", "--fail-on takes kev, critical, high or any");
    }
    if pos.is_empty() {
        return fail("scan", "usage: gedik scan <lockfile|sbom.json|directory>... [--json | --sarif] [--fail-on kev|critical|high|any] [--ignore-file <path>] [--library <db>]");
    }
    // A directory stands for every manifest under it. Those are found by
    // name, so one that turns out not to parse is skipped with a warning;
    // a file named on the command line must parse.
    let mut files: Vec<(String, bool)> = Vec::new();
    for arg in &pos {
        let path = std::path::Path::new(arg);
        if path.is_dir() {
            let found = scan::find_manifests(path, 500);
            if found.is_empty() {
                return fail("scan", format!("no lockfile, manifest or SBOM found under {arg}"));
            }
            if !has(&opts, "json") && !has(&opts, "sarif") {
                eprintln!("{arg}: {} manifests", found.len());
            }
            files.extend(found.iter().map(|p| (p.to_string_lossy().to_string(), true)));
        } else {
            files.push((arg.to_string(), false));
        }
    }
    // Read and parse every manifest first: a bad one fails the whole run.
    let mut inputs = Vec::new();
    for (file, found) in &files {
        let parsed = std::fs::read_to_string(file).map_err(|e| anyhow::anyhow!("{file}: {e}")).and_then(|c| scan::parse(file, &c).map(|p| (c, p)));
        let (content, (kind, deps)) = match parsed {
            Ok(x) => x,
            Err(e) if *found => {
                eprintln!("gedik scan: skipped {file}: {e}");
                continue;
            }
            Err(e) => return fail("scan", e),
        };
        inputs.push((file.to_string(), content, kind, deps));
    }
    if inputs.is_empty() {
        return fail("scan", "nothing to scan: every file found was skipped");
    }
    let lib = opt(&opts, "library").map(std::path::PathBuf::from).unwrap_or_else(library_path);
    let conn = match open_library_at(&lib) {
        Ok(c) => c,
        Err(e) => return fail("scan", e),
    };
    let mut reports = Vec::new();
    for (_, _, _, deps) in &inputs {
        match scan::scan(&conn, deps) {
            Ok(r) => reports.push(r),
            Err(e) => return fail("scan", e),
        }
    }
    let rules = match ignore_rules(opt(&opts, "ignore-file"), &pos) {
        Ok(r) => r,
        Err(e) => return fail("scan", e),
    };
    if !rules.is_empty() {
        let today = time::OffsetDateTime::now_utc().date().to_string();
        let mut used = vec![false; rules.len()];
        for r in &mut reports {
            scan::apply_ignores(r, &rules, &today, &mut used);
        }
        for (r, used) in rules.iter().zip(used) {
            if !r.active(&today) {
                eprintln!("gedik scan: {}: {} expired on {}, it no longer applies", r.at, r.id, r.until.as_deref().unwrap_or(""));
            } else if !used {
                eprintln!("gedik scan: {}: {} matched no finding (fixed? then remove the line)", r.at, r.id);
            }
        }
    }
    let last_sync = db::get_setting(&conn, "last_sync");
    if has(&opts, "json") {
        let one = |i: usize| json!({ "file": inputs[i].0, "kind": inputs[i].2, "report": reports[i], "library": { "last_sync": last_sync } });
        // one file: the object as before; several: an array of them
        let out = if inputs.len() == 1 { one(0) } else { serde_json::Value::Array((0..inputs.len()).map(one).collect()) };
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else if has(&opts, "sarif") {
        let scans: Vec<crate::sarif::Scanned> = inputs
            .iter()
            .zip(&reports)
            .map(|((file, content, _, _), report)| crate::sarif::Scanned { file, content, report })
            .collect();
        println!("{}", serde_json::to_string_pretty(&crate::sarif::report(&scans, &last_sync)).unwrap_or_default());
    } else {
        let st = Style::new();
        for ((file, _, kind, _), report) in inputs.iter().zip(&reports) {
            print_scan(&st, file, kind, report);
        }
    }
    if reports.iter().any(|r| scan::fails(r, fail_on)) { 3 } else { 0 }
}

/// The rules of `--ignore-file`, else of every `.gedikignore` in the working
/// directory and in the directories scanned (each read once).
fn ignore_rules(explicit: Option<&str>, args: &[&str]) -> anyhow::Result<Vec<crate::ignore::Rule>> {
    let files: Vec<std::path::PathBuf> = match explicit {
        Some(p) => vec![std::path::PathBuf::from(p)],
        None => {
            let mut seen = std::collections::BTreeSet::new();
            std::iter::once(".".to_string())
                .chain(args.iter().filter(|a| std::path::Path::new(a).is_dir()).map(|a| a.to_string()))
                .map(|d| std::path::Path::new(&d).join(".gedikignore"))
                .filter(|p| p.is_file() && seen.insert(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone())))
                .collect()
        }
    };
    let mut rules = Vec::new();
    for f in files {
        let name = f.to_string_lossy().trim_start_matches("./").to_string();
        let content = std::fs::read_to_string(&f).map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
        rules.extend(crate::ignore::parse(&name, &content)?);
    }
    Ok(rules)
}

fn print_scan(st: &Style, file: &str, kind: &str, report: &scan::Report) {
    let s = &report.summary;
    println!("{file} ({kind}): {} dependencies, {} affected by {} vulnerabilities", s.deps, s.affected_deps, s.vulns);
    println!(
        "  critical {} · high {} · medium {} · low {} · exploited in the wild {} · public exploit {} · fix available {}",
        s.critical, s.high, s.medium, s.low, s.kev, s.with_exploit, s.fixable
    );
    for f in report.findings.iter().filter(|f| f.counted()) {
        println!(
            "  {} {:<20} {}@{}{}{}{}",
            st.sev(&f.vuln.severity),
            f.vuln.id,
            f.dep.name,
            f.dep.version,
            f.fix.as_ref().map(|x| format!("  → {x}")).unwrap_or_default(),
            if f.vuln.kev { st.paint("1;31", "  [KEV]") } else { String::new() },
            f.notice.as_ref().map(|n| format!("  [{n}]")).unwrap_or_default(),
        );
        if !f.symbols.is_empty() {
            println!("      in {}", crate::sarif::symbol_list(&f.symbols, 3));
        }
    }
    if s.notices > 0 {
        let names: std::collections::BTreeSet<String> = report.findings.iter().filter(|f| f.is_notice() && !f.unconfirmed).map(|f| format!("{}@{}", f.dep.name, f.dep.version)).collect();
        println!("  {} maintenance notices (unmaintained, not counted): {}", s.notices, names.into_iter().collect::<Vec<_>>().join(", "));
    }
    if s.ignored > 0 {
        println!("  {} accepted in .gedikignore (not counted):", s.ignored);
        for f in report.findings.iter().filter(|f| f.ignored.is_some() && !f.unconfirmed && !f.is_notice()) {
            let why = f.ignored.as_deref().filter(|r| !r.is_empty()).map(|r| format!(" — {r}")).unwrap_or_default();
            println!("    {} {}@{}{why}", f.vuln.id, f.dep.name, f.dep.version);
        }
    }
    if s.unconfirmed > 0 {
        println!("  {} advisories name a dependency without version data (not counted)", s.unconfirmed);
    }
    if !report.missing_ecosystems.is_empty() {
        println!("  note: no advisories imported for {} (Settings → Package ecosystems)", report.missing_ecosystems.join(", "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn args_and_durations() {
        let a = s(&["log4j", "--kev", "--limit", "5", "--severity=critical,high", "core"]);
        let (pos, opts) = parse_args(&a, &["limit"]).unwrap();
        assert_eq!(pos, ["log4j", "core"]);
        assert_eq!(opt(&opts, "limit"), Some("5"));
        assert_eq!(opt(&opts, "severity"), Some("critical,high"));
        assert!(has(&opts, "kev") && !has(&opts, "json"));
        assert!(check_known(&opts, &["kev", "limit"]).is_err());
        assert!(parse_args(&s(&["--limit"]), &["limit"]).is_err());
        assert_eq!(duration_hours("7d"), Some(168));
        assert_eq!(duration_hours("24h"), Some(24));
        assert_eq!(duration_hours("2w"), Some(336));
        assert_eq!(duration_hours("7"), None);
        assert_eq!(duration_hours(""), None);
    }

    #[test]
    fn gui_flags_fall_through() {
        // macOS passes -psn_…; an unknown first word must start the app.
        assert_eq!(dispatch(&s(&["gedik"])), None);
        assert_eq!(dispatch(&s(&["gedik", "-psn_0_12345"])), None);
        assert_eq!(dispatch(&s(&["gedik", "--version"])), Some(0));
        assert_eq!(dispatch(&s(&["gedik", "search"])), Some(1));
        assert_eq!(dispatch(&s(&["gedik", "serach", "x"])), Some(1));
        assert_eq!(dispatch(&s(&["gedik", "kev", "--since", "soon"])), Some(1));
    }

    #[test]
    fn wraps_text() {
        assert_eq!(textwrap("a bb ccc dddd", 6), "a bb\nccc\ndddd");
    }
}
