//! "Is there a newer Gedik?": the latest release on GitHub, asked at most
//! once a day and only while the setting is on. Nothing is downloaded or
//! installed: the app shows the release, the user decides.

use crate::db;
use crate::versions::Ver;
use anyhow::{bail, Result};
use rusqlite::Connection;
use serde::Serialize;

const REPO: &str = "zencefilefendi/gedik";
const DAY: i64 = 86_400;

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Update {
    pub current: String,
    /// The newest release seen, without the leading "v"; "" before the first check.
    pub latest: String,
    pub url: String,
    pub newer: bool,
    /// Installed with Homebrew: the way to update is `brew upgrade --cask gedik`.
    pub brew: bool,
    pub enabled: bool,
    pub checked_at: i64,
}

pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Whether release `tag` (v0.12.0 or 0.12.0) is newer than version `current`.
pub fn is_newer(current: &str, tag: &str) -> bool {
    let t = tag.trim().trim_start_matches('v');
    !t.is_empty() && Ver::parse_in("crates.io", t) > Ver::parse_in("crates.io", current)
}

pub fn enabled(conn: &Connection) -> bool {
    db::get_setting(conn, "update_check") != "0"
}

/// A check is due when forced (the Settings button), or when the setting is
/// on and the last successful check is a day old.
pub fn due(conn: &Connection, now: i64, force: bool) -> bool {
    let last: i64 = db::get_setting(conn, "update_checked_at").parse().unwrap_or(0);
    force || (enabled(conn) && now - last >= DAY)
}

pub fn record(conn: &Connection, tag: &str, url: &str, now: i64) -> Result<()> {
    db::set_setting(conn, "update_latest", tag.trim().trim_start_matches('v'))?;
    db::set_setting(conn, "update_url", url)?;
    db::set_setting(conn, "update_checked_at", &now.to_string())
}

/// What the last check found. `newer` stays false while the setting is off,
/// unless the user asked (`force`).
pub fn cached(conn: &Connection, force: bool) -> Update {
    let latest = db::get_setting(conn, "update_latest");
    let enabled = enabled(conn);
    Update {
        current: current().into(),
        newer: (enabled || force) && is_newer(current(), &latest),
        url: release_url(&db::get_setting(conn, "update_url"), &latest),
        latest,
        brew: installed_with_brew(),
        enabled,
        checked_at: db::get_setting(conn, "update_checked_at").parse().unwrap_or(0),
    }
}

/// The release page, and only a page of this repository: the URL is opened
/// in the browser, so whatever the API returned is not trusted blindly.
fn release_url(url: &str, latest: &str) -> String {
    let base = format!("https://github.com/{REPO}/releases");
    if url.starts_with(&format!("{base}/")) {
        url.into()
    } else if latest.is_empty() {
        format!("{base}/latest")
    } else {
        format!("{base}/tag/v{latest}")
    }
}

fn installed_with_brew() -> bool {
    cfg!(target_os = "macos")
        && ["/opt/homebrew/Caskroom/gedik", "/usr/local/Caskroom/gedik"].iter().any(|p| std::path::Path::new(p).is_dir())
}

/// Tag and page of the latest release (pre-releases such as the scan-db
/// asset release are not "latest"). No token: one request a day is far
/// inside the anonymous rate limit, and the check should not identify the user.
pub async fn fetch() -> Result<(String, String)> {
    let client = reqwest::Client::builder()
        .user_agent(crate::feeds::UA)
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let v: serde_json::Value = client
        .get(format!("https://api.github.com/repos/{REPO}/releases/latest"))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let tag = v["tag_name"].as_str().unwrap_or("").to_string();
    if tag.is_empty() {
        bail!("GitHub returned no release");
    }
    Ok((tag, v["html_url"].as_str().unwrap_or("").to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_versions() {
        assert!(is_newer("0.11.0", "v0.12.0"));
        assert!(is_newer("0.11.0", "0.11.1"));
        assert!(is_newer("0.9.0", "v0.10.0"));
        assert!(!is_newer("0.11.0", "v0.11.0"));
        assert!(!is_newer("0.12.0", "v0.11.9"));
        assert!(!is_newer("0.11.0", ""));
        assert!(!is_newer("1.0.0", "v1.0.0-rc.1"));
    }

    /// Network: `cargo test --lib live_latest_release -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn live_latest_release() {
        let (tag, url) = fetch().await.unwrap();
        assert!(tag.starts_with('v'), "{tag}");
        assert!(url.starts_with("https://github.com/zencefilefendi/gedik/releases/tag/"), "{url}");
    }

    #[test]
    fn due_once_a_day_and_off_switch() {
        let conn = Connection::open_in_memory().unwrap();
        db::init(&conn).unwrap();
        assert!(due(&conn, 1_000_000, false));
        record(&conn, "v0.99.0", "https://evil.example/x", 1_000_000).unwrap();
        assert!(!due(&conn, 1_000_000 + DAY - 1, false));
        assert!(due(&conn, 1_000_000 + DAY, false));
        assert!(due(&conn, 1_000_001, true));
        let u = cached(&conn, false);
        assert!(u.newer && u.enabled);
        assert_eq!(u.latest, "0.99.0");
        assert_eq!(u.url, "https://github.com/zencefilefendi/gedik/releases/tag/v0.99.0");
        db::set_setting(&conn, "update_check", "0").unwrap();
        assert!(!due(&conn, 1_000_000 + 2 * DAY, false));
        assert!(!cached(&conn, false).newer);
        assert!(cached(&conn, true).newer);
        record(&conn, "v0.99.0", "https://github.com/zencefilefendi/gedik/releases/tag/v0.99.0", 1).unwrap();
        assert_eq!(cached(&conn, true).url, "https://github.com/zencefilefendi/gedik/releases/tag/v0.99.0");
    }
}
