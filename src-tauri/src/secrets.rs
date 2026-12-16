//! API keys and tokens live in the OS credential store (macOS Keychain, Windows
//! Credential Manager, Secret Service on Linux), not in the SQLite settings
//! table. When no credential store is reachable (a headless Linux box without a
//! session bus, or `GEDIK_NO_KEYCHAIN=1`), the settings table is the fallback,
//! as it was before.
//!
//! Reads prefer the credential store and fall back to the table, so a value
//! written while the store was unavailable is still found. Writes go to the
//! store and, once it has accepted them, blank the plaintext copy.

use crate::db;
use rusqlite::Connection;

/// Settings that are secrets. Everything else stays in the settings table.
pub const KEYS: &[&str] = &["ai_key", "github_token", "vt_key", "cvedetails_key"];

/// Keychain service name: the app identifier.
const SERVICE: &str = "io.github.zencefilefendi.gedik";

pub fn is_secret(key: &str) -> bool {
    KEYS.contains(&key)
}

/// A place secrets can be kept. `Ok(None)` means "no such entry".
pub trait Vault {
    fn get(&self, key: &str) -> Result<Option<String>, String>;
    fn set(&self, key: &str, value: &str) -> Result<(), String>;
    fn delete(&self, key: &str) -> Result<(), String>;
}

/// The operating system's credential store.
pub struct OsVault;

impl OsVault {
    fn entry(key: &str) -> Result<keyring::Entry, String> {
        if std::env::var_os("GEDIK_NO_KEYCHAIN").is_some_and(|v| !v.is_empty() && v != "0") {
            return Err("credential store disabled by GEDIK_NO_KEYCHAIN".into());
        }
        keyring::Entry::new(SERVICE, key).map_err(|e| e.to_string())
    }
}

impl Vault for OsVault {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        match Self::entry(key)?.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        Self::entry(key)?.set_password(value).map_err(|e| e.to_string())
    }
    fn delete(&self, key: &str) -> Result<(), String> {
        match Self::entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Read a secret: credential store first, then the settings table.
pub fn get(conn: &Connection, key: &str) -> String {
    get_with(conn, &OsVault, key)
}

/// Store a secret. An empty value removes it.
pub fn set(conn: &Connection, key: &str, value: &str) -> anyhow::Result<()> {
    set_with(conn, &OsVault, key, value)
}

/// Move any plaintext secrets left in the settings table into the credential
/// store. Returns how many were moved. Safe to run on every start.
pub fn migrate(conn: &Connection) -> usize {
    migrate_with(conn, &OsVault)
}

pub fn get_with(conn: &Connection, vault: &dyn Vault, key: &str) -> String {
    match vault.get(key) {
        Ok(Some(v)) if !v.is_empty() => v,
        _ => db::get_setting(conn, key),
    }
}

pub fn set_with(conn: &Connection, vault: &dyn Vault, key: &str, value: &str) -> anyhow::Result<()> {
    let value = value.trim();
    if value.is_empty() {
        // Clear both places; a store that cannot be reached has nothing to clear.
        let _ = vault.delete(key);
        return db::set_setting(conn, key, "");
    }
    match vault.set(key, value) {
        Ok(()) => db::set_setting(conn, key, ""),
        Err(e) => {
            eprintln!("gedik: credential store unavailable ({e}); keeping {key} in the local database");
            db::set_setting(conn, key, value)
        }
    }
}

pub fn migrate_with(conn: &Connection, vault: &dyn Vault) -> usize {
    let mut moved = 0;
    for key in KEYS {
        let plain = db::get_setting(conn, key);
        if plain.is_empty() {
            continue;
        }
        // Only blank the table once the store has the value (read back to be sure).
        if vault.set(key, &plain).is_ok()
            && vault.get(key).ok().flatten().as_deref() == Some(plain.as_str())
            && db::set_setting(conn, key, "").is_ok()
        {
            moved += 1;
        }
    }
    moved
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// In-memory vault; `down` simulates an unreachable credential store.
    #[derive(Default)]
    struct MemVault {
        map: RefCell<HashMap<String, String>>,
        down: bool,
    }
    impl Vault for MemVault {
        fn get(&self, k: &str) -> Result<Option<String>, String> {
            if self.down { return Err("down".into()); }
            Ok(self.map.borrow().get(k).cloned())
        }
        fn set(&self, k: &str, v: &str) -> Result<(), String> {
            if self.down { return Err("down".into()); }
            self.map.borrow_mut().insert(k.into(), v.into());
            Ok(())
        }
        fn delete(&self, k: &str) -> Result<(), String> {
            if self.down { return Err("down".into()); }
            self.map.borrow_mut().remove(k);
            Ok(())
        }
    }

    fn conn() -> Connection {
        let dir = std::env::temp_dir().join(format!("gedik-secrets-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.db");
        let _ = std::fs::remove_file(&p);
        db::open(&p).unwrap()
    }

    #[test]
    fn set_puts_secret_in_vault_not_table() {
        let (c, v) = (conn(), MemVault::default());
        set_with(&c, &v, "ai_key", "  sk-test  ").unwrap();
        assert_eq!(v.map.borrow().get("ai_key").map(String::as_str), Some("sk-test"));
        assert_eq!(db::get_setting(&c, "ai_key"), "");
        assert_eq!(get_with(&c, &v, "ai_key"), "sk-test");
    }

    #[test]
    fn unreachable_vault_falls_back_to_table() {
        let (c, v) = (conn(), MemVault { down: true, ..Default::default() });
        set_with(&c, &v, "vt_key", "abc").unwrap();
        assert_eq!(db::get_setting(&c, "vt_key"), "abc");
        assert_eq!(get_with(&c, &v, "vt_key"), "abc");
    }

    #[test]
    fn empty_value_clears_both() {
        let (c, v) = (conn(), MemVault::default());
        set_with(&c, &v, "github_token", "t1").unwrap();
        db::set_setting(&c, "github_token", "stale").unwrap();
        set_with(&c, &v, "github_token", "").unwrap();
        assert!(v.map.borrow().is_empty());
        assert_eq!(get_with(&c, &v, "github_token"), "");
    }

    #[test]
    fn migrate_moves_plaintext_once() {
        let (c, v) = (conn(), MemVault::default());
        db::set_setting(&c, "ai_key", "k1").unwrap();
        db::set_setting(&c, "cvedetails_key", "k2").unwrap();
        db::set_setting(&c, "ai_model", "not-a-secret").unwrap();
        assert_eq!(migrate_with(&c, &v), 2);
        assert_eq!(db::get_setting(&c, "ai_key"), "");
        assert_eq!(db::get_setting(&c, "ai_model"), "not-a-secret");
        assert_eq!(get_with(&c, &v, "cvedetails_key"), "k2");
        assert_eq!(migrate_with(&c, &v), 0);
    }

    /// Round trip through the real OS credential store with a throwaway entry.
    /// Run by hand: `cargo test os_vault_round_trip -- --ignored`.
    #[test]
    #[ignore]
    fn os_vault_round_trip() {
        let key = format!("selftest-{}", std::process::id());
        let v = OsVault;
        assert_eq!(v.get(&key).unwrap(), None);
        v.set(&key, "s3cret").unwrap();
        assert_eq!(v.get(&key).unwrap().as_deref(), Some("s3cret"));
        v.delete(&key).unwrap();
        assert_eq!(v.get(&key).unwrap(), None);
        v.delete(&key).unwrap(); // deleting a missing entry is fine
    }

    #[test]
    fn migrate_keeps_plaintext_when_vault_down() {
        let (c, v) = (conn(), MemVault { down: true, ..Default::default() });
        db::set_setting(&c, "ai_key", "k1").unwrap();
        assert_eq!(migrate_with(&c, &v), 0);
        assert_eq!(db::get_setting(&c, "ai_key"), "k1");
    }
}
