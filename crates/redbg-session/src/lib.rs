//! Session storage: `~/.redbg` layout, the `SQLite` session database, and configuration.
//!
//! Tier 3 of the storage design (PLAN.md §7.2/§7.4). User data here is sacred: it is never
//! auto-deleted and never shares a file with a cache (Law 8).

pub mod config;
pub mod db;
pub mod paths;
pub mod stamp;

pub use config::{Config, External};
pub use db::{CachedCode, CachedFinding, SessionDb, now};
pub use paths::{SessionId, SessionPaths, Store};

/// Point the session store at a scratch directory for the rest of the process.
///
/// **For tests.** Opening a fixture with a session store otherwise writes into the
/// developer's real `~/.redbg`, mixing test annotations with their own work and leaving
/// sessions for binaries they never opened. That has happened twice now, which is why this
/// lives here rather than being copied into each crate's test module and forgotten in the
/// next one.
pub fn isolate_for_tests() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let dir = std::env::temp_dir().join(format!("redbg-tests-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // SAFETY: set once, before any test opens a document, and never read concurrently
        // with the write because `Once` orders it ahead of every caller.
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var("REDBG_HOME", &dir);
        }
    });
}
