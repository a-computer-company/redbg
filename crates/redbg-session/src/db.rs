//! The session database (PLAN.md §7.4).
//!
//! `SQLite`, for three reasons that a directory of JSON files cannot give:
//!
//! - **Transactions.** A bookmark is written or it is not; there is no half-written state
//!   after a crash, and no temp-file-and-rename dance to get it (Law 8).
//! - **Multi-process access.** With WAL, `redbg functions --json` run by an agent can read
//!   the session while the TUI has it open. CLI/TUI parity effectively requires this.
//! - **Inspectability.** When something looks wrong, `sqlite3 session.db` answers it.
//!
//! What is *not* here is per-instruction data. Fifteen million instructions as rows is a
//! multi-gigabyte database answering in milliseconds, which is fatally slow for a listing
//! that redraws on every keypress. That lives in the columnar index instead (§7.2).

use redbg_model::{ErrorCode, Mark, MarkKind, Marks, RedbgError, Result, Va};
use rusqlite::Connection;
use std::path::Path;

/// Bumped whenever the schema changes. User data is migrated; caches are rebuilt.
const SCHEMA_VERSION: i32 = 1;

pub struct SessionDb {
    conn: Connection,
}

impl std::fmt::Debug for SessionDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDb").finish_non_exhaustive()
    }
}

fn db_err(context: &str, e: &rusqlite::Error) -> RedbgError {
    RedbgError::new(ErrorCode::Session, format!("{context}: {e}"))
}

impl SessionDb {
    /// Open, creating and migrating as needed.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| RedbgError::from(e).with_path(parent))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| db_err("opening the session database", &e).with_path(path))?;
        let db = Self { conn };
        db.configure()?;
        db.migrate()?;
        Ok(db)
    }

    /// An in-memory database, for tests.
    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| db_err("opening an in-memory database", &e))?;
        let db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    fn configure(&self) -> Result<()> {
        // WAL is what allows a reader in another process while the TUI holds the session
        // open. NORMAL synchronous is the right trade here: a crash can lose the last
        // transaction, and the alternative costs an fsync per keystroke-driven write.
        self.conn
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| db_err("enabling WAL", &e))?;
        self.conn
            .pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| db_err("setting synchronous mode", &e))?;
        self.conn
            .busy_timeout(std::time::Duration::from_millis(2000))
            .map_err(|e| db_err("setting the busy timeout", &e))?;
        Ok(())
    }

    fn migrate(&self) -> Result<()> {
        let version: i32 = self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| db_err("reading the schema version", &e))?;

        if version < 4 {
            self.conn
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS marks (
                         va         INTEGER NOT NULL,
                         kind       TEXT    NOT NULL,
                         text       TEXT    NOT NULL,
                         created_at INTEGER NOT NULL,
                         updated_at INTEGER NOT NULL,
                         PRIMARY KEY (va, kind)
                     );
                     CREATE TABLE IF NOT EXISTS session (
                         key   TEXT PRIMARY KEY,
                         value TEXT NOT NULL
                     );
                     -- Decompilation is expensive to produce and deterministic for a given
                     -- binary and tool version, so it is cached until one of those changes.
                     -- Keyed on the provider and its version so an upgrade invalidates
                     -- cleanly rather than mixing output from two Ghidras.
                     CREATE TABLE IF NOT EXISTS pseudocode (
                         va           INTEGER NOT NULL,
                         size         INTEGER NOT NULL DEFAULT 0,
                         provider     TEXT    NOT NULL,
                         provider_ver TEXT    NOT NULL,
                         name         TEXT    NOT NULL,
                         code         TEXT    NOT NULL,
                         linemap      TEXT    NOT NULL DEFAULT '',
                         produced_at  INTEGER NOT NULL,
                         PRIMARY KEY (va, provider, provider_ver)
                     );
                     -- Carve results are cached for the same reason as pseudocode: the
                     -- scan is slow, and its answer does not change for a fixed binary and
                     -- a fixed binwalk.
                     CREATE TABLE IF NOT EXISTS carve (
                         offset      INTEGER NOT NULL,
                         tool_ver    TEXT    NOT NULL,
                         size        INTEGER,
                         name        TEXT    NOT NULL,
                         description TEXT    NOT NULL,
                         confidence  INTEGER NOT NULL,
                         PRIMARY KEY (offset, tool_ver, name)
                     );
                     -- User-reconstructed types: one row per definition, the definition
                     -- itself stored as JSON so the model can grow fields without a
                     -- migration here. This is user work, not cache (Law 8).
                     CREATE TABLE IF NOT EXISTS types (
                         name TEXT PRIMARY KEY,
                         def  TEXT NOT NULL
                     );
                     -- Where a type has been applied: an address, and the type laid over it.
                     CREATE TABLE IF NOT EXISTS type_at (
                         va   INTEGER PRIMARY KEY,
                         type TEXT NOT NULL
                     );",
                )
                .map_err(|e| db_err("creating the schema", &e))?;
        }

        // Columns added after a table shipped. `CREATE TABLE IF NOT EXISTS` does nothing
        // to a table that already exists, so a session opened before one of these landed
        // keeps the old shape — and every insert naming the new column fails. That is not
        // hypothetical: `size` was added to the statement and not to existing databases,
        // so caching decompilation failed on every session older than it, forever, and
        // silently. Each release that adds a column adds a line here.
        self.ensure_column("pseudocode", "size", "INTEGER NOT NULL DEFAULT 0")?;
        self.ensure_column("pseudocode", "linemap", "TEXT NOT NULL DEFAULT ''")?;

        if version != SCHEMA_VERSION {
            self.conn
                .pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(|e| db_err("recording the schema version", &e))?;
        }
        Ok(())
    }

    /// Add a column to an existing table if it is not there already.
    ///
    /// `SQLite` has no `ADD COLUMN IF NOT EXISTS`, and swallowing the error from a blind
    /// `ALTER` hides the case that matters — an `ALTER` that failed for some other reason,
    /// leaving the table unusable for every write that names the column.
    fn ensure_column(&self, table: &str, column: &str, decl: &str) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(|e| db_err("reading a table's columns", &e))?;
        let present = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| db_err("reading a table's columns", &e))?
            .flatten()
            .any(|name| name == column);
        if present {
            return Ok(());
        }
        self.conn
            .execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))
            .map_err(|e| db_err("adding a column", &e))
    }

    pub fn load_marks(&self) -> Result<Marks> {
        let mut stmt = self
            .conn
            .prepare("SELECT va, kind, text, created_at, updated_at FROM marks")
            .map_err(|e| db_err("preparing the mark query", &e))?;
        let rows = stmt
            .query_map([], |row| {
                let va: i64 = row.get(0)?;
                let kind: String = row.get(1)?;
                Ok((
                    va,
                    kind,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| db_err("reading marks", &e))?;

        let mut items = Vec::new();
        for row in rows {
            let Ok((va, kind, text, created, updated)) = row else {
                continue;
            };
            // A row with an unrecognised kind is from a newer redbg. Skip it rather than
            // failing the whole load: the rest of the user's work is still valid.
            let Some(kind) = MarkKind::parse(&kind) else {
                continue;
            };
            items.push(Mark {
                va: from_signed(va),
                kind,
                text,
                created,
                updated,
            });
        }
        Ok(Marks::from_vec(items))
    }

    pub fn save_mark(&self, mark: &Mark) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO marks (va, kind, text, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(va, kind) DO UPDATE SET text = ?3, updated_at = ?5",
                rusqlite::params![
                    to_signed(mark.va),
                    mark.kind.as_str(),
                    mark.text,
                    mark.created,
                    mark.updated
                ],
            )
            .map_err(|e| db_err("saving a mark", &e))?;
        Ok(())
    }

    /// Drop everything a tool produced, keeping everything a person did.
    ///
    /// Marks and types are work someone did by hand and are not reproducible; cached
    /// pseudocode and carve results are a record of what a tool said and can be produced
    /// again. Re-analysing means the second kind goes and the first kind stays.
    pub fn clear_derived(&self) -> Result<()> {
        self.conn
            .execute_batch("DELETE FROM pseudocode; DELETE FROM carve;")
            .map_err(|e| db_err("clearing the derived caches", &e))?;
        Ok(())
    }

    pub fn delete_mark(&self, va: Va, kind: MarkKind) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM marks WHERE va = ?1 AND kind = ?2",
                rusqlite::params![to_signed(va), kind.as_str()],
            )
            .map_err(|e| db_err("deleting a mark", &e))?;
        Ok(())
    }

    /// Every user-defined type, as a store ready to lay out and resolve.
    ///
    /// A row that will not deserialise is skipped rather than failing the load: it is from a
    /// newer redbg or a hand-edited database, and the rest of the user's types are still
    /// good (the same tolerance the mark loader shows).
    pub fn load_types(&self) -> Result<redbg_model::TypeStore> {
        let mut stmt = self
            .conn
            .prepare("SELECT def FROM types")
            .map_err(|e| db_err("preparing the type query", &e))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| db_err("reading types", &e))?;
        let mut store = redbg_model::TypeStore::new();
        for row in rows.flatten() {
            if let Ok(def) = serde_json::from_str::<redbg_model::TypeDef>(&row) {
                store.insert(def);
            }
        }
        Ok(store)
    }

    pub fn save_type(&self, def: &redbg_model::TypeDef) -> Result<()> {
        let json = serde_json::to_string(def).map_err(|e| {
            db_err(
                "serialising a type",
                &rusqlite::Error::ToSqlConversionFailure(Box::new(e)),
            )
        })?;
        self.conn
            .execute(
                "INSERT INTO types (name, def) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET def = ?2",
                rusqlite::params![def.name(), json],
            )
            .map_err(|e| db_err("saving a type", &e))?;
        Ok(())
    }

    pub fn delete_type(&self, name: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM types WHERE name = ?1", rusqlite::params![name])
            .map_err(|e| db_err("deleting a type", &e))?;
        Ok(())
    }

    /// The type applications: `(address, type name)` pairs, in address order.
    pub fn load_type_bindings(&self) -> Result<Vec<(Va, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT va, type FROM type_at ORDER BY va")
            .map_err(|e| db_err("preparing the type-binding query", &e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| db_err("reading type bindings", &e))?;
        Ok(rows
            .flatten()
            .map(|(va, ty)| (from_signed(va), ty))
            .collect())
    }

    pub fn set_type_binding(&self, va: Va, type_name: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO type_at (va, type) VALUES (?1, ?2)
                 ON CONFLICT(va) DO UPDATE SET type = ?2",
                rusqlite::params![to_signed(va), type_name],
            )
            .map_err(|e| db_err("applying a type", &e))?;
        Ok(())
    }

    pub fn delete_type_binding(&self, va: Va) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM type_at WHERE va = ?1",
                rusqlite::params![to_signed(va)],
            )
            .map_err(|e| db_err("removing a type application", &e))?;
        Ok(())
    }

    /// Session state: cursor position, open tab, and so on.
    pub fn set_state(&self, key: &str, value: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO session (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = ?2",
                rusqlite::params![key, value],
            )
            .map_err(|e| db_err("saving session state", &e))?;
        Ok(())
    }

    pub fn state(&self, key: &str) -> Option<String> {
        self.conn
            .query_row("SELECT value FROM session WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .ok()
    }
}

/// Reinterpret an address as `SQLite`'s signed integer.
///
/// Not a lossy conversion but a reinterpretation: the 64 bits are preserved exactly, and
/// [`SessionDb::load_marks`] reverses it. `try_from` would reject every address above
/// `i64::MAX`, which is most of kernel space.
#[allow(clippy::cast_possible_wrap)]
const fn to_signed(va: Va) -> i64 {
    va.raw() as i64
}

/// The inverse of [`to_signed`].
#[allow(clippy::cast_sign_loss)]
const fn from_signed(raw: i64) -> Va {
    Va(raw as u64)
}

/// Now, in seconds since the Unix epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    #[test]
    fn marks_round_trip() {
        let db = SessionDb::in_memory().unwrap();
        let mark = Mark::new(Va(0x1000), MarkKind::Comment, "checks the key", 42);
        db.save_mark(&mark).unwrap();

        let loaded = db.load_marks().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.comment(Va(0x1000)), Some("checks the key"));
    }

    #[test]
    fn saving_twice_updates_in_place() {
        let db = SessionDb::in_memory().unwrap();
        db.save_mark(&Mark::new(Va(0x1000), MarkKind::Comment, "first", 1))
            .unwrap();
        let mut second = Mark::new(Va(0x1000), MarkKind::Comment, "second", 1);
        second.updated = 9;
        db.save_mark(&second).unwrap();

        let loaded = db.load_marks().unwrap();
        assert_eq!(loaded.len(), 1, "the primary key must prevent duplicates");
        let m = loaded.get(Va(0x1000), MarkKind::Comment).unwrap();
        assert_eq!(m.text, "second");
        assert_eq!(m.created, 1, "creation time is preserved across an update");
        assert_eq!(m.updated, 9);
    }

    #[test]
    fn a_bookmark_and_a_comment_can_share_an_address() {
        let db = SessionDb::in_memory().unwrap();
        db.save_mark(&Mark::new(Va(0x1000), MarkKind::Comment, "why", 1))
            .unwrap();
        db.save_mark(&Mark::new(Va(0x1000), MarkKind::Bookmark, "here", 1))
            .unwrap();
        let loaded = db.load_marks().unwrap();
        assert_eq!(loaded.len(), 2);
    }

    #[test]
    fn deleting_removes_only_the_named_kind() {
        let db = SessionDb::in_memory().unwrap();
        db.save_mark(&Mark::new(Va(0x1000), MarkKind::Comment, "why", 1))
            .unwrap();
        db.save_mark(&Mark::new(Va(0x1000), MarkKind::Bookmark, "here", 1))
            .unwrap();
        db.delete_mark(Va(0x1000), MarkKind::Bookmark).unwrap();

        let loaded = db.load_marks().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded.comment(Va(0x1000)).is_some());
        assert!(!loaded.has_bookmark(Va(0x1000)));
    }

    #[test]
    fn addresses_above_the_signed_range_survive() {
        // SQLite integers are signed, and kernel addresses routinely set the top bit. A
        // naive round trip turns 0xffff_ffff_8000_0000 into a negative number and then into
        // the wrong address.
        let db = SessionDb::in_memory().unwrap();
        let high = Va(0xffff_ffff_8000_0000);
        db.save_mark(&Mark::new(high, MarkKind::Bookmark, "kernel", 1))
            .unwrap();
        let loaded = db.load_marks().unwrap();
        assert!(
            loaded.has_bookmark(high),
            "high addresses must round trip exactly"
        );
    }

    /// A database created before a column existed must gain it on open.
    ///
    /// `CREATE TABLE IF NOT EXISTS` does nothing to a table that is already there, so a
    /// session opened before `size` landed kept the old five-column shape and every
    /// decompilation cache write failed against it — silently, forever, on exactly the
    /// sessions with the most work in them.
    #[test]
    fn an_older_database_gains_the_columns_it_is_missing() {
        let dir = std::env::temp_dir().join(format!("redbg-mig-{}", std::process::id()));
        let path = dir.join("session.db");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // The table as it shipped before `size` and `linemap`.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE pseudocode (
                     va           INTEGER NOT NULL,
                     provider     TEXT    NOT NULL,
                     provider_ver TEXT    NOT NULL,
                     name         TEXT    NOT NULL,
                     code         TEXT    NOT NULL,
                     produced_at  INTEGER NOT NULL,
                     PRIMARY KEY (va, provider, provider_ver)
                 );",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 1).unwrap();
        }

        let mut db = SessionDb::open(&path).unwrap();
        db.save_pseudocode(
            "ghidra",
            "12.0",
            &[CachedCode {
                va: 0x1000,
                size: 0x10,
                name: "f".into(),
                code: "int f();".into(),
                linemap: "1:1000".into(),
            }],
        )
        .unwrap_or_else(|e| panic!("an upgraded database must accept the write: {e}"));
        let loaded = db.load_pseudocode("ghidra", "12.0").unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.first().map(|c| c.size), Some(0x10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pseudocode_round_trips_and_is_keyed_by_tool_version() {
        let mut db = SessionDb::in_memory().unwrap();
        let entries = vec![
            CachedCode {
                va: 0x1000,
                size: 0x10,
                name: "f".into(),
                code: "int f(void){return 0;}".into(),
                linemap: "1:1000;2:1004,1008".into(),
            },
            CachedCode {
                va: 0x2000,
                size: 0x10,
                name: "g".into(),
                code: "void g(void){}".into(),
                linemap: String::new(),
            },
        ];
        db.save_pseudocode("ghidra", "12.0", &entries).unwrap();

        let loaded = db.load_pseudocode("ghidra", "12.0").unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(
            loaded
                .iter()
                .any(|c| c.va == 0x1000 && c.code.contains("return 0"))
        );
        // The line map is opaque here, but it has to come back byte for byte: it is what
        // keeps the pseudocode pane and the listing pointing at the same instruction.
        assert_eq!(
            loaded
                .iter()
                .find(|c| c.va == 0x1000)
                .map(|c| c.linemap.as_str()),
            Some("1:1000;2:1004,1008")
        );

        // A tool upgrade must not serve output produced by the old one.
        assert!(db.load_pseudocode("ghidra", "11.0.3").unwrap().is_empty());
        assert!(
            db.load_pseudocode("binaryninja", "12.0")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn re_decompiling_replaces_rather_than_duplicating() {
        let mut db = SessionDb::in_memory().unwrap();
        db.save_pseudocode(
            "ghidra",
            "12.0",
            &[CachedCode {
                va: 0x1000,
                size: 0x10,
                name: "f".into(),
                code: "old".into(),
                linemap: String::new(),
            }],
        )
        .unwrap();
        db.save_pseudocode(
            "ghidra",
            "12.0",
            &[CachedCode {
                va: 0x1000,
                size: 0x10,
                name: "f".into(),
                code: "new".into(),
                linemap: String::new(),
            }],
        )
        .unwrap();
        let loaded = db.load_pseudocode("ghidra", "12.0").unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.first().map(|c| c.code.as_str()), Some("new"));
    }

    #[test]
    fn a_cached_decompilation_survives_reopening() {
        let dir = std::env::temp_dir().join(format!("redbg-pc-{}", std::process::id()));
        let path = dir.join("session.db");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut db = SessionDb::open(&path).unwrap();
            db.save_pseudocode(
                "ghidra",
                "12.0",
                &[CachedCode {
                    va: 0x4000,
                    size: 0x10,
                    name: "keep".into(),
                    code: "int keep();".into(),
                    linemap: String::new(),
                }],
            )
            .unwrap();
        }
        let db = SessionDb::open(&path).unwrap();
        assert_eq!(db.load_pseudocode("ghidra", "12.0").unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn carve_results_round_trip_and_record_that_a_scan_happened() {
        let mut db = SessionDb::in_memory().unwrap();
        assert!(!db.carve_scanned("3.1.0"), "nothing scanned yet");

        db.save_carve(
            "3.1.0",
            &[CachedFinding {
                offset: 0x8855,
                size: Some(0x63),
                name: "gzip".into(),
                description: "gzip compressed data".into(),
                confidence: 250,
            }],
        )
        .unwrap();

        let loaded = db.load_carve("3.1.0").unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.first().map(|f| f.offset), Some(0x8855));
        assert!(db.carve_scanned("3.1.0"));
        // A binwalk upgrade must not serve the old one's findings.
        assert!(db.load_carve("3.2.0").unwrap().is_empty());
        assert!(!db.carve_scanned("3.2.0"));
    }

    #[test]
    fn a_binary_with_nothing_embedded_is_still_recorded_as_scanned() {
        // Otherwise an empty result looks identical to never having scanned, and the tool
        // rescans on every open.
        let mut db = SessionDb::in_memory().unwrap();
        db.save_carve("3.1.0", &[]).unwrap();
        assert!(db.load_carve("3.1.0").unwrap().is_empty());
        assert!(
            db.carve_scanned("3.1.0"),
            "the scan itself is the fact worth keeping"
        );
    }

    #[test]
    fn rescanning_replaces_rather_than_accumulating() {
        let mut db = SessionDb::in_memory().unwrap();
        let one = CachedFinding {
            offset: 0x10,
            size: None,
            name: "elf".into(),
            description: String::new(),
            confidence: 1,
        };
        db.save_carve("3.1.0", std::slice::from_ref(&one)).unwrap();
        db.save_carve("3.1.0", &[]).unwrap();
        assert!(db.load_carve("3.1.0").unwrap().is_empty());
    }

    #[test]
    fn session_state_round_trips() {
        let db = SessionDb::in_memory().unwrap();
        assert_eq!(db.state("cursor"), None);
        db.set_state("cursor", "0x1000").unwrap();
        assert_eq!(db.state("cursor").as_deref(), Some("0x1000"));
        db.set_state("cursor", "0x2000").unwrap();
        assert_eq!(db.state("cursor").as_deref(), Some("0x2000"));
    }

    #[test]
    fn a_file_backed_session_persists_across_opens() {
        let dir = std::env::temp_dir().join(format!("redbg-db-{}", std::process::id()));
        let path = dir.join("session.db");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let db = SessionDb::open(&path).unwrap();
            db.save_mark(&Mark::new(Va(0x4000), MarkKind::Bookmark, "keep me", 7))
                .unwrap();
        }
        let db = SessionDb::open(&path).unwrap();
        assert!(db.load_marks().unwrap().has_bookmark(Va(0x4000)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// One cached decompilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedCode {
    pub va: u64,
    /// Bytes the function covers, so a cached entry can answer containment.
    pub size: u64,
    pub name: String,
    pub code: String,
    /// Which line of `code` came from which addresses, in whatever encoding the engine
    /// chose. Opaque here: the session store keeps it, it does not read it.
    pub linemap: String,
}

impl SessionDb {
    /// Every decompilation cached for this provider and version.
    ///
    /// Nothing expires on a timer. Decompiling an immutable binary with a fixed tool
    /// version is deterministic, so a result is as good in six months as on the day it was
    /// produced; what makes it stale is a version change, and that is in the key.
    pub fn load_pseudocode(&self, provider: &str, version: &str) -> Result<Vec<CachedCode>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT va, size, name, code, linemap FROM pseudocode
                 WHERE provider = ?1 AND provider_ver = ?2",
            )
            .map_err(|e| db_err("preparing the pseudocode query", &e))?;
        let rows = stmt
            .query_map(rusqlite::params![provider, version], |row| {
                Ok(CachedCode {
                    va: from_signed(row.get::<_, i64>(0)?).raw(),
                    size: row.get::<_, i64>(1)?.unsigned_abs(),
                    name: row.get(2)?,
                    code: row.get(3)?,
                    linemap: row.get(4)?,
                })
            })
            .map_err(|e| db_err("reading pseudocode", &e))?;
        Ok(rows.flatten().collect())
    }

    /// Every decompilation this session holds, whichever tool produced it, paired with the
    /// provider's name.
    ///
    /// What `pseudo:` searches. Scoping it to one provider would mean a search that finds
    /// nothing because the configured decompiler changed since the cache was filled, which
    /// looks exactly like a search that found nothing because the text is not there.
    pub fn load_all_pseudocode(&self) -> Result<Vec<(String, CachedCode)>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT provider, va, size, name, code, linemap FROM pseudocode
                 ORDER BY va",
            )
            .map_err(|e| db_err("preparing the pseudocode query", &e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    CachedCode {
                        va: from_signed(row.get::<_, i64>(1)?).raw(),
                        size: row.get::<_, i64>(2)?.unsigned_abs(),
                        name: row.get(3)?,
                        code: row.get(4)?,
                        linemap: row.get(5)?,
                    },
                ))
            })
            .map_err(|e| db_err("reading pseudocode", &e))?;
        Ok(rows.flatten().collect())
    }

    /// Cache a batch of decompilations in one transaction.
    ///
    /// One transaction rather than one per function: a whole-binary run produces thousands,
    /// and committing each separately turns a fast write into a long one.
    pub fn save_pseudocode(
        &mut self,
        provider: &str,
        version: &str,
        entries: &[CachedCode],
    ) -> Result<()> {
        let now = now();
        let tx = self
            .conn
            .transaction()
            .map_err(|e| db_err("starting the pseudocode transaction", &e))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO pseudocode
                         (va, provider, provider_ver, name, code, produced_at, size, linemap)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(va, provider, provider_ver)
                     DO UPDATE SET name = ?4, code = ?5, produced_at = ?6, size = ?7,
                                   linemap = ?8",
                )
                .map_err(|e| db_err("preparing the pseudocode insert", &e))?;
            for entry in entries {
                stmt.execute(rusqlite::params![
                    to_signed(Va(entry.va)),
                    provider,
                    version,
                    entry.name,
                    entry.code,
                    now,
                    i64::try_from(entry.size).unwrap_or(0),
                    entry.linemap
                ])
                .map_err(|e| db_err("caching pseudocode", &e))?;
            }
        }
        tx.commit()
            .map_err(|e| db_err("committing pseudocode", &e))?;
        Ok(())
    }
}

/// One cached carve finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedFinding {
    pub offset: u64,
    pub size: Option<u64>,
    pub name: String,
    pub description: String,
    pub confidence: u32,
}

impl SessionDb {
    /// Carve findings cached for this version of binwalk.
    ///
    /// An empty result is indistinguishable from "never scanned", which is why
    /// [`Self::carve_scanned`] records the scan itself: a binary with nothing embedded
    /// should not be rescanned on every open.
    pub fn load_carve(&self, tool_version: &str) -> Result<Vec<CachedFinding>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT offset, size, name, description, confidence FROM carve
                 WHERE tool_ver = ?1 ORDER BY offset",
            )
            .map_err(|e| db_err("preparing the carve query", &e))?;
        let rows = stmt
            .query_map([tool_version], |row| {
                Ok(CachedFinding {
                    offset: from_signed(row.get::<_, i64>(0)?).raw(),
                    size: row.get::<_, Option<i64>>(1)?.map(i64::unsigned_abs),
                    name: row.get(2)?,
                    description: row.get(3)?,
                    confidence: u32::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                })
            })
            .map_err(|e| db_err("reading carve results", &e))?;
        Ok(rows.flatten().collect())
    }

    /// Has this binary been scanned with this version of binwalk?
    pub fn carve_scanned(&self, tool_version: &str) -> bool {
        self.state(&format!("carve_scanned:{tool_version}"))
            .is_some()
    }

    /// Replace the cached findings for this tool version.
    pub fn save_carve(&mut self, tool_version: &str, findings: &[CachedFinding]) -> Result<()> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| db_err("starting the carve transaction", &e))?;
        {
            tx.execute("DELETE FROM carve WHERE tool_ver = ?1", [tool_version])
                .map_err(|e| db_err("clearing stale carve results", &e))?;
            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO carve
                         (offset, tool_ver, size, name, description, confidence)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(|e| db_err("preparing the carve insert", &e))?;
            for f in findings {
                stmt.execute(rusqlite::params![
                    to_signed(Va(f.offset)),
                    tool_version,
                    f.size.and_then(|s| i64::try_from(s).ok()),
                    f.name,
                    f.description,
                    i64::from(f.confidence)
                ])
                .map_err(|e| db_err("caching a carve result", &e))?;
            }
        }
        tx.commit()
            .map_err(|e| db_err("committing carve results", &e))?;
        self.set_state(&format!("carve_scanned:{tool_version}"), "yes")
    }
}
