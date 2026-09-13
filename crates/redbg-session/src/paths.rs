//! Where a session lives on disk (PLAN.md §7.1).
//!
//! Sessions live under one home directory, not next to the binary: the binary's directory
//! is frequently read-only (`/bin`, DMGs, `/nix/store`), often shared, and polluting it
//! with tool state is rude. Identity is the **content hash**, so moving or renaming a
//! binary keeps its bookmarks.

use redbg_model::{ErrorCode, RedbgError, Result};
use std::path::{Path, PathBuf};

/// Where session state is kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// `~/.redbg/sessions/…` — the default.
    #[default]
    Home,
    /// `<dir-of-binary>/.redbg/…` — for people who want project-local state.
    ///
    /// If the binary's directory is not writable, this is an error naming the directory and
    /// the setting, not a quiet relocation to `Home` (PLAN.md §3 Law 9).
    Alongside,
}

/// A session's identity: `<utc-stamp>_<safe-name>_<hash8>`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SessionId(String);

impl SessionId {
    /// Build an id for a binary. `stamp` is the *first-open* time, not now — reopening a
    /// binary reuses its directory, and the datestamp records when work on it started.
    pub fn new(stamp: &str, binary_name: &str, hash_hex: &str) -> Self {
        let name = sanitize(binary_name);
        let hash8: String = hash_hex.chars().take(8).collect();
        Self(format!("{stamp}_{name}_{hash8}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parse an existing directory name back into an id, rejecting anything that is not a
    /// plausible session directory (including any attempt at path traversal).
    pub fn from_dir_name(name: &str) -> Option<Self> {
        let ok = !name.is_empty()
            && name.len() <= 160
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && name.starts_with(|c: char| c.is_ascii_digit());
        ok.then(|| Self(name.to_string()))
    }

    /// The `blake3` prefix embedded in the id, if it has the expected shape.
    pub fn hash_prefix(&self) -> Option<&str> {
        self.0.rsplit_once('_').map(|(_, h)| h)
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Replace anything that is not obviously safe in a path component. Reverse engineers open
/// files with genuinely hostile names; a filename is untrusted input like any other (Law 7).
fn sanitize(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while out.starts_with('.') {
        out.remove(0);
    }
    out.truncate(64);
    if out.is_empty() {
        out.push_str("unnamed");
    }
    out
}

/// The root of the session store.
#[derive(Clone, Debug)]
pub struct Store {
    home: PathBuf,
}

impl Store {
    /// Resolve the store root: `$REDBG_HOME`, else `~/.redbg`.
    pub fn discover() -> Result<Self> {
        if let Some(dir) = std::env::var_os("REDBG_HOME") {
            return Ok(Self {
                home: PathBuf::from(dir),
            });
        }
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
            RedbgError::new(ErrorCode::Session, "cannot determine the home directory")
                .with_hint("set REDBG_HOME to choose where sessions are stored")
        })?;
        Ok(Self {
            home: home.join(".redbg"),
        })
    }

    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { home: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.home
    }

    /// The registry mapping content hash → session directory.
    pub fn index_db(&self) -> PathBuf {
        self.home.join("index.db")
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.home.join("sessions")
    }

    pub fn paths_for(&self, id: &SessionId) -> SessionPaths {
        SessionPaths {
            root: self.sessions_dir().join(id.as_str()),
        }
    }

    /// Existing session directories, newest first (the stamp prefix sorts chronologically).
    pub fn list(&self) -> Result<Vec<SessionId>> {
        let dir = self.sessions_dir();
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Ok(Vec::new()); // an absent store is an empty store, not an error
        };
        let mut ids: Vec<SessionId> = entries
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|e| SessionId::from_dir_name(&e.file_name().to_string_lossy()))
            .collect();
        ids.sort_by(|a, b| b.0.cmp(&a.0));
        Ok(ids)
    }

    /// Find the existing session for a binary hash, so reopening reuses its directory.
    pub fn find_by_hash(&self, hash_hex: &str) -> Result<Option<SessionId>> {
        let prefix: String = hash_hex.chars().take(8).collect();
        Ok(self
            .list()?
            .into_iter()
            .find(|id| id.hash_prefix() == Some(prefix.as_str())))
    }

    /// Where the list of recently opened binaries lives.
    pub fn recent_file(&self) -> PathBuf {
        self.home.join("recent")
    }

    /// The binaries opened most recently, newest first.
    ///
    /// Paths that no longer exist are dropped on the way out rather than offered: a menu
    /// entry that cannot be opened is worse than a shorter menu.
    pub fn recent(&self, limit: usize) -> Vec<PathBuf> {
        let Ok(text) = std::fs::read_to_string(self.recent_file()) else {
            return Vec::new();
        };
        let mut seen = std::collections::HashSet::new();
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .filter(|p| seen.insert(p.clone()))
            .take(limit)
            .collect()
    }

    /// Put `path` at the top of the recent list.
    ///
    /// One path per line, newest first, deduplicated. A plain text file because that is
    /// what it is: the user can read it, edit it, or delete it, and nothing here needs a
    /// schema.
    pub fn remember_recent(&self, path: &Path, keep: usize) -> Result<()> {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let mut paths = vec![canonical.clone()];
        paths.extend(self.recent(keep).into_iter().filter(|p| *p != canonical));
        paths.truncate(keep);
        let body = paths.iter().fold(String::new(), |mut acc, p| {
            use std::fmt::Write as _;
            let _ = writeln!(acc, "{}", p.display());
            acc
        });
        std::fs::create_dir_all(&self.home)
            .and_then(|()| std::fs::write(self.recent_file(), body))
            .map_err(|e| {
                RedbgError::from(e)
                    .with_path(self.recent_file())
                    .with_hint("the recent list could not be written")
            })
    }

    pub fn ensure_created(&self) -> Result<()> {
        std::fs::create_dir_all(self.sessions_dir()).map_err(|e| {
            RedbgError::from(e)
                .with_path(self.sessions_dir())
                .with_hint("set REDBG_HOME to a writable directory")
        })
    }
}

/// The files that make up one session (PLAN.md §7.1).
#[derive(Clone, Debug)]
pub struct SessionPaths {
    root: PathBuf,
}

impl SessionPaths {
    /// Wrap a directory that is already a session, for asking about one redbg has open.
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    /// Tier 3: user data and cold caches.
    pub fn session_db(&self) -> PathBuf {
        self.root.join("session.db")
    }
    /// Tier 2: the zero-copy analysis snapshot.
    pub fn index_dir(&self) -> PathBuf {
        self.root.join("index")
    }
    pub fn ghidra_dir(&self) -> PathBuf {
        self.root.join("ghidra")
    }
    /// Carved artifacts. Extraction must stay inside this directory (Law 7).
    pub fn extracted_dir(&self) -> PathBuf {
        self.root.join("extracted")
    }
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// Bytes this session occupies on disk.
    ///
    /// Walked rather than tracked: the decompiler's project directory, the extracted files
    /// and the caches all grow behind redbg's back, and a number that only counted what
    /// redbg wrote itself would be wrong in the direction that matters.
    ///
    /// Unreadable entries are skipped rather than failing the whole sum — a size in the
    /// header is worth having approximately.
    pub fn size_on_disk(&self) -> u64 {
        fn walk(dir: &Path, budget: &mut u32) -> u64 {
            if *budget == 0 {
                return 0;
            }
            let Ok(entries) = std::fs::read_dir(dir) else {
                return 0;
            };
            let mut total = 0u64;
            for entry in entries.flatten() {
                *budget = budget.saturating_sub(1);
                if *budget == 0 {
                    break;
                }
                let Ok(meta) = entry.metadata() else { continue };
                if meta.is_dir() {
                    total = total.saturating_add(walk(&entry.path(), budget));
                } else {
                    total = total.saturating_add(meta.len());
                }
            }
            total
        }
        // A bound, because this is called from a render path and a session that has
        // extracted a filesystem image can hold a great many files.
        let mut budget = 50_000u32;
        walk(self.root(), &mut budget)
    }

    pub fn ensure_created(&self) -> Result<()> {
        for dir in [self.root.clone(), self.index_dir(), self.logs_dir()] {
            std::fs::create_dir_all(&dir).map_err(|e| RedbgError::from(e).with_path(dir))?;
        }
        Ok(())
    }

    /// Is `path` inside this session? The guard for every extraction and cache write.
    ///
    /// Both sides are resolved through [`resolve`] before comparison. Comparing a
    /// canonical base against a non-canonical target is the classic way this check fails
    /// open — on macOS `/tmp` is a symlink to `/private/tmp`, so a naive implementation
    /// rejects paths that are genuinely inside the session and would tempt the next reader
    /// to loosen it.
    pub fn contains(&self, path: &Path) -> bool {
        if path.components().any(|c| c.as_os_str() == "..") {
            return false;
        }
        resolve(path).starts_with(resolve(&self.root))
    }
}

/// Canonicalise as much of `path` as exists, keeping the rest lexically.
///
/// `Path::canonicalize` fails outright on a path that does not exist yet, which is the
/// normal case when checking where a file is *about* to be written.
fn resolve(path: &Path) -> PathBuf {
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(canonical) = cur.canonicalize() {
            let mut out = canonical;
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return out;
        }
        let Some(name) = cur.file_name().map(std::ffi::OsStr::to_os_string) else {
            return path.to_path_buf();
        };
        suffix.push(name);
        if !cur.pop() {
            return path.to_path_buf();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn names_are_sanitised() {
        assert_eq!(sanitize("libfoo.so.1"), "libfoo.so.1");
        // Separators become underscores and the leading dots are stripped, so the
        // result can never be a relative traversal.
        assert_eq!(sanitize("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(sanitize("a b\tc"), "a_b_c");
        assert_eq!(sanitize("...."), "unnamed");
        assert_eq!(sanitize(""), "unnamed");
        assert_eq!(sanitize(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn session_id_shape() {
        let id = SessionId::new("20260912T082100Z", "target.bin", "9f2a1c4e5d6b7a8c");
        assert_eq!(id.as_str(), "20260912T082100Z_target.bin_9f2a1c4e");
        assert_eq!(id.hash_prefix(), Some("9f2a1c4e"));
    }

    #[test]
    fn traversal_never_becomes_a_session_id() {
        assert!(SessionId::from_dir_name("..").is_none());
        assert!(SessionId::from_dir_name("../evil").is_none());
        assert!(SessionId::from_dir_name("evil/../..").is_none());
        assert!(SessionId::from_dir_name("").is_none());
        // Real ids start with the datestamp.
        assert!(SessionId::from_dir_name("20260912T082100Z_ls_9f2a1c4e").is_some());
        assert!(SessionId::from_dir_name("not-a-session").is_none());
    }

    #[test]
    fn store_lists_newest_first_and_finds_by_hash() {
        let tmp = std::env::temp_dir().join(format!("redbg-test-{}", std::process::id()));
        let store = Store::with_root(&tmp);
        store.ensure_created().unwrap_or_default();
        for id in ["20240101T000000Z_a_11111111", "20260101T000000Z_b_22222222"] {
            std::fs::create_dir_all(store.sessions_dir().join(id)).unwrap_or_default();
        }
        let listed = store.list().unwrap_or_default();
        assert_eq!(
            listed.first().map(SessionId::as_str),
            Some("20260101T000000Z_b_22222222")
        );
        let found = store.find_by_hash("22222222ffff").unwrap_or_default();
        assert!(found.is_some());
        assert!(store.find_by_hash("deadbeef").unwrap_or_default().is_none());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn absent_store_lists_empty_rather_than_failing() {
        let store = Store::with_root("/nonexistent/redbg/store");
        assert!(store.list().unwrap_or_default().is_empty());
    }

    #[test]
    fn containment_rejects_traversal() {
        let tmp = std::env::temp_dir().join(format!("redbg-contain-{}", std::process::id()));
        let paths = SessionPaths { root: tmp.clone() };
        let _ = paths.ensure_created();
        // Not yet created, and reached through a symlinked temp dir on macOS.
        assert!(paths.contains(&tmp.join("extracted/file")));
        assert!(paths.contains(&tmp.join("extracted/deep/nested/artifact.bin")));
        assert!(!paths.contains(&tmp.join("../escape")));
        assert!(!paths.contains(&tmp.join("extracted/../../escape")));
        assert!(!paths.contains(Path::new("/etc/passwd")));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
