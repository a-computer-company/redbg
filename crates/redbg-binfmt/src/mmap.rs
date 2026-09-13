//! Memory-mapping the input file.
//!
//! The workspace denies `unsafe_code`; this module is the single exception, allowed at
//! module scope rather than crate scope so the exemption cannot quietly spread. The one
//! `unsafe` call is `Mmap::map`, and its safety argument is on [`MappedFile::open`].
//!
//! redbg never reads a binary into a `Vec`. A 200 MB firmware image would cost 200 MB of
//! resident memory and a second of IO before the first frame; mapped, it costs a few
//! microseconds and the kernel pages in only what is actually looked at (PLAN.md §8).

#![allow(unsafe_code)]

use redbg_model::{ErrorCode, RedbgError, Result};
use std::path::{Path, PathBuf};

/// A read-only memory map of a file.
#[derive(Debug)]
pub struct MappedFile {
    path: PathBuf,
    map: memmap2::Mmap,
}

impl MappedFile {
    /// Map `path` read-only.
    ///
    /// # Safety argument
    ///
    /// `Mmap::map` is unsafe because the mapping's contents are undefined behaviour to read
    /// if another process truncates or writes the file underneath us. redbg accepts this,
    /// as every tool of this kind must, with two mitigations: the mapping is read-only, so
    /// we can never be the one mutating it; and reverse engineering targets are static
    /// artifacts on disk, not files under active modification. The realistic failure is a
    /// `SIGBUS` if the file is truncated mid-session, which is a crash rather than a
    /// silent misread — loud, and the panic hook still restores the terminal.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = std::fs::File::open(path).map_err(|e| RedbgError::from(e).with_path(path))?;
        let meta = file
            .metadata()
            .map_err(|e| RedbgError::from(e).with_path(path))?;

        if meta.is_dir() {
            return Err(
                RedbgError::new(ErrorCode::InvalidArgument, "that is a directory").with_path(path),
            );
        }
        if meta.len() == 0 {
            return Err(RedbgError::new(ErrorCode::BadFormat, "file is empty")
                .with_path(path)
                .with_hint("there is nothing to analyse in a zero-byte file"));
        }

        // SAFETY: see the safety argument on this function.
        let map = unsafe { memmap2::Mmap::map(&file) }
            .map_err(|e| RedbgError::from(e).with_path(path))?;

        Ok(Self {
            path: path.to_path_buf(),
            map,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> u64 {
        self.map.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.map
    }

    /// Borrow `len` bytes at `offset`, clamped to the end of the file.
    ///
    /// Returns `None` only when the offset itself is past the end. Every caller is handling
    /// attacker-controlled offsets, so this never panics and never over-reads (Law 7).
    pub fn slice(&self, offset: u64, len: u64) -> Option<&[u8]> {
        let start = usize::try_from(offset).ok()?;
        let bytes = self.bytes();
        if start > bytes.len() {
            return None;
        }
        let want = usize::try_from(len).unwrap_or(usize::MAX);
        let end = start.saturating_add(want).min(bytes.len());
        bytes.get(start..end)
    }

    /// Does `[offset, offset+len)` lie entirely within the file?
    ///
    /// Header fields routinely claim sizes far beyond the actual file; this is the check
    /// that stops such a claim becoming a huge allocation or an out-of-bounds read.
    pub fn contains_range(&self, offset: u64, len: u64) -> bool {
        offset.checked_add(len).is_some_and(|end| end <= self.len())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn maps_a_real_binary() {
        let m = MappedFile::open(fixture("macho-arm64")).unwrap();
        assert!(m.len() > 0x1000);
        assert_eq!(m.bytes().len() as u64, m.len());
    }

    #[test]
    fn rejects_empty_and_missing_files() {
        assert!(MappedFile::open(fixture("hostile/empty")).is_err());
        assert!(MappedFile::open(fixture("does-not-exist")).is_err());
        assert!(MappedFile::open(fixture("")).is_err()); // the directory itself
    }

    #[test]
    fn slices_are_clamped_never_panicking() {
        let m = MappedFile::open(fixture("macho-arm64")).unwrap();
        let len = m.len();
        assert_eq!(m.slice(0, 4).map(<[u8]>::len), Some(4));
        // Past the end entirely.
        assert!(m.slice(len + 1, 4).is_none());
        // Straddling the end: clamp, do not fail and do not over-read.
        let tail = m.slice(len - 2, 100).unwrap();
        assert_eq!(tail.len(), 2);
        // Absurd length, of the kind a malformed header supplies.
        let all = m.slice(0, u64::MAX).unwrap();
        assert_eq!(all.len() as u64, len);
    }

    #[test]
    fn range_validation_rejects_overflowing_claims() {
        let m = MappedFile::open(fixture("macho-arm64")).unwrap();
        assert!(m.contains_range(0, 16));
        assert!(!m.contains_range(0, m.len() + 1));
        // A length that overflows when added to the offset must not wrap to "valid".
        assert!(!m.contains_range(u64::MAX - 4, 16));
    }
}
