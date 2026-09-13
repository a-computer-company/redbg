//! Reading bytes from whatever is backing the current view (PLAN.md §3 Law 5).
//!
//! Every view in redbg — the listing, the hex pane, the string scanner, the entropy map —
//! reads through [`MemorySource`]. Today the only implementation is a memory-mapped file.
//! When Phase 9 adds a live process, it implements the same trait and every one of those
//! views works against a running target without being rewritten.

use crate::addr::{AddrRange, Va};
use crate::error::Result;
use crate::image::Perms;
use std::borrow::Cow;

/// A contiguous run of address space with uniform permissions.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Region {
    pub range: AddrRange,
    pub perms: Perms,
    pub name: String,
    /// False for address space that exists but has no bytes behind it (`.bss` before the
    /// process starts, or an unmapped gap). Reads return zeroes rather than failing, which
    /// matches what a debugger would see.
    pub has_bytes: bool,
}

impl Region {
    pub const fn contains(&self, va: Va) -> bool {
        self.range.contains(va)
    }
}

/// Somewhere bytes can be read from by virtual address.
///
/// Implementations must be cheap to call: the listing reads through this on every frame.
pub trait MemorySource: Send + Sync {
    /// Every readable region, sorted by address and non-overlapping.
    fn regions(&self) -> &[Region];

    /// Read into `buf`, returning how many bytes were filled.
    ///
    /// A short read is normal at the end of a region, and is not an error. Reading from an
    /// address in no region at all *is* an error — silently returning zeroes there would
    /// turn a navigation bug into plausible-looking disassembly of nothing.
    fn read(&self, va: Va, buf: &mut [u8]) -> Result<usize>;

    /// Borrow `len` bytes without copying where the backing allows it.
    ///
    /// A memory-mapped file returns a borrowed slice; a live process has to copy. The
    /// listing path depends on the borrow being free for static images.
    fn read_slice(&self, va: Va, len: usize) -> Result<Cow<'_, [u8]>>;

    /// Is this a running process, whose contents can change between reads?
    fn is_live(&self) -> bool {
        false
    }

    /// The region containing `va`, if any.
    fn region_at(&self, va: Va) -> Option<&Region> {
        let regions = self.regions();
        let idx = regions.partition_point(|r| r.range.start.raw() <= va.raw());
        regions.get(idx.checked_sub(1)?).filter(|r| r.contains(va))
    }

    /// Is this address inside something mapped?
    fn is_mapped(&self, va: Va) -> bool {
        self.region_at(va).is_some()
    }

    /// Is this address inside something executable? The listing uses this to decide whether
    /// to render code or data by default.
    fn is_executable(&self, va: Va) -> bool {
        self.region_at(va).is_some_and(|r| r.perms.execute)
    }

    /// How many readable bytes remain from `va` to the end of its region. Callers cap their
    /// reads with this so a decode never runs off the end of a mapping into the next one.
    fn readable_from(&self, va: Va) -> u64 {
        self.region_at(va)
            .and_then(|r| va.distance_to(r.range.end()))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::error::{ErrorCode, RedbgError};

    struct Fake {
        regions: Vec<Region>,
        bytes: Vec<u8>,
    }

    impl Fake {
        fn new() -> Self {
            // Two regions with a deliberate gap between 0x2000 and 0x3000.
            let regions = vec![
                Region {
                    range: AddrRange::new(Va(0x1000), 0x1000),
                    perms: Perms::RX,
                    name: "text".into(),
                    has_bytes: true,
                },
                Region {
                    range: AddrRange::new(Va(0x3000), 0x1000),
                    perms: Perms::RW,
                    name: "data".into(),
                    has_bytes: true,
                },
            ];
            Self {
                regions,
                bytes: (0..=255u8).cycle().take(0x2000).collect(),
            }
        }

        fn offset_of(&self, va: Va) -> Option<usize> {
            let r = self.region_at(va)?;
            let within = r.range.offset_of(va)?;
            let base = if r.name == "text" { 0 } else { 0x1000 };
            usize::try_from(base + within).ok()
        }
    }

    impl MemorySource for Fake {
        fn regions(&self) -> &[Region] {
            &self.regions
        }
        fn read(&self, va: Va, buf: &mut [u8]) -> Result<usize> {
            let slice = self.read_slice(va, buf.len())?;
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            Ok(n)
        }
        fn read_slice(&self, va: Va, len: usize) -> Result<Cow<'_, [u8]>> {
            let off = self.offset_of(va).ok_or_else(|| {
                RedbgError::new(ErrorCode::NotFound, format!("address {va} is not mapped"))
            })?;
            let avail = usize::try_from(self.readable_from(va)).unwrap_or(0);
            let end = (off + len.min(avail)).min(self.bytes.len());
            Ok(Cow::Borrowed(&self.bytes[off..end]))
        }
    }

    #[test]
    fn region_lookup_finds_the_containing_region() {
        let m = Fake::new();
        assert_eq!(
            m.region_at(Va(0x1000)).map(|r| r.name.as_str()),
            Some("text")
        );
        assert_eq!(
            m.region_at(Va(0x1fff)).map(|r| r.name.as_str()),
            Some("text")
        );
        assert_eq!(
            m.region_at(Va(0x3500)).map(|r| r.name.as_str()),
            Some("data")
        );
    }

    #[test]
    fn addresses_in_the_gap_are_not_mapped() {
        let m = Fake::new();
        assert!(!m.is_mapped(Va(0x2000)));
        assert!(!m.is_mapped(Va(0x2fff)));
        assert!(!m.is_mapped(Va(0x500)));
        assert!(!m.is_mapped(Va(0x9999)));
    }

    #[test]
    fn unmapped_reads_fail_rather_than_returning_zeroes() {
        // Plausible-looking disassembly of nothing is worse than an error: it sends the
        // user chasing instructions that do not exist.
        let m = Fake::new();
        let mut buf = [0u8; 4];
        assert!(m.read(Va(0x2000), &mut buf).is_err());
    }

    #[test]
    fn reads_are_clamped_to_the_end_of_their_region() {
        let m = Fake::new();
        assert_eq!(m.readable_from(Va(0x1ff0)), 0x10);
        let slice = m.read_slice(Va(0x1ff0), 0x100).unwrap();
        assert_eq!(
            slice.len(),
            0x10,
            "must not run past the region into the gap"
        );
    }

    #[test]
    fn executability_follows_region_permissions() {
        let m = Fake::new();
        assert!(m.is_executable(Va(0x1100)));
        assert!(!m.is_executable(Va(0x3100)));
        assert!(!m.is_executable(Va(0x2100)));
    }

    #[test]
    fn static_images_are_not_live() {
        assert!(!Fake::new().is_live());
    }
}
