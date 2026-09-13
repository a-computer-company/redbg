//! Translating between virtual addresses and file offsets (PLAN.md §3 Law 4).
//!
//! This is where the two address spaces meet, and it is deliberately the only place they
//! do. Sections claim virtual ranges, and separately claim file ranges; the two are related
//! but not equal — `.bss` occupies address space with no file bytes at all, alignment
//! padding leaves gaps in one and not the other, and a packed binary can map the same file
//! bytes at several addresses.

use redbg_model::{AddrRange, FileOffset, Perms, Region, Va};

/// One contiguous mapping: a virtual range backed by a file range.
#[derive(Clone, Debug)]
pub struct MapEntry {
    pub va: Va,
    /// Size in memory. May exceed `file_size` — the excess reads as zeroes.
    pub size: u64,
    pub file_off: FileOffset,
    /// Bytes actually present in the file.
    pub file_size: u64,
    pub perms: Perms,
    pub name: String,
}

impl MapEntry {
    pub const fn range(&self) -> AddrRange {
        AddrRange::new(self.va, self.size)
    }

    /// File offset for `va`, or `None` if `va` is outside this entry or falls in the
    /// zero-filled tail that has no file bytes behind it.
    pub const fn file_offset_of(&self, va: Va) -> Option<FileOffset> {
        let Some(delta) = self.range().offset_of(va) else {
            return None;
        };
        if delta >= self.file_size {
            return None;
        }
        Some(FileOffset(self.file_off.raw().saturating_add(delta)))
    }
}

/// The image's virtual address space.
#[derive(Debug, Default)]
pub struct AddressMap {
    entries: Vec<MapEntry>,
    regions: Vec<Region>,
}

impl AddressMap {
    /// Build from mapping entries.
    ///
    /// Entries are sorted and de-overlapped: malformed and packed binaries routinely
    /// declare overlapping segments, and every lookup here assumes a sorted,
    /// non-overlapping list. Resolving it once at construction is what lets `region_at` be
    /// a binary search on the hot path instead of a linear scan with tie-breaking.
    ///
    /// On conflict the earlier entry wins, matching how a loader maps in order, and the
    /// loser is truncated rather than dropped so its non-overlapping tail stays reachable.
    pub fn new(mut entries: Vec<MapEntry>) -> Self {
        entries.retain(|e| e.size > 0);
        entries.sort_by_key(|e| (e.va.raw(), e.size));

        let mut resolved: Vec<MapEntry> = Vec::with_capacity(entries.len());
        for mut entry in entries {
            if let Some(prev) = resolved.last() {
                let prev_end = prev.range().end().raw();
                if entry.va.raw() < prev_end {
                    let overlap = prev_end - entry.va.raw();
                    if overlap >= entry.size {
                        continue; // wholly covered by an earlier mapping
                    }
                    entry.va = Va(prev_end);
                    entry.size -= overlap;
                    entry.file_off = FileOffset(entry.file_off.raw().saturating_add(overlap));
                    entry.file_size = entry.file_size.saturating_sub(overlap);
                }
            }
            resolved.push(entry);
        }

        let regions = resolved
            .iter()
            .map(|e| Region {
                range: e.range(),
                perms: e.perms,
                name: e.name.clone(),
                has_bytes: e.file_size > 0,
            })
            .collect();

        Self {
            entries: resolved,
            regions,
        }
    }

    pub fn entries(&self) -> &[MapEntry] {
        &self.entries
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry containing `va`.
    pub fn entry_at(&self, va: Va) -> Option<&MapEntry> {
        let idx = self.entries.partition_point(|e| e.va.raw() <= va.raw());
        self.entries
            .get(idx.checked_sub(1)?)
            .filter(|e| e.range().contains(va))
    }

    /// Virtual address to file offset. `None` for unmapped addresses and for the
    /// zero-filled tail of a section like `.bss`.
    pub fn va_to_file(&self, va: Va) -> Option<FileOffset> {
        self.entry_at(va)?.file_offset_of(va)
    }

    /// File offset to virtual address.
    ///
    /// Ambiguous by nature: one file offset can be mapped at several addresses, and offsets
    /// in headers or debug sections are mapped nowhere. Returns the first match in address
    /// order, which is what a user following a file offset expects.
    pub fn file_to_va(&self, off: FileOffset) -> Option<Va> {
        self.entries.iter().find_map(|e| {
            let start = e.file_off.raw();
            let end = start.saturating_add(e.file_size);
            (off.raw() >= start && off.raw() < end)
                .then(|| Va(e.va.raw().saturating_add(off.raw() - start)))
        })
    }

    /// Lowest mapped address.
    pub fn min_va(&self) -> Option<Va> {
        self.entries.first().map(|e| e.va)
    }

    /// One past the highest mapped address.
    pub fn max_va(&self) -> Option<Va> {
        self.entries.iter().map(|e| e.range().end()).max()
    }

    /// The first executable address at or after `va` — used when an entry point is missing
    /// or nonsensical and the listing needs somewhere honest to start.
    pub fn first_executable(&self) -> Option<Va> {
        self.entries.iter().find(|e| e.perms.execute).map(|e| e.va)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn entry(va: u64, size: u64, file_off: u64, file_size: u64, name: &str) -> MapEntry {
        MapEntry {
            va: Va(va),
            size,
            file_off: FileOffset(file_off),
            file_size,
            perms: Perms::RX,
            name: name.into(),
        }
    }

    #[test]
    fn translates_both_directions() {
        let m = AddressMap::new(vec![entry(0x1000, 0x100, 0x400, 0x100, "text")]);
        assert_eq!(m.va_to_file(Va(0x1000)), Some(FileOffset(0x400)));
        assert_eq!(m.va_to_file(Va(0x1080)), Some(FileOffset(0x480)));
        assert_eq!(m.file_to_va(FileOffset(0x480)), Some(Va(0x1080)));
        // Outside the mapping in either space.
        assert_eq!(m.va_to_file(Va(0x1100)), None);
        assert_eq!(m.file_to_va(FileOffset(0x200)), None);
    }

    #[test]
    fn zero_filled_tail_has_no_file_offset() {
        // A .bss-style section: 0x1000 bytes of address space, 0x10 bytes in the file.
        let m = AddressMap::new(vec![entry(0x2000, 0x1000, 0x800, 0x10, "bss")]);
        assert_eq!(m.va_to_file(Va(0x2000)), Some(FileOffset(0x800)));
        assert_eq!(m.va_to_file(Va(0x200f)), Some(FileOffset(0x80f)));
        // Past the file-backed part: mapped, but backed by nothing.
        assert_eq!(m.va_to_file(Va(0x2010)), None);
        assert!(
            m.entry_at(Va(0x2010)).is_some(),
            "still mapped, just not file-backed"
        );
    }

    #[test]
    fn overlapping_entries_are_resolved_earlier_wins() {
        // Packed and malformed binaries declare these routinely.
        let m = AddressMap::new(vec![
            entry(0x1000, 0x200, 0x0, 0x200, "first"),
            entry(0x1100, 0x200, 0x400, 0x200, "second"),
        ]);
        assert_eq!(m.entries().len(), 2);
        // The contested range 0x1100..0x1200 belongs to the earlier mapping.
        assert_eq!(
            m.entry_at(Va(0x1050)).map(|e| e.name.as_str()),
            Some("first")
        );
        assert_eq!(
            m.entry_at(Va(0x1150)).map(|e| e.name.as_str()),
            Some("first")
        );
        // The later entry keeps its uncontested tail.
        assert_eq!(
            m.entry_at(Va(0x1250)).map(|e| e.name.as_str()),
            Some("second")
        );
        // The truncated entry's file offset is shifted to match its new start, or the
        // second half of the overlap would resolve to the wrong bytes.
        let second = m.entry_at(Va(0x1200)).unwrap();
        assert_eq!(second.va, Va(0x1200));
        assert_eq!(second.file_offset_of(Va(0x1200)), Some(FileOffset(0x500)));
    }

    #[test]
    fn wholly_covered_entries_are_dropped() {
        let m = AddressMap::new(vec![
            entry(0x1000, 0x1000, 0x0, 0x1000, "outer"),
            entry(0x1100, 0x100, 0x900, 0x100, "inner"),
        ]);
        assert_eq!(m.entries().len(), 1);
        assert_eq!(
            m.entry_at(Va(0x1100)).map(|e| e.name.as_str()),
            Some("outer")
        );
    }

    #[test]
    fn empty_entries_are_discarded() {
        let m = AddressMap::new(vec![entry(0x1000, 0, 0, 0, "empty")]);
        assert!(m.is_empty());
        assert_eq!(m.va_to_file(Va(0x1000)), None);
        assert_eq!(m.min_va(), None);
    }

    #[test]
    fn bounds_and_first_executable() {
        let mut data = entry(0x1000, 0x100, 0, 0x100, "data");
        data.perms = Perms::RW;
        let m = AddressMap::new(vec![data, entry(0x3000, 0x100, 0x100, 0x100, "text")]);
        assert_eq!(m.min_va(), Some(Va(0x1000)));
        assert_eq!(m.max_va(), Some(Va(0x3100)));
        assert_eq!(m.first_executable(), Some(Va(0x3000)));
    }

    #[test]
    fn lookup_in_a_gap_returns_nothing() {
        let m = AddressMap::new(vec![
            entry(0x1000, 0x100, 0, 0x100, "a"),
            entry(0x9000, 0x100, 0x100, 0x100, "b"),
        ]);
        assert!(m.entry_at(Va(0x5000)).is_none());
        assert!(m.entry_at(Va(0x0)).is_none());
        assert!(m.entry_at(Va(u64::MAX)).is_none());
    }
}
