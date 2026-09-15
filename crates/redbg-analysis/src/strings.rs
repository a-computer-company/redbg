//! Extracted strings.
//!
//! Strings are where triage usually starts: the error messages, format strings, file paths
//! and URLs a binary contains say more about what it does than any amount of disassembly.
//!
//! Stored as a **record table plus one contiguous byte arena** (PLAN.md §7.3.2). A large
//! binary yields hundreds of thousands of strings, and a `Vec<String>` would mean that many
//! separate allocations — slow to build, slow to scan, and badly fragmented. One arena is
//! a single allocation that searches at memory bandwidth.

use crate::progress::{Monitor, Tier};
use redbg_model::{AddrRange, Endian, MemorySource, Va};
use std::collections::BTreeMap;

/// How a string was encoded in the file.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Ascii,
    Utf16Le,
}

impl Encoding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf-16le",
        }
    }
}

/// One extracted string. The text itself lives in the table's arena.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StringRec {
    pub va: Va,
    pub encoding: Encoding,
    /// Offset into the arena.
    offset: u32,
    /// Length in the arena, in bytes.
    len: u32,
}

impl StringRec {
    /// Where this record's text sits in the arena: `(offset, length)`.
    pub const fn arena_span(&self) -> (u32, u32) {
        (self.offset, self.len)
    }

    /// Rebuild a record from a snapshot. Validated by [`StringTable::from_raw`], which is
    /// the only thing that should call this.
    pub const fn from_raw(va: Va, encoding: Encoding, offset: u32, len: u32) -> Self {
        Self {
            va,
            encoding,
            offset,
            len,
        }
    }
}

/// Every string found, plus the arena holding their bytes.
#[derive(Clone, Debug, Default)]
pub struct StringTable {
    records: Vec<StringRec>,
    arena: String,
}

impl StringTable {
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> &[StringRec] {
        &self.records
    }

    /// The text of a record. Borrowed from the arena — no allocation.
    pub fn text(&self, rec: &StringRec) -> &str {
        let start = usize::try_from(rec.offset).unwrap_or(0);
        let end = start.saturating_add(usize::try_from(rec.len).unwrap_or(0));
        self.arena.get(start..end).unwrap_or("")
    }

    /// Record and text together, for iteration.
    pub fn iter(&self) -> impl Iterator<Item = (&StringRec, &str)> {
        self.records.iter().map(|r| (r, self.text(r)))
    }

    /// The record at exactly `va`, if there is one. This is what turns a data reference in
    /// the listing into an inline preview of the string being pointed at.
    pub fn at(&self, va: Va) -> Option<(&StringRec, &str)> {
        let i = self
            .records
            .binary_search_by_key(&va.raw(), |r| r.va.raw())
            .ok()?;
        let rec = self.records.get(i)?;
        Some((rec, self.text(rec)))
    }

    /// Total arena size, for reporting.
    pub fn bytes(&self) -> usize {
        self.arena.len()
    }

    /// The arena verbatim, for the on-disk snapshot (PLAN.md §7.3.3).
    pub fn arena(&self) -> &str {
        &self.arena
    }

    /// Fold length-delimited strings in, dropping the runs they replace.
    ///
    /// A glued run that turns out to contain two or more real strings is an artefact of
    /// scanning for NUL terminators in data that has none; leaving it alongside the strings
    /// it was hiding would be worse than either on its own.
    pub fn merge(&mut self, extra: Vec<(Va, String)>) {
        if extra.is_empty() {
            return;
        }
        let starts: Vec<u64> = extra.iter().map(|(va, _)| va.raw()).collect();
        let superseded = |rec: &StringRec| {
            let start = rec.va.raw();
            let end = start.saturating_add(u64::from(rec.len));
            let first = starts.partition_point(|s| *s < start);
            starts
                .get(first..)
                .is_some_and(|rest| rest.iter().take_while(|s| **s < end).count() >= 2)
        };

        let mut merged: Vec<(Va, Encoding, String)> = self
            .records
            .iter()
            .filter(|r| !superseded(r))
            .map(|r| (r.va, r.encoding, self.text(r).to_string()))
            .collect();
        merged.extend(extra.into_iter().map(|(va, t)| (va, Encoding::Ascii, t)));
        // A delimited result is the more precise answer, so it wins an address the glued
        // scan also claimed.
        merged.sort_by(|a, b| a.0.raw().cmp(&b.0.raw()).then(b.2.len().cmp(&a.2.len())));
        merged.dedup_by_key(|(va, _, _)| va.raw());

        let mut records = Vec::with_capacity(merged.len());
        let mut arena = String::with_capacity(self.arena.len());
        for (va, encoding, text) in merged {
            push(&mut records, &mut arena, va, encoding, &text);
        }
        self.records = records;
        self.arena = arena;
    }

    /// Rebuild from stored records and arena, or `None` when a record does not address a
    /// valid slice of the arena or the records are not in address order — both of which
    /// [`StringTable::at`]'s binary search and [`StringTable::text`] rely on.
    pub fn from_raw(records: Vec<StringRec>, arena: String) -> Option<Self> {
        if !records.is_sorted_by(|a, b| a.va.raw() <= b.va.raw()) {
            return None;
        }
        for rec in &records {
            let start = usize::try_from(rec.offset).ok()?;
            let end = start.checked_add(usize::try_from(rec.len).ok()?)?;
            arena.get(start..end)?;
        }
        Some(Self { records, arena })
    }
}

/// Scan `ranges` for printable runs of at least `min_len` characters.
pub fn scan(
    memory: &dyn MemorySource,
    ranges: &[AddrRange],
    min_len: usize,
    max_strings: usize,
) -> StringTable {
    scan_watched(memory, ranges, min_len, max_strings, &Monitor::new()).unwrap_or_default()
}

/// String extraction that reports progress and can be stopped. `None` when cancelled.
pub fn scan_watched(
    memory: &dyn MemorySource,
    ranges: &[AddrRange],
    min_len: usize,
    max_strings: usize,
    monitor: &Monitor,
) -> Option<StringTable> {
    let min_len = min_len.max(1);
    let mut records = Vec::new();
    let mut arena = String::new();
    monitor.begin(Tier::Strings, ranges.iter().map(|r| r.len).sum());

    for range in ranges {
        if monitor.is_cancelled() {
            return None;
        }
        monitor.advance(Tier::Strings, range.len);
        if records.len() >= max_strings {
            break;
        }
        let len = usize::try_from(range.len).unwrap_or(0);
        let Ok(bytes) = memory.read_slice(range.start, len) else {
            continue;
        };
        scan_ascii(
            &bytes,
            range.start,
            min_len,
            max_strings,
            &mut records,
            &mut arena,
        );
        scan_utf16le(
            &bytes,
            range.start,
            min_len,
            max_strings,
            &mut records,
            &mut arena,
        );
    }

    records.sort_by_key(|r| r.va.raw());
    records.dedup_by_key(|r| r.va.raw());
    monitor.finish(Tier::Strings);
    Some(StringTable { records, arena })
}

fn push(records: &mut Vec<StringRec>, arena: &mut String, va: Va, encoding: Encoding, text: &str) {
    let offset = u32::try_from(arena.len()).unwrap_or(u32::MAX);
    let len = u32::try_from(text.len()).unwrap_or(u32::MAX);
    arena.push_str(text);
    records.push(StringRec {
        va,
        encoding,
        offset,
        len,
    });
}

fn scan_ascii(
    bytes: &[u8],
    base: Va,
    min_len: usize,
    max_strings: usize,
    records: &mut Vec<StringRec>,
    arena: &mut String,
) {
    let mut run_start = 0usize;
    let mut run = String::new();
    for (i, &b) in bytes.iter().enumerate() {
        if is_printable(b) {
            if run.is_empty() {
                run_start = i;
            }
            run.push(b as char);
            continue;
        }
        // A run counts only when terminated by a NUL, which is what distinguishes a real
        // C string from a coincidental stretch of printable bytes inside code or data.
        if run.len() >= min_len && b == 0 {
            push(
                records,
                arena,
                base.offset(run_start as u64),
                Encoding::Ascii,
                &run,
            );
            if records.len() >= max_strings {
                return;
            }
        }
        run.clear();
    }
    if run.len() >= min_len && records.len() < max_strings {
        push(
            records,
            arena,
            base.offset(run_start as u64),
            Encoding::Ascii,
            &run,
        );
    }
}

/// UTF-16LE runs, which is how Windows binaries hold most of their text.
fn scan_utf16le(
    bytes: &[u8],
    base: Va,
    min_len: usize,
    max_strings: usize,
    records: &mut Vec<StringRec>,
    arena: &mut String,
) {
    let mut run_start = 0usize;
    let mut run = String::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let (lo, hi) = (
            bytes.get(i).copied().unwrap_or(0),
            bytes.get(i + 1).copied().unwrap_or(0),
        );
        if hi == 0 && is_printable(lo) {
            if run.is_empty() {
                run_start = i;
            }
            run.push(lo as char);
        } else {
            if run.len() >= min_len {
                push(
                    records,
                    arena,
                    base.offset(run_start as u64),
                    Encoding::Utf16Le,
                    &run,
                );
                if records.len() >= max_strings {
                    return;
                }
            }
            run.clear();
        }
        i += 2;
    }
    if run.len() >= min_len && records.len() < max_strings {
        push(
            records,
            arena,
            base.offset(run_start as u64),
            Encoding::Utf16Le,
            &run,
        );
    }
}

/// Printable, plus the whitespace that shows up inside real messages.
const fn is_printable(b: u8) -> bool {
    matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r')
}

// --- length-delimited strings ---------------------------------------------------------

/// What a length-delimited scan needs to know about the image.
#[derive(Debug)]
pub struct Delimited<'a> {
    /// The data ranges worth reading, as for [`scan_watched`].
    pub ranges: &'a [AddrRange],
    /// Addresses anything takes the address of, ascending. These are the boundaries: code
    /// that uses a string has to name where it starts, even when nothing records its length.
    pub referenced: &'a [Va],
    pub ptr_size: u8,
    pub endian: Endian,
    pub min_len: usize,
    pub max_strings: usize,
}

/// Longer than any string literal worth recovering this way, and a bound on the damage a
/// misread length can do.
const MAX_DELIMITED: u64 = 1 << 16;

/// Recover strings that have no terminator.
///
/// Go and Rust both represent a string as a pointer and a length, and neither writes a NUL:
/// their literals are concatenated into one unbroken run of text in `.rodata`, which a
/// terminator scan reports as a single multi-kilobyte "string" with everything buried in it.
/// The lengths are recoverable from two places — a slice header stored in data gives one
/// exactly, and where there is no header, the next address the code refers to is where the
/// previous string must end.
#[must_use]
pub fn scan_delimited(memory: &dyn MemorySource, opts: &Delimited<'_>) -> Vec<(Va, String)> {
    let lengths = slice_headers(memory, opts);
    let mut starts: Vec<u64> = lengths.keys().copied().collect();
    starts.extend(
        opts.referenced
            .iter()
            .map(|va| va.raw())
            .filter(|va| in_ranges(opts.ranges, *va)),
    );
    starts.sort_unstable();
    starts.dedup();

    let mut out: Vec<(Va, String)> = Vec::new();
    for range in opts.ranges {
        let len = usize::try_from(range.len).unwrap_or(0);
        let Ok(bytes) = memory.read_slice(range.start, len) else {
            continue;
        };
        let base = range.start.raw();
        let first = starts.partition_point(|s| *s < base);
        let here: Vec<u64> = starts
            .get(first..)
            .unwrap_or_default()
            .iter()
            .copied()
            .take_while(|s| *s < base + range.len)
            .collect();

        for (i, start) in here.iter().enumerate() {
            if out.len() >= opts.max_strings {
                return out;
            }
            // An exact length wins; otherwise the string runs to whatever comes next, which
            // is the following reference or the first byte that is not text.
            let limit = match lengths.get(start) {
                Some(len) => start.saturating_add(*len),
                None => here
                    .get(i + 1)
                    .copied()
                    .unwrap_or(u64::MAX)
                    .min(start.saturating_add(MAX_DELIMITED)),
            };
            let from = usize::try_from(start - base).unwrap_or(0);
            let to = usize::try_from(limit.saturating_sub(base))
                .unwrap_or(0)
                .min(bytes.len());
            let Some(slice) = bytes.get(from..to) else {
                continue;
            };
            let end = slice
                .iter()
                .position(|b| !is_printable(*b))
                .unwrap_or(slice.len());
            let Some(text) = slice.get(..end).and_then(|s| std::str::from_utf8(s).ok()) else {
                continue;
            };
            if text.len() >= opts.min_len {
                out.push((Va::new(*start), text.to_string()));
            }
        }
    }
    out
}

/// Slice headers — `(pointer, length)` pairs — that address text inside the scanned ranges.
///
/// These are the exact answers: a string that appears in a table, a struct field or a
/// constant slice carries its own length, and reading it beats inferring a boundary.
fn slice_headers(memory: &dyn MemorySource, opts: &Delimited<'_>) -> BTreeMap<u64, u64> {
    let stride = u64::from(opts.ptr_size);
    let step = usize::from(opts.ptr_size);
    let mut found = BTreeMap::new();
    for range in opts.ranges {
        let len = usize::try_from(range.len).unwrap_or(0);
        let Ok(bytes) = memory.read_slice(range.start, len) else {
            continue;
        };
        let mut off = 0u64;
        while off + 2 * stride <= range.len && found.len() < opts.max_strings {
            let at = usize::try_from(off).unwrap_or(0);
            off += stride;
            let (Some(ptr), Some(size)) = (
                read_word(&bytes, at, opts.ptr_size, opts.endian),
                read_word(&bytes, at + step, opts.ptr_size, opts.endian),
            ) else {
                continue;
            };
            if !(opts.min_len.try_into().unwrap_or(u64::MAX)..=MAX_DELIMITED).contains(&size)
                || !in_ranges(opts.ranges, ptr)
                || !in_ranges(opts.ranges, ptr.saturating_add(size).saturating_sub(1))
            {
                continue;
            }
            // Confirm by reading it: a coincidental pair of words rarely addresses text.
            let Ok(text) = memory.read_slice(Va::new(ptr), usize::try_from(size).unwrap_or(0))
            else {
                continue;
            };
            if text.iter().all(|b| is_printable(*b)) && std::str::from_utf8(&text).is_ok() {
                found.insert(ptr, size);
            }
        }
    }
    found
}

fn read_word(bytes: &[u8], at: usize, ptr_size: u8, endian: Endian) -> Option<u64> {
    if ptr_size == 4 {
        let a: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        return Some(u64::from(match endian {
            Endian::Little => u32::from_le_bytes(a),
            Endian::Big => u32::from_be_bytes(a),
        }));
    }
    let a: [u8; 8] = bytes.get(at..at + 8)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u64::from_le_bytes(a),
        Endian::Big => u64::from_be_bytes(a),
    })
}

fn in_ranges(ranges: &[AddrRange], va: u64) -> bool {
    ranges
        .iter()
        .any(|r| va >= r.start.raw() && va < r.start.raw().saturating_add(r.len))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use redbg_model::{ErrorCode, Perms, RedbgError, Region, Result};
    use std::borrow::Cow;

    struct Blob {
        base: Va,
        bytes: Vec<u8>,
        regions: Vec<Region>,
    }

    impl Blob {
        fn new(base: Va, bytes: Vec<u8>) -> Self {
            let regions = vec![Region {
                range: AddrRange::new(base, bytes.len() as u64),
                perms: Perms::R,
                name: "data".into(),
                has_bytes: true,
            }];
            Self {
                base,
                bytes,
                regions,
            }
        }
        fn range(&self) -> AddrRange {
            AddrRange::new(self.base, self.bytes.len() as u64)
        }
    }

    impl MemorySource for Blob {
        fn regions(&self) -> &[Region] {
            &self.regions
        }
        fn read(&self, _va: Va, _buf: &mut [u8]) -> Result<usize> {
            Err(RedbgError::new(ErrorCode::NotFound, "unused"))
        }
        fn read_slice(&self, va: Va, len: usize) -> Result<Cow<'_, [u8]>> {
            let off = usize::try_from(va.raw().saturating_sub(self.base.raw())).unwrap_or(0);
            let end = off.saturating_add(len).min(self.bytes.len());
            self.bytes
                .get(off..end)
                .map(Cow::Borrowed)
                .ok_or_else(|| RedbgError::new(ErrorCode::NotFound, "unmapped"))
        }
    }

    fn scan_blob(bytes: &[u8], min_len: usize) -> StringTable {
        let blob = Blob::new(Va(0x1000), bytes.to_vec());
        scan(&blob, &[blob.range()], min_len, 10_000)
    }

    #[test]
    fn finds_nul_terminated_ascii() {
        let mut data = Vec::new();
        data.extend_from_slice(b"hello, world\0");
        data.extend_from_slice(b"/etc/passwd\0");
        let table = scan_blob(&data, 4);

        let found: Vec<&str> = table.iter().map(|(_, t)| t).collect();
        assert!(found.contains(&"hello, world"), "{found:?}");
        assert!(found.contains(&"/etc/passwd"), "{found:?}");
    }

    #[test]
    fn addresses_point_at_the_string() {
        let table = scan_blob(b"\0\0abcdefgh\0", 4);
        let (rec, text) = table.iter().next().unwrap();
        assert_eq!(text, "abcdefgh");
        assert_eq!(rec.va, Va(0x1002), "address is where the text starts");
        assert_eq!(table.at(Va(0x1002)).map(|(_, t)| t), Some("abcdefgh"));
        assert!(
            table.at(Va(0x1003)).is_none(),
            "only the exact start resolves"
        );
    }

    #[test]
    fn short_runs_are_ignored() {
        let table = scan_blob(b"ab\0cdefghij\0", 4);
        let found: Vec<&str> = table.iter().map(|(_, t)| t).collect();
        assert_eq!(found, vec!["cdefghij"], "the two-character run is noise");
    }

    #[test]
    fn unterminated_printable_runs_inside_data_are_not_strings() {
        // A stretch of printable bytes in the middle of binary data, with no terminator,
        // is almost always a coincidence — including it floods the list with garbage.
        let mut data = b"abcdefgh".to_vec();
        data.extend_from_slice(&[0xff, 0xfe, 0xfd]);
        let table = scan_blob(&data, 4);
        assert_eq!(table.len(), 0, "no NUL terminator, so not a string");
    }

    #[test]
    fn finds_utf16le() {
        let mut data = Vec::new();
        for c in "C:\\Windows".chars() {
            data.push(c as u8);
            data.push(0);
        }
        data.extend_from_slice(&[0xff, 0xff]);
        let table = scan_blob(&data, 4);
        let utf16: Vec<&str> = table
            .iter()
            .filter(|(r, _)| r.encoding == Encoding::Utf16Le)
            .map(|(_, t)| t)
            .collect();
        assert_eq!(utf16, vec!["C:\\Windows"]);
    }

    #[test]
    fn text_is_borrowed_from_one_arena() {
        let table = scan_blob(b"aaaa\0bbbb\0cccc\0", 4);
        assert_eq!(table.len(), 3);
        // Three strings, one allocation: the arena holds their bytes end to end.
        assert_eq!(table.bytes(), 12);
    }

    #[test]
    fn respects_the_cap() {
        let mut data = Vec::new();
        for _ in 0..100 {
            data.extend_from_slice(b"aaaa\0");
        }
        let blob = Blob::new(Va(0x1000), data);
        let table = scan(&blob, &[blob.range()], 4, 10);
        assert!(table.len() <= 10);
    }

    #[test]
    fn empty_input_is_harmless() {
        let table = scan_blob(b"", 4);
        assert!(table.is_empty());
        assert!(table.at(Va(0x1000)).is_none());
    }
}
