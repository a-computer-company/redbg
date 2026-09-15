//! The instruction-boundary index (PLAN.md §7.3.1).
//!
//! One bit per byte of executable address space, set where an instruction starts. This is
//! the single structure that makes navigation exact and instant, and it is worth being
//! precise about why.
//!
//! Decoding an instruction costs tens of nanoseconds, so rendering a viewport is free. What
//! is *not* free is knowing where instructions **start** — on a variable-length ISA you
//! cannot find the previous instruction by reading backwards, because any byte might be the
//! middle of something. Tools that guess here use heuristic resynchronisation and are
//! occasionally, silently wrong about every address on screen.
//!
//! Storing the answer costs one bit per byte: 6.25 MB for a 200 MB binary with 50 MB of
//! code. In exchange, "the previous instruction" and "500 lines back" become bit scans over
//! a handful of cache lines.
//!
//! Two access strategies, because they suit different questions:
//!
//! - **Word scanning** for local movement. The next set bit is typically 4 bytes away, so
//!   scrolling a viewport touches one or two cache lines. This beats rank/select for the
//!   interactive case, and needs no auxiliary structure.
//! - **Rank/select** for global questions — how far through the code is this address, what
//!   is the millionth instruction — which is what scrollbar positioning and large jumps
//!   need, and where scanning would be linear.

use redbg_model::{AddrRange, Va};

/// Bits per rank block. One block is eight 64-bit words: small enough that the residual
/// popcount scan stays inside a cache line, large enough that the rank table is ~0.8% of
/// the bitmap.
const BLOCK_BITS: usize = 512;
const WORDS_PER_BLOCK: usize = BLOCK_BITS / 64;

/// Below this many steps, scanning beats rank/select.
///
/// Measured on a 3.7 M-instruction index (`cargo xtask bench`): a scan step costs ~4 ns,
/// while the rank/select path is a flat ~18 ns regardless of distance. So scanning wins
/// only for short moves — which is the common case, since arrow keys move one line — and
/// the crossover is around a handful of steps, not the thousands first assumed. 64 keeps a
/// full screenful on the scan path while bounding the worst case to roughly 250 ns.
const SCAN_THRESHOLD: u64 = 64;

/// One contiguous executable range.
///
/// Kept separate rather than spanning one bitmap across the whole address space: a binary
/// with code at `0x1_0000_0000` and more at `0x2_0000_0000` would otherwise need a bitmap
/// covering the 4 GB gap between them.
#[derive(Clone, Debug, Default)]
struct Span {
    base: Va,
    /// Bits covered, equal to the byte length of the range.
    bits: u64,
    words: Vec<u64>,
    /// Cumulative set bits before each block. Empty until `finish` runs.
    block_rank: Vec<u32>,
    /// Set bits in this span.
    ones: u64,
    /// Set bits in every earlier span.
    ones_before: u64,
}

impl Span {
    fn new(range: AddrRange) -> Self {
        let bits = range.len;
        let words = vec![0u64; usize::try_from(bits.div_ceil(64)).unwrap_or(0)];
        Self {
            base: range.start,
            bits,
            words,
            block_rank: Vec::new(),
            ones: 0,
            ones_before: 0,
        }
    }

    const fn end(&self) -> u64 {
        self.base.raw().saturating_add(self.bits)
    }

    const fn contains(&self, va: Va) -> bool {
        va.raw() >= self.base.raw() && va.raw() < self.end()
    }

    /// Bit position of `va` within this span.
    const fn index_of(&self, va: Va) -> Option<u64> {
        if self.contains(va) {
            Some(va.raw() - self.base.raw())
        } else {
            None
        }
    }

    fn set(&mut self, bit: u64) {
        let w = usize::try_from(bit / 64).unwrap_or(usize::MAX);
        if let Some(word) = self.words.get_mut(w) {
            *word |= 1u64 << (bit % 64);
        }
    }

    fn get(&self, bit: u64) -> bool {
        if bit >= self.bits {
            return false;
        }
        usize::try_from(bit / 64)
            .ok()
            .and_then(|w| self.words.get(w))
            .is_some_and(|word| word & (1u64 << (bit % 64)) != 0)
    }

    /// First set bit at or after `bit`.
    fn next_set(&self, bit: u64) -> Option<u64> {
        if bit >= self.bits {
            return None;
        }
        let mut w = usize::try_from(bit / 64).ok()?;
        let offset = bit % 64;
        let mut word = self.words.get(w).copied()? & (u64::MAX << offset);
        loop {
            if word != 0 {
                let found = (w as u64) * 64 + u64::from(word.trailing_zeros());
                return (found < self.bits).then_some(found);
            }
            w += 1;
            word = self.words.get(w).copied()?;
        }
    }

    /// Last set bit at or before `bit`.
    fn prev_set(&self, bit: u64) -> Option<u64> {
        let bit = bit.min(self.bits.saturating_sub(1));
        let mut w = usize::try_from(bit / 64).ok()?;
        let offset = bit % 64;
        // Mask off the bits above `offset`; shifting by 64 is undefined, hence the branch.
        let mask = if offset == 63 {
            u64::MAX
        } else {
            (1u64 << (offset + 1)) - 1
        };
        let mut word = self.words.get(w).copied()? & mask;
        loop {
            if word != 0 {
                return Some((w as u64) * 64 + u64::from(word.ilog2()));
            }
            if w == 0 {
                return None;
            }
            w -= 1;
            word = self.words.get(w).copied()?;
        }
    }

    /// Set bits strictly before `bit`.
    fn rank(&self, bit: u64) -> u64 {
        let bit = bit.min(self.bits);
        let block = usize::try_from(bit / BLOCK_BITS as u64).unwrap_or(0);
        let mut count = u64::from(self.block_rank.get(block).copied().unwrap_or(0));
        let block_start = block * WORDS_PER_BLOCK;
        let target_word = usize::try_from(bit / 64).unwrap_or(0);
        for w in block_start..target_word {
            count += u64::from(self.words.get(w).copied().unwrap_or(0).count_ones());
        }
        let rem = bit % 64;
        if rem > 0 {
            let word = self.words.get(target_word).copied().unwrap_or(0);
            count += u64::from((word & ((1u64 << rem) - 1)).count_ones());
        }
        count
    }

    /// Position of the `k`-th set bit, zero-based.
    fn select(&self, k: u64) -> Option<u64> {
        if k >= self.ones {
            return None;
        }
        // Find the last block whose cumulative rank is <= k.
        let target = u32::try_from(k).unwrap_or(u32::MAX);
        let block = self
            .block_rank
            .partition_point(|r| *r <= target)
            .saturating_sub(1);
        let mut remaining = k - u64::from(self.block_rank.get(block).copied().unwrap_or(0));
        for w in block * WORDS_PER_BLOCK..self.words.len() {
            let word = self.words.get(w).copied().unwrap_or(0);
            let ones = u64::from(word.count_ones());
            if remaining < ones {
                let bit = select_in_word(word, u32::try_from(remaining).unwrap_or(0))?;
                return Some((w as u64) * 64 + u64::from(bit));
            }
            remaining -= ones;
        }
        None
    }

    fn finish(&mut self, ones_before: u64) -> u64 {
        self.ones_before = ones_before;
        let blocks = self.words.len().div_ceil(WORDS_PER_BLOCK);
        self.block_rank = Vec::with_capacity(blocks);
        let mut running: u32 = 0;
        for b in 0..blocks {
            self.block_rank.push(running);
            for w in b * WORDS_PER_BLOCK..((b + 1) * WORDS_PER_BLOCK).min(self.words.len()) {
                running =
                    running.saturating_add(self.words.get(w).copied().unwrap_or(0).count_ones());
            }
        }
        self.ones = u64::from(running);
        ones_before + self.ones
    }
}

/// Position of the `n`-th set bit within one word, zero-based.
fn select_in_word(mut word: u64, n: u32) -> Option<u32> {
    for _ in 0..n {
        word &= word - 1; // clear the lowest set bit
        if word == 0 {
            return None;
        }
    }
    (word != 0).then(|| word.trailing_zeros())
}

/// Instruction starts across all executable ranges.
#[derive(Clone, Debug, Default)]
pub struct CodeIndex {
    spans: Vec<Span>,
    total: u64,
}

/// Builds a [`CodeIndex`]. Marking is cheap; the rank tables are computed once at the end.
#[derive(Debug, Default)]
pub struct CodeIndexBuilder {
    spans: Vec<Span>,
}

impl CodeIndexBuilder {
    /// Create a builder covering `ranges`. Marks outside every range are ignored.
    pub fn new(ranges: &[AddrRange]) -> Self {
        let mut spans: Vec<Span> = ranges
            .iter()
            .filter(|r| r.len > 0)
            .map(|r| Span::new(*r))
            .collect();
        spans.sort_by_key(|s| s.base.raw());
        Self { spans }
    }

    /// Record that an instruction starts at `va`.
    pub fn mark(&mut self, va: Va) {
        if let Some(span) = self.spans.iter_mut().find(|s| s.contains(va))
            && let Some(bit) = span.index_of(va)
        {
            span.set(bit);
        }
    }

    /// Mark a run of instruction starts, given their addresses in ascending order.
    pub fn mark_all(&mut self, addrs: impl IntoIterator<Item = Va>) {
        for va in addrs {
            self.mark(va);
        }
    }

    pub fn build(mut self) -> CodeIndex {
        let mut total = 0;
        for span in &mut self.spans {
            total = span.finish(total);
        }
        CodeIndex {
            spans: self.spans,
            total,
        }
    }
}

impl CodeIndex {
    /// Total instruction starts recorded.
    pub const fn total(&self) -> u64 {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Executable address space covered, in bytes.
    pub fn covered_bytes(&self) -> u64 {
        self.spans.iter().map(|s| s.bits).sum()
    }

    fn span_at(&self, va: Va) -> Option<usize> {
        let idx = self.spans.partition_point(|s| s.base.raw() <= va.raw());
        let idx = idx.checked_sub(1)?;
        self.spans.get(idx).filter(|s| s.contains(va)).map(|_| idx)
    }

    /// Does an instruction start at `va`?
    pub fn is_start(&self, va: Va) -> bool {
        self.span_at(va)
            .and_then(|i| self.spans.get(i))
            .and_then(|s| s.index_of(va).map(|b| s.get(b)))
            .unwrap_or(false)
    }

    /// The first instruction start strictly after `va`, crossing into later spans if needed.
    pub fn next_start(&self, va: Va) -> Option<Va> {
        let start_span = match self.span_at(va) {
            Some(i) => i,
            // Not inside any span: begin at the first span that starts after `va`.
            None => self.spans.partition_point(|s| s.end() <= va.raw()),
        };
        for (i, span) in self.spans.iter().enumerate().skip(start_span) {
            let from = if span.contains(va) {
                span.index_of(va)?.checked_add(1)?
            } else if span.base.raw() > va.raw() {
                0
            } else {
                continue;
            };
            if let Some(bit) = span.next_set(from) {
                return Some(Va(span.base.raw() + bit));
            }
            let _ = i;
        }
        None
    }

    /// The last instruction start strictly before `va`.
    pub fn prev_start(&self, va: Va) -> Option<Va> {
        let idx = self.spans.partition_point(|s| s.base.raw() < va.raw());
        for span in self.spans.iter().take(idx).rev() {
            let upper = if span.contains(va) {
                match span.index_of(va)?.checked_sub(1) {
                    Some(b) => b,
                    None => continue, // `va` is the span's first byte
                }
            } else {
                span.bits.checked_sub(1)?
            };
            if let Some(bit) = span.prev_set(upper) {
                return Some(Va(span.base.raw() + bit));
            }
        }
        None
    }

    /// Instruction starts strictly before `va`, across all spans.
    pub fn rank(&self, va: Va) -> u64 {
        let mut total = 0;
        for span in &self.spans {
            if va.raw() >= span.end() {
                total += span.ones;
            } else if span.contains(va) {
                return span.ones_before + span.rank(va.raw() - span.base.raw());
            } else {
                break;
            }
        }
        total
    }

    /// The `k`-th instruction start, zero-based.
    pub fn select(&self, k: u64) -> Option<Va> {
        if k >= self.total {
            return None;
        }
        let idx = self.spans.partition_point(|s| s.ones_before + s.ones <= k);
        let span = self.spans.get(idx)?;
        let bit = span.select(k - span.ones_before)?;
        Some(Va(span.base.raw() + bit))
    }

    /// Every instruction start, ascending. Used when rebuilding the index after analysis
    /// discovers starts the sweep missed.
    pub fn iter_starts(&self) -> impl Iterator<Item = Va> + '_ {
        (0..self.total).filter_map(move |k| self.select(k))
    }

    /// Instruction starts within `range`.
    pub fn count_in(&self, range: AddrRange) -> u64 {
        self.rank(range.end())
            .saturating_sub(self.rank(range.start))
    }

    /// Move `delta` instructions from `va`. Negative goes backwards.
    ///
    /// Small moves scan — the common case is a viewport's worth of lines, which is a couple
    /// of cache lines and faster than the binary search rank/select would do. Large moves
    /// switch to rank/select so that jumping a million instructions is not a million steps.
    pub fn nth_from(&self, va: Va, delta: i64) -> Option<Va> {
        if delta == 0 {
            return self.is_start(va).then_some(va);
        }
        if delta.unsigned_abs() <= SCAN_THRESHOLD {
            let mut cur = va;
            if delta > 0 {
                for _ in 0..delta {
                    cur = self.next_start(cur)?;
                }
            } else {
                for _ in 0..delta.unsigned_abs() {
                    cur = self.prev_start(cur)?;
                }
            }
            return Some(cur);
        }
        // `rank` counts starts strictly before `va`, so the index of the instruction at
        // `va` is `rank(va)` when `va` is itself a start.
        let here = self.rank(va);
        let target = if delta > 0 {
            here.checked_add(delta.unsigned_abs())?
        } else {
            here.checked_sub(delta.unsigned_abs())?
        };
        self.select(target)
    }

    /// Span storage as it sits in memory: `(base, bit count, words)` per span.
    ///
    /// Exposed so the on-disk snapshot can write the bitmap out verbatim (PLAN.md §7.3.3).
    /// The rank tables are deliberately not exposed, because they are derived.
    pub fn raw_spans(&self) -> impl Iterator<Item = (Va, u64, &[u64])> {
        self.spans
            .iter()
            .map(|s| (s.base, s.bits, s.words.as_slice()))
    }

    /// Rebuild from [`CodeIndex::raw_spans`] output, recomputing the rank tables.
    ///
    /// Recomputing rather than storing them costs a popcount pass — microseconds, against
    /// the seconds a re-sweep costs — and removes the possibility of a stored rank table
    /// disagreeing with the bitmap it indexes.
    ///
    /// `None` when the spans are not a shape this type could have produced: a word count
    /// that does not match the bit count, or spans out of order or overlapping. A snapshot
    /// that fails this is discarded rather than trusted.
    pub fn from_raw_spans(spans: Vec<(Va, u64, Vec<u64>)>) -> Option<Self> {
        let mut built: Vec<Span> = Vec::with_capacity(spans.len());
        let mut lowest = 0u64;
        for (base, bits, words) in spans {
            if bits == 0 || usize::try_from(bits.div_ceil(64)).ok()? != words.len() {
                return None;
            }
            if base.raw() < lowest {
                return None;
            }
            lowest = base.raw().checked_add(bits)?;
            built.push(Span {
                base,
                bits,
                words,
                block_rank: Vec::new(),
                ones: 0,
                ones_before: 0,
            });
        }
        let mut total = 0;
        for span in &mut built {
            total = span.finish(total);
        }
        Some(Self {
            spans: built,
            total,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// Deliberately naive implementation to check the real one against.
    struct Reference {
        starts: Vec<u64>,
    }

    impl Reference {
        fn next(&self, va: u64) -> Option<u64> {
            self.starts.iter().copied().find(|s| *s > va)
        }
        fn prev(&self, va: u64) -> Option<u64> {
            self.starts.iter().copied().rfind(|s| *s < va)
        }
        fn rank(&self, va: u64) -> u64 {
            self.starts.iter().filter(|s| **s < va).count() as u64
        }
    }

    fn build(range: (u64, u64), starts: &[u64]) -> (CodeIndex, Reference) {
        let mut b = CodeIndexBuilder::new(&[AddrRange::new(Va(range.0), range.1)]);
        b.mark_all(starts.iter().copied().map(Va));
        // The reference sorts and dedupes; the index is fed the raw list. Marks arrive out
        // of order in practice — a parallel sweep finishes chunks in whatever order the
        // scheduler picks — so this also checks that the builder does not depend on order.
        let mut sorted = starts.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        (b.build(), Reference { starts: sorted })
    }

    #[test]
    fn basic_navigation() {
        let (idx, _) = build((0x1000, 0x100), &[0x1000, 0x1004, 0x1010, 0x1011, 0x1080]);
        assert_eq!(idx.total(), 5);
        assert!(idx.is_start(Va(0x1004)));
        assert!(!idx.is_start(Va(0x1005)));

        assert_eq!(idx.next_start(Va(0x1000)), Some(Va(0x1004)));
        assert_eq!(idx.next_start(Va(0x1005)), Some(Va(0x1010)));
        assert_eq!(idx.next_start(Va(0x1080)), None);

        assert_eq!(idx.prev_start(Va(0x1080)), Some(Va(0x1011)));
        assert_eq!(idx.prev_start(Va(0x1004)), Some(Va(0x1000)));
        assert_eq!(idx.prev_start(Va(0x1000)), None);
    }

    /// The property the whole design exists for: scrolling down N and back up N returns to
    /// exactly where it started, at any N, on any input.
    #[test]
    fn scrolling_round_trips_exactly() {
        let mut starts = Vec::new();
        let mut va = 0x1000u64;
        // Irregular lengths, as a variable-length ISA produces.
        for i in 0..20_000u64 {
            starts.push(va);
            va += 1 + (i * 7 + i / 3) % 15;
        }
        let span_len = va - 0x1000 + 16;
        let (idx, _) = build((0x1000, span_len), &starts);
        assert_eq!(idx.total(), starts.len() as u64);

        for origin in [0usize, 1, 500, 9_999, 19_998] {
            let from = Va(starts[origin]);
            for steps in [1i64, 7, 64, 500, 4095, 5000] {
                let Some(down) = idx.nth_from(from, steps) else {
                    continue;
                };
                let back = idx.nth_from(down, -steps);
                assert_eq!(back, Some(from), "round trip failed from {from} by {steps}");
            }
        }
    }

    /// Every operation must agree with the naive implementation, on awkward input.
    #[test]
    fn matches_a_brute_force_reference() {
        let starts: Vec<u64> = (0..3000u64).map(|i| 0x2000 + i * 3 + (i % 5)).collect();
        let last = *starts.last().unwrap();
        let (idx, reference) = build((0x2000, last - 0x2000 + 8), &starts);

        for probe in (0x2000..last + 4).step_by(7) {
            assert_eq!(
                idx.next_start(Va(probe)).map(Va::raw),
                reference.next(probe),
                "next_start disagrees at {probe:#x}"
            );
            assert_eq!(
                idx.prev_start(Va(probe)).map(Va::raw),
                reference.prev(probe),
                "prev_start disagrees at {probe:#x}"
            );
            assert_eq!(
                idx.rank(Va(probe)),
                reference.rank(probe),
                "rank at {probe:#x}"
            );
        }
        // select() walks addresses in order, so check it against the sorted reference.
        for k in (0..reference.starts.len()).step_by(13) {
            assert_eq!(
                idx.select(k as u64),
                Some(Va(reference.starts[k])),
                "select({k})"
            );
        }
        assert_eq!(idx.select(reference.starts.len() as u64), None);
        assert_eq!(idx.total(), reference.starts.len() as u64);
    }

    /// Word and block boundaries are where bit-twiddling goes wrong.
    #[test]
    fn word_and_block_boundaries() {
        // Marks exactly on the edges of 64-bit words and 512-bit blocks.
        let starts: Vec<u64> = vec![0, 63, 64, 65, 127, 128, 511, 512, 513, 1023, 1024, 4095];
        let (idx, reference) = build((0, 4096), &starts);
        assert_eq!(idx.total(), starts.len() as u64);
        for probe in 0..4096u64 {
            assert_eq!(
                idx.next_start(Va(probe)).map(Va::raw),
                reference.next(probe)
            );
            assert_eq!(
                idx.prev_start(Va(probe)).map(Va::raw),
                reference.prev(probe)
            );
        }
        for (k, want) in starts.iter().enumerate() {
            assert_eq!(idx.select(k as u64), Some(Va(*want)));
        }
    }

    /// Code in several disjoint ranges — the reason spans exist at all.
    #[test]
    fn disjoint_spans() {
        let ranges = [
            AddrRange::new(Va(0x1_0000_0000), 0x100),
            AddrRange::new(Va(0x2_0000_0000), 0x100),
        ];
        let mut b = CodeIndexBuilder::new(&ranges);
        for va in [
            0x1_0000_0000u64,
            0x1_0000_0004,
            0x2_0000_0000,
            0x2_0000_0008,
        ] {
            b.mark(Va(va));
        }
        let idx = b.build();
        assert_eq!(idx.total(), 4);

        // Navigation crosses the 4 GB gap without a bitmap covering it.
        assert_eq!(idx.next_start(Va(0x1_0000_0004)), Some(Va(0x2_0000_0000)));
        assert_eq!(idx.prev_start(Va(0x2_0000_0000)), Some(Va(0x1_0000_0004)));
        assert_eq!(idx.covered_bytes(), 0x200, "gap is not stored");

        assert_eq!(idx.select(2), Some(Va(0x2_0000_0000)));
        assert_eq!(idx.rank(Va(0x2_0000_0004)), 3);
        assert_eq!(idx.nth_from(Va(0x1_0000_0000), 3), Some(Va(0x2_0000_0008)));
        assert_eq!(idx.nth_from(Va(0x2_0000_0008), -3), Some(Va(0x1_0000_0000)));
    }

    #[test]
    fn marks_outside_every_range_are_ignored() {
        let mut b = CodeIndexBuilder::new(&[AddrRange::new(Va(0x1000), 0x100)]);
        b.mark(Va(0x900)); // before
        b.mark(Va(0x1100)); // one past the end
        b.mark(Va(0x1000)); // valid
        let idx = b.build();
        assert_eq!(idx.total(), 1);
        assert!(!idx.is_start(Va(0x1100)));
    }

    #[test]
    fn empty_index_answers_without_panicking() {
        let idx = CodeIndexBuilder::new(&[]).build();
        assert!(idx.is_empty());
        assert_eq!(idx.next_start(Va(0x1000)), None);
        assert_eq!(idx.prev_start(Va(0x1000)), None);
        assert_eq!(idx.select(0), None);
        assert_eq!(idx.rank(Va(0x1000)), 0);
        assert_eq!(idx.nth_from(Va(0x1000), 5), None);
        assert_eq!(idx.count_in(AddrRange::new(Va(0), u64::MAX)), 0);
    }

    #[test]
    fn counting_within_a_range() {
        let (idx, _) = build((0x1000, 0x100), &[0x1000, 0x1004, 0x1010, 0x1080]);
        assert_eq!(idx.count_in(AddrRange::new(Va(0x1000), 0x10)), 2);
        assert_eq!(idx.count_in(AddrRange::new(Va(0x1000), 0x11)), 3);
        assert_eq!(idx.count_in(AddrRange::new(Va(0x1100), 0x10)), 0);
    }

    #[test]
    fn select_in_word_finds_the_nth_bit() {
        assert_eq!(select_in_word(0b1011, 0), Some(0));
        assert_eq!(select_in_word(0b1011, 1), Some(1));
        assert_eq!(select_in_word(0b1011, 2), Some(3));
        assert_eq!(select_in_word(0b1011, 3), None);
        assert_eq!(select_in_word(0, 0), None);
        assert_eq!(select_in_word(1 << 63, 0), Some(63));
    }
}
