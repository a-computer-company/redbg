//! Tier T1: the linear sweep (PLAN.md §7.5).
//!
//! Walks every executable range decoding instruction after instruction, recording where each
//! one starts. That fills the boundary index, which is what makes backward navigation exact
//! rather than a guess.
//!
//! A linear sweep deliberately over-approximates: it will happily decode jump tables,
//! alignment padding and inline data as if they were code, because it has no idea which is
//! which. Recursive descent (T2) is the authority and corrects it. Over-approximating is the
//! right failure direction here — a byte wrongly marked as an instruction start shows up as
//! one odd-looking line, whereas a missing start would break navigation through the whole
//! function after it.

use crate::progress::{Monitor, Tier};
use rayon::prelude::*;
use redbg_disasm::{CapstoneDecoder, Decoder};
use redbg_index::{CodeIndex, CodeIndexBuilder};
use redbg_model::{AddrRange, Arch, Endian, MemorySource, Va};

/// How the sweep went. Reported in the UI rather than discarded: a low decode rate is a
/// strong hint that the arch is wrong or the region is data, and the user should see that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepStats {
    pub instructions: u64,
    /// Bytes skipped because nothing decoded there.
    pub undecodable_bytes: u64,
    pub bytes_swept: u64,
}

impl SweepStats {
    /// Percentage of swept bytes that decoded, 0–100.
    ///
    /// Integer maths on purpose: these counts run to the billions, where both `f32` and
    /// `f64` start rounding, and a ratio built from two rounded operands can come out above
    /// 1.0 — which would display as a decode rate better than perfect.
    pub fn decode_percent(&self) -> u32 {
        if self.bytes_swept == 0 {
            return 0;
        }
        let decoded = self.bytes_swept.saturating_sub(self.undecodable_bytes);
        // Scale first where it fits; for absurd inputs divide first instead of overflowing.
        let percent = decoded.checked_mul(100).map_or_else(
            || decoded.checked_div(self.bytes_swept / 100).unwrap_or(0),
            |scaled| scaled / self.bytes_swept,
        );
        u32::try_from(percent.min(100)).unwrap_or(100)
    }
}

/// Sweep `ranges`, reading through `memory` and decoding with `decoder`.
///
/// `budget_bytes` caps the work so that opening a very large binary cannot block the caller
/// indefinitely; the parallel, cancellable, streaming version is Phase 1.6's proper job.
pub fn sweep(
    memory: &dyn MemorySource,
    decoder: &mut dyn Decoder,
    ranges: &[AddrRange],
    budget_bytes: u64,
) -> (CodeIndex, SweepStats) {
    let mut builder = CodeIndexBuilder::new(ranges);
    let mut stats = SweepStats::default();
    let align = decoder.arch().insn_align().max(1);

    let mut remaining = budget_bytes;
    for range in ranges {
        if remaining == 0 {
            break;
        }
        let take = range.len.min(remaining);
        remaining -= take;
        sweep_range(
            memory,
            decoder,
            range.start,
            take,
            align,
            &mut builder,
            &mut stats,
        );
    }
    (builder.build(), stats)
}

fn sweep_range(
    memory: &dyn MemorySource,
    decoder: &mut dyn Decoder,
    start: Va,
    len: u64,
    align: u64,
    builder: &mut CodeIndexBuilder,
    stats: &mut SweepStats,
) {
    // Read the range once. Every decode then borrows from this rather than issuing a read
    // per instruction, which is the difference between a sweep that takes milliseconds and
    // one that takes seconds.
    let Ok(bytes) = memory.read_slice(start, usize::try_from(len).unwrap_or(0)) else {
        return;
    };
    stats.bytes_swept += bytes.len() as u64;

    let mut offset = 0usize;
    while offset < bytes.len() {
        let Some(rest) = bytes.get(offset..) else {
            break;
        };
        let va = start.offset(offset as u64);
        match decoder.decode_len(rest, va) {
            Some(n) if n > 0 => {
                builder.mark(va);
                stats.instructions += 1;
                offset += usize::from(n);
            }
            _ => {
                // Undecodable: step by the architecture's instruction alignment and keep
                // going. On a fixed-width ISA this resynchronises immediately; on x86 the
                // sweep re-aligns itself within a few bytes.
                stats.undecodable_bytes += align;
                offset += usize::try_from(align).unwrap_or(1);
            }
        }
    }
}

/// How much of a range one worker takes.
///
/// 256 KB: small enough that every core has work even on a binary with a megabyte of text,
/// large enough that the per-chunk cost — one decoder handle and one lead-in — stays in the
/// noise.
const CHUNK_BYTES: u64 = 1 << 18;

/// Sweep in parallel across the available cores, reporting progress and honouring cancel.
///
/// Chunks overlap backwards: a worker starts decoding `lead_in` bytes before the range it is
/// responsible for and throws away everything it finds there. On a fixed-width ISA the
/// lead-in is unnecessary and is zero. On x86 it is what makes the split safe — a chunk
/// boundary can land in the middle of an instruction, and starting cold there would
/// mis-decode until the stream happened to resynchronise. Two maximum instruction lengths of
/// lead-in is the standard margin, and the small residual disagreement it can leave with a
/// single-threaded sweep is exactly the kind of over-approximation T2 exists to correct.
///
/// Returns `None` if cancelled, because a partial bitmap is not a bitmap: navigation would
/// be silently wrong in the region the sweep never reached (Law 9).
pub fn sweep_parallel(
    memory: &(dyn MemorySource + Sync),
    arch: Arch,
    endian: Endian,
    ranges: &[AddrRange],
    budget_bytes: u64,
    monitor: &Monitor,
) -> Option<(CodeIndex, SweepStats)> {
    let chunks = plan_chunks(ranges, budget_bytes);
    let total: u64 = chunks.iter().map(|c| c.len).sum();
    monitor.begin(Tier::Sweep, total);

    let lead_in = if arch.insn_align() > 1 {
        0
    } else {
        u64::from(arch.max_insn_len()) * 2
    };
    let align = arch.insn_align().max(1);

    let swept: Vec<Option<(Vec<Va>, SweepStats)>> = chunks
        .par_iter()
        .map(|chunk| {
            if monitor.is_cancelled() {
                return None;
            }
            let mut decoder = CapstoneDecoder::new(arch, endian, false).ok()?;
            let out = sweep_chunk(memory, &mut decoder, chunk, lead_in, align);
            monitor.advance(Tier::Sweep, chunk.len);
            Some(out)
        })
        .collect();

    let mut builder = CodeIndexBuilder::new(ranges);
    let mut total_stats = SweepStats::default();
    for chunk in swept {
        let (found, stats) = chunk?;
        builder.mark_all(found);
        total_stats.instructions += stats.instructions;
        total_stats.undecodable_bytes += stats.undecodable_bytes;
        total_stats.bytes_swept += stats.bytes_swept;
    }
    monitor.finish(Tier::Sweep);
    Some((builder.build(), total_stats))
}

/// One worker's slice of one range.
#[derive(Clone, Copy, Debug)]
struct Chunk {
    start: Va,
    len: u64,
    /// The start of the range this chunk came from — the earliest address its lead-in may
    /// read. Reading before it would decode bytes that are not code at all, and the first
    /// chunk of a range must start exactly where the sequential sweep does.
    range_start: Va,
}

/// Split the ranges into chunks, stopping once the budget is spent.
fn plan_chunks(ranges: &[AddrRange], budget_bytes: u64) -> Vec<Chunk> {
    let mut chunks = Vec::new();
    let mut remaining = budget_bytes;
    for range in ranges {
        if remaining == 0 {
            break;
        }
        let take = range.len.min(remaining);
        remaining -= take;
        let mut offset = 0;
        while offset < take {
            let len = CHUNK_BYTES.min(take - offset);
            chunks.push(Chunk {
                start: range.start.offset(offset),
                len,
                range_start: range.start,
            });
            offset += len;
        }
    }
    chunks
}

fn sweep_chunk(
    memory: &dyn MemorySource,
    decoder: &mut dyn Decoder,
    chunk: &Chunk,
    lead_in: u64,
    align: u64,
) -> (Vec<Va>, SweepStats) {
    let back = lead_in.min(chunk.start.raw().saturating_sub(chunk.range_start.raw()));
    let read_from = chunk.start.back(back);
    // Read past the end as well. An instruction that starts one byte before the boundary
    // still belongs to this chunk, and truncating it would leave a hole the next chunk does
    // not fill — it starts after that instruction, not inside it.
    let tail = u64::from(decoder.max_insn_len());
    let read_len =
        usize::try_from(chunk.len.saturating_add(back).saturating_add(tail)).unwrap_or(0);
    let end = chunk.start.raw().saturating_add(chunk.len);
    let mut stats = SweepStats::default();
    let mut found = Vec::new();

    let Ok(bytes) = memory.read_slice(read_from, read_len) else {
        return (found, stats);
    };
    stats.bytes_swept = chunk.len;

    let mut offset = 0usize;
    while offset < bytes.len() {
        let Some(rest) = bytes.get(offset..) else {
            break;
        };
        let va = read_from.offset(offset as u64);
        if va.raw() >= end {
            break;
        }
        let inside = va.raw() >= chunk.start.raw();
        match decoder.decode_len(rest, va) {
            Some(n) if n > 0 => {
                if inside {
                    found.push(va);
                    stats.instructions += 1;
                }
                offset += usize::from(n);
            }
            _ => {
                if inside {
                    stats.undecodable_bytes += align;
                }
                offset += usize::try_from(align).unwrap_or(1);
            }
        }
    }
    (found, stats)
}

/// A reasonable default sweep budget.
///
/// 64 MB of code covers essentially every real executable while bounding the worst case for
/// a pathological input to well under a second.
pub const fn default_budget(_arch: Arch) -> u64 {
    64 << 20
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use redbg_disasm::CapstoneDecoder;
    use redbg_model::{Endian, Perms, RedbgError, Region, Result};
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
                perms: Perms::RX,
                name: "text".into(),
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
        fn read(&self, va: Va, buf: &mut [u8]) -> Result<usize> {
            let s = self.read_slice(va, buf.len())?;
            let n = s.len().min(buf.len());
            buf.get_mut(..n)
                .zip(s.get(..n))
                .map(|(d, s)| d.copy_from_slice(s))
                .ok_or_else(|| RedbgError::new(redbg_model::ErrorCode::NotFound, "short"))?;
            Ok(n)
        }
        fn read_slice(&self, va: Va, len: usize) -> Result<Cow<'_, [u8]>> {
            let off = usize::try_from(va.raw().saturating_sub(self.base.raw())).unwrap_or(0);
            let end = off.saturating_add(len).min(self.bytes.len());
            self.bytes
                .get(off..end)
                .map(Cow::Borrowed)
                .ok_or_else(|| RedbgError::new(redbg_model::ErrorCode::NotFound, "unmapped"))
        }
    }

    #[test]
    fn sweeps_fixed_width_code_exactly() {
        // Eight aarch64 nops: every 4-byte boundary is an instruction start.
        let code: Vec<u8> = std::iter::repeat_n([0x1f, 0x20, 0x03, 0xd5], 8)
            .flatten()
            .collect();
        let blob = Blob::new(Va(0x1000), code);
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, false).unwrap();
        let (idx, stats) = sweep(&blob, &mut d, &[blob.range()], 1 << 20);

        assert_eq!(stats.instructions, 8);
        assert_eq!(stats.undecodable_bytes, 0);
        assert_eq!(stats.decode_percent(), 100);
        for i in 0..8u64 {
            assert!(idx.is_start(Va(0x1000 + i * 4)), "missed instruction {i}");
        }
        assert!(
            !idx.is_start(Va(0x1002)),
            "mid-instruction must not be a start"
        );
    }

    #[test]
    fn resynchronises_after_undecodable_bytes() {
        let mut code: Vec<u8> = vec![0xff, 0xff, 0xff, 0xff]; // not a valid encoding
        code.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5]); // nop
        code.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5]); // nop
        let blob = Blob::new(Va(0x2000), code);
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, false).unwrap();
        let (idx, stats) = sweep(&blob, &mut d, &[blob.range()], 1 << 20);

        assert_eq!(stats.instructions, 2, "the two valid nops");
        assert!(stats.undecodable_bytes >= 4);
        assert!(!idx.is_start(Va(0x2000)));
        assert!(idx.is_start(Va(0x2004)), "must recover after bad bytes");
        assert!(idx.is_start(Va(0x2008)));
        assert!(stats.decode_percent() < 100);
    }

    #[test]
    fn variable_length_x86_boundaries() {
        // nop; nop; mov eax,1 (5 bytes); ret
        let code: Vec<u8> = vec![0x90, 0x90, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
        let blob = Blob::new(Va(0x3000), code);
        let mut d = CapstoneDecoder::new(Arch::X86_64, Endian::Little, false).unwrap();
        let (idx, stats) = sweep(&blob, &mut d, &[blob.range()], 1 << 20);

        assert_eq!(stats.instructions, 4);
        for va in [0x3000u64, 0x3001, 0x3002, 0x3007] {
            assert!(idx.is_start(Va(va)), "missed start at {va:#x}");
        }
        // Inside the 5-byte mov.
        for va in [0x3003u64, 0x3004, 0x3005, 0x3006] {
            assert!(!idx.is_start(Va(va)), "{va:#x} is mid-instruction");
        }
    }

    #[test]
    fn budget_bounds_the_work() {
        let code: Vec<u8> = std::iter::repeat_n([0x1f, 0x20, 0x03, 0xd5], 1000)
            .flatten()
            .collect();
        let blob = Blob::new(Va(0x4000), code);
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, false).unwrap();
        let (_, stats) = sweep(&blob, &mut d, &[blob.range()], 40);
        assert_eq!(stats.instructions, 10, "budget must stop the sweep early");
    }

    /// The parallel sweep exists to be faster, not different. On a fixed-width ISA there is
    /// no resynchronisation question at all, so the two must agree exactly — any difference
    /// is a bug in the chunking rather than an acceptable approximation.
    #[test]
    fn parallel_and_sequential_agree_on_fixed_width_code() {
        let code: Vec<u8> = std::iter::repeat_n([0x1f, 0x20, 0x03, 0xd5], 800_000)
            .flatten()
            .collect();
        let blob = Blob::new(Va(0x1_0000), code);
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, false).unwrap();
        let (want, want_stats) = sweep(&blob, &mut d, &[blob.range()], 1 << 30);

        let monitor = Monitor::new();
        let (got, got_stats) = sweep_parallel(
            &blob,
            Arch::Aarch64,
            Endian::Little,
            &[blob.range()],
            1 << 30,
            &monitor,
        )
        .unwrap();

        assert_eq!(got_stats, want_stats);
        assert_first_difference(&got, &want);
        assert!(got.total() > 800_000 - 1);
        assert_eq!(monitor.state(Tier::Sweep), crate::progress::TierState::Done);
    }

    /// x86 chunks start cold in the middle of the stream, so the lead-in is what keeps them
    /// honest. Over a multi-chunk body of real instructions the two sweeps must still find
    /// the same boundaries.
    #[test]
    fn parallel_and_sequential_agree_on_x86_across_chunk_boundaries() {
        // mov eax, imm32; nop; ret — 5, 1 and 1 bytes, so instructions straddle every
        // power-of-two boundary a chunk split could land on.
        let unit: Vec<u8> = vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0x90, 0xc3];
        let code: Vec<u8> = std::iter::repeat_n(unit, 400_000).flatten().collect();
        assert!(code.len() as u64 > CHUNK_BYTES * 2, "must span chunks");
        let blob = Blob::new(Va(0x40_0000), code);

        let mut d = CapstoneDecoder::new(Arch::X86_64, Endian::Little, false).unwrap();
        let (want, _) = sweep(&blob, &mut d, &[blob.range()], 1 << 30);
        let (got, _) = sweep_parallel(
            &blob,
            Arch::X86_64,
            Endian::Little,
            &[blob.range()],
            1 << 30,
            &Monitor::new(),
        )
        .unwrap();

        assert_first_difference(&got, &want);
    }

    /// Compare two bitmaps and report where they first diverge. Printing both lists in full
    /// would be tens of megabytes and say nothing.
    fn assert_first_difference(got: &CodeIndex, want: &CodeIndex) {
        let a: Vec<_> = got.iter_starts().collect();
        let b: Vec<_> = want.iter_starts().collect();
        if let Some(i) = a.iter().zip(&b).position(|(x, y)| x != y) {
            let from = i.saturating_sub(3);
            panic!(
                "diverge at index {i}\n  parallel:   {:x?}\n  sequential: {:x?}",
                &a[from..(i + 4).min(a.len())],
                &b[from..(i + 4).min(b.len())]
            );
        }
        assert_eq!(a.len(), b.len(), "different instruction counts");
    }

    #[test]
    fn a_cancelled_sweep_returns_nothing_rather_than_half_a_bitmap() {
        let code: Vec<u8> = std::iter::repeat_n([0x1f, 0x20, 0x03, 0xd5], 100)
            .flatten()
            .collect();
        let blob = Blob::new(Va(0x1000), code);
        let monitor = Monitor::new();
        monitor.cancel();
        assert!(
            sweep_parallel(
                &blob,
                Arch::Aarch64,
                Endian::Little,
                &[blob.range()],
                1 << 20,
                &monitor,
            )
            .is_none()
        );
    }

    #[test]
    fn the_budget_bounds_the_parallel_sweep_too() {
        let code: Vec<u8> = std::iter::repeat_n([0x1f, 0x20, 0x03, 0xd5], 1000)
            .flatten()
            .collect();
        let blob = Blob::new(Va(0x4000), code);
        let (_, stats) = sweep_parallel(
            &blob,
            Arch::Aarch64,
            Endian::Little,
            &[blob.range()],
            40,
            &Monitor::new(),
        )
        .unwrap();
        assert_eq!(stats.instructions, 10);
    }

    #[test]
    fn empty_input_is_harmless() {
        let blob = Blob::new(Va(0x5000), Vec::new());
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, false).unwrap();
        let (idx, stats) = sweep(&blob, &mut d, &[], 1 << 20);
        assert!(idx.is_empty());
        assert_eq!(stats, SweepStats::default());
        assert_eq!(stats.decode_percent(), 0);
    }
}
