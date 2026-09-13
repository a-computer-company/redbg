//! Shannon entropy over sliding windows.
//!
//! Entropy is the fastest way to see the shape of an unfamiliar file. Compressed and
//! encrypted regions sit near 8 bits per byte, code around 6, text and padding well below.
//! A packed executable announces itself as a flat high plateau where its code should be,
//! and an embedded filesystem shows up as a block of high entropy in the middle of low.
//!
//! Quantised to one byte per window, so a 200 MB file costs 800 KB to describe.

use redbg_model::{AddrRange, MemorySource, Va};

/// Entropy across one region, one sample per window.
#[derive(Clone, Debug, Default)]
pub struct EntropyMap {
    pub base: Va,
    pub window: u64,
    /// Shannon entropy scaled to 0–255, where 255 is the theoretical maximum of 8 bits.
    pub samples: Vec<u8>,
}

impl EntropyMap {
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Entropy at an address, 0–255.
    pub fn at(&self, va: Va) -> Option<u8> {
        let offset = va.raw().checked_sub(self.base.raw())?;
        let index = usize::try_from(offset / self.window.max(1)).ok()?;
        self.samples.get(index).copied()
    }

    /// Mean entropy, 0–255.
    pub fn mean(&self) -> u8 {
        if self.samples.is_empty() {
            return 0;
        }
        let total: u64 = self.samples.iter().map(|s| u64::from(*s)).sum();
        u8::try_from(total / self.samples.len() as u64).unwrap_or(255)
    }

    /// Entropy across one byte range, resampled to `width` columns.
    ///
    /// This is what a graph wants: a value per column over the region, not a single number
    /// for the whole thing. A meter showing one averaged value says almost nothing — the
    /// shape is the information, and a region that starts as a header and ends as
    /// compressed data looks completely different from one that is uniformly random.
    pub fn range(&self, start: u64, len: u64, width: usize) -> Vec<u8> {
        if width == 0 || self.samples.is_empty() {
            return Vec::new();
        }
        let window = self.window.max(1);
        let first = usize::try_from(start.saturating_sub(self.base.raw()) / window).unwrap_or(0);
        // At least one sample: a region smaller than the window still has a value.
        let count = usize::try_from(len.div_ceil(window)).unwrap_or(1).max(1);
        let last = first.saturating_add(count).min(self.samples.len());
        let Some(slice) = self.samples.get(first..last) else {
            return Vec::new();
        };
        if slice.is_empty() {
            return Vec::new();
        }
        if slice.len() <= width {
            // Fewer samples than columns: stretch so the graph fills its space rather than
            // leaving most of it blank.
            return (0..width)
                .map(|i| {
                    let j = i * slice.len() / width;
                    slice.get(j).copied().unwrap_or(0)
                })
                .collect();
        }
        let per = slice.len().div_ceil(width);
        slice
            .chunks(per)
            .map(|c| c.iter().copied().max().unwrap_or(0))
            .take(width)
            .collect()
    }

    /// Resample to `width` columns, for drawing a graph narrower than the data.
    ///
    /// Takes the maximum of each bucket rather than the mean: a small encrypted blob inside
    /// a large low-entropy region is exactly what the graph exists to reveal, and averaging
    /// would hide it.
    pub fn resample(&self, width: usize) -> Vec<u8> {
        if self.samples.is_empty() || width == 0 {
            return Vec::new();
        }
        if self.samples.len() <= width {
            return self.samples.clone();
        }
        let per = self.samples.len().div_ceil(width);
        self.samples
            .chunks(per)
            .map(|c| c.iter().copied().max().unwrap_or(0))
            .collect()
    }
}

/// Compute entropy over raw bytes, indexed by file offset.
///
/// File offsets rather than virtual addresses, because this is what carving works in: a
/// signature at offset 0x8855 has no virtual address until something maps it, and most of
/// a firmware image is never mapped at all.
pub fn scan_bytes(bytes: &[u8], window: u64) -> EntropyMap {
    // A floor of 1 rather than 16: a caller sizing the window to a small region wants the
    // detail, and a 4-byte window is a legitimate question to ask of a 50-byte payload.
    let window = window.max(1);
    let step = usize::try_from(window).unwrap_or(256);
    EntropyMap {
        base: Va::ZERO,
        window,
        samples: bytes.chunks(step).map(shannon).collect(),
    }
}

/// Compute entropy over `range`.
pub fn scan(memory: &dyn MemorySource, range: AddrRange, window: u64) -> EntropyMap {
    let window = window.max(16);
    let len = usize::try_from(range.len).unwrap_or(0);
    let Ok(bytes) = memory.read_slice(range.start, len) else {
        return EntropyMap {
            base: range.start,
            window,
            samples: Vec::new(),
        };
    };
    let step = usize::try_from(window).unwrap_or(256);
    let samples = bytes.chunks(step).map(shannon).collect();
    EntropyMap {
        base: range.start,
        window,
        samples,
    }
}

/// Shannon entropy of a block, scaled to 0–255.
fn shannon(block: &[u8]) -> u8 {
    if block.is_empty() {
        return 0;
    }
    let mut counts = [0u32; 256];
    for b in block {
        if let Some(slot) = counts.get_mut(usize::from(*b)) {
            *slot += 1;
        }
    }
    // A block is at most a few hundred bytes, so this conversion is exact; the clamp keeps
    // it that way even if a caller passes something absurd.
    let total = f64::from(u32::try_from(block.len()).unwrap_or(u32::MAX));
    let mut bits = 0.0f64;
    for count in counts {
        if count == 0 {
            continue;
        }
        let p = f64::from(count) / total;
        bits -= p * p.log2();
    }
    // 8 bits per byte is the ceiling, so the scale is exact rather than empirical.
    let scaled = (bits / 8.0 * 255.0).clamp(0.0, 255.0).round();
    // `scaled` is clamped into 0..=255, so this cannot truncate meaningfully.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        scaled as u8
    }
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
        fn new(bytes: Vec<u8>) -> Self {
            let base = Va(0x1000);
            let regions = vec![Region {
                range: AddrRange::new(base, bytes.len() as u64),
                perms: Perms::R,
                name: "d".into(),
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
        fn read(&self, _: Va, _: &mut [u8]) -> Result<usize> {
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

    #[test]
    fn constant_bytes_have_no_entropy() {
        assert_eq!(shannon(&[0u8; 256]), 0);
        assert_eq!(shannon(&[0xff; 64]), 0);
    }

    #[test]
    fn every_byte_value_once_is_the_maximum() {
        let block: Vec<u8> = (0..=255u8).collect();
        assert_eq!(shannon(&block), 255, "8 bits per byte is the ceiling");
    }

    #[test]
    fn text_sits_between_the_extremes() {
        let text = b"the quick brown fox jumps over the lazy dog".repeat(8);
        let e = shannon(&text);
        assert!(
            e > 20 && e < 200,
            "English prose should be middling, got {e}"
        );
    }

    #[test]
    fn a_high_entropy_block_stands_out_in_a_low_entropy_file() {
        // The shape the graph exists to reveal: a compressed blob inside padding.
        let mut data = vec![0u8; 1024];
        data.extend((0..=255u8).cycle().take(1024));
        data.extend(vec![0u8; 1024]);
        let blob = Blob::new(data);
        let map = scan(&blob, blob.range(), 256);

        assert_eq!(map.samples.len(), 12);
        assert_eq!(map.samples.first().copied(), Some(0), "padding");
        assert_eq!(
            map.samples.get(5).copied(),
            Some(255),
            "the compressed middle"
        );
        assert_eq!(map.samples.last().copied(), Some(0), "padding again");
    }

    #[test]
    fn resampling_keeps_peaks_rather_than_averaging_them_away() {
        let map = EntropyMap {
            base: Va(0),
            window: 256,
            samples: vec![0, 0, 0, 255, 0, 0, 0, 0],
        };
        let narrow = map.resample(2);
        assert_eq!(narrow.len(), 2);
        assert!(
            narrow.contains(&255),
            "a small hot region must survive being squeezed"
        );
    }

    #[test]
    fn a_range_graph_shows_shape_rather_than_an_average() {
        // Half padding, half random: an average would report "middling" and hide both.
        let mut data = vec![0u8; 2048];
        data.extend((0..=255u8).cycle().take(2048));
        let blob = Blob::new(data);
        let map = scan(&blob, blob.range(), 256);

        let graph = map.range(0x1000, 4096, 8);
        assert_eq!(graph.len(), 8);
        assert_eq!(graph.first().copied(), Some(0), "starts flat");
        assert_eq!(graph.last().copied(), Some(255), "ends at the ceiling");
    }

    #[test]
    fn a_range_smaller_than_one_window_still_graphs() {
        let blob = Blob::new(vec![0u8; 512]);
        let map = scan(&blob, blob.range(), 256);
        let graph = map.range(0x1000, 16, 8);
        assert_eq!(
            graph.len(),
            8,
            "a short region fills its columns rather than vanishing"
        );
    }

    #[test]
    fn a_range_outside_the_map_graphs_nothing() {
        let blob = Blob::new(vec![0u8; 512]);
        let map = scan(&blob, blob.range(), 256);
        assert!(map.range(0x9000, 256, 8).is_empty());
    }

    #[test]
    fn lookup_by_address() {
        let blob = Blob::new(vec![0u8; 512]);
        let map = scan(&blob, blob.range(), 256);
        assert_eq!(map.at(Va(0x1000)), Some(0));
        assert_eq!(map.at(Va(0x1100)), Some(0));
        assert_eq!(map.at(Va(0x900)), None, "before the region");
    }

    #[test]
    fn empty_input_is_harmless() {
        let blob = Blob::new(Vec::new());
        let map = scan(&blob, blob.range(), 256);
        assert!(map.is_empty());
        assert_eq!(map.mean(), 0);
        assert!(map.resample(10).is_empty());
    }
}
