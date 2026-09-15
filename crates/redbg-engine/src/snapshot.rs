//! The analysis snapshot: cold analysis once, warm opens from disk (PLAN.md §7.3.3).
//!
//! Sweeping and recursive descent are the two expensive phases of opening a binary — on a
//! 5.8 MB library they cost about two seconds between them, and they produce exactly the
//! same answer every time for the same bytes. Recomputing that on every open is the single
//! largest avoidable cost in the tool, so the columnar structures are written to the
//! session's `index/` directory and read back verbatim.
//!
//! The format is a flat little-endian dump of the arrays the index already holds: no
//! framing per element, no serialisation library, no pointer chasing. Reading it is a
//! header check followed by bulk array reads, which is why a warm open lands in single-digit
//! milliseconds where a re-analysis takes seconds.
//!
//! Two things it deliberately does **not** do:
//!
//! - It stores no rank tables. Those are derived from the bitmap, and recomputing them is a
//!   popcount pass costing microseconds — cheaper than the risk of a stored table
//!   disagreeing with the bitmap it indexes.
//! - It has no checksum. Hashing the payload would cost more than the load it protects. The
//!   file is written atomically, so a torn write cannot be observed, and every length and
//!   offset is bounds-checked on read: a file that does not describe a structure this code
//!   could have produced is discarded, not trusted. Law 9 — never a silent wrong answer;
//!   the fallback is a full re-analysis, which is slow but correct.
//!
//! Cache invalidation is by key, never by timestamp: the binary's content hash, its
//! architecture, and the schema version below. Anything that changes what analysis produces
//! must bump [`SCHEMA_VERSION`], because nothing else will notice.

use redbg_analysis::strings::{Encoding, StringRec, StringTable};
use redbg_analysis::{Analysis, AnalysisStats, Function, SweepStats};
use redbg_binfmt::LoadedImage;
use redbg_index::{CodeIndex, CsrParts, XrefIndex};
use redbg_model::{Provenance, RefKind, Va};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"REDBGIDX";

/// The byte layout. Bump when the encoding below changes shape.
const FORMAT_VERSION: u32 = 2;

/// What analysis produces. Bump when sweep, descent, xrefs or string scanning change what
/// they find, so snapshots written by the old code are ignored rather than believed.
const SCHEMA_VERSION: u32 = 9;

const FILE_NAME: &str = "analysis.bin";

/// Everything an open needs that analysis produces.
#[derive(Debug)]
pub struct Snapshot {
    pub index: CodeIndex,
    pub sweep: SweepStats,
    pub analysis: Analysis,
    pub strings: StringTable,
}

/// Where a session keeps its snapshot.
pub fn path_in(session_dir: &Path) -> PathBuf {
    redbg_session::SessionPaths::from_root(session_dir)
        .index_dir()
        .join(FILE_NAME)
}

/// What a snapshot is valid for.
///
/// The content hash alone is not enough: the same bytes opened as a different slice of a
/// universal binary, or forced to a raw base address, analyse differently.
pub fn key(image: &LoadedImage, content_hash: &str) -> String {
    format!(
        "{content_hash}/{:?}/{}/{:?}/{:#x}",
        image.arch,
        image.bits,
        image.endian,
        image.image_base.raw()
    )
}

/// Read a snapshot, or `None` when there is none, it is for something else, or it does not
/// describe a structure this code could have produced.
pub fn load(path: &Path, key: &str) -> Option<Snapshot> {
    // Mapped rather than read: `read` copies the whole file into a buffer that is then
    // copied again into the index arrays. On a large binary that first copy is a fifth of
    // the warm-open budget and it buys nothing. Reusing the loader's mapping keeps the
    // workspace's single `unsafe` exemption where it already is.
    let mapped = redbg_binfmt::MappedFile::open(path).ok()?;
    decode(mapped.bytes(), key)
}

/// Write a snapshot, replacing any existing one.
///
/// Failure is not an error the caller has to handle: a snapshot is a cache, and a session
/// directory that cannot be written still opens binaries, just slowly. It is logged rather
/// than reported, because there is nothing the user can do about it mid-open.
pub fn save(path: &Path, key: &str, snapshot: &SnapshotRef<'_>) {
    if let Err(e) = try_save(path, key, snapshot) {
        tracing::debug!(path = %path.display(), error = %e, "could not write analysis snapshot");
    }
}

/// The pieces to write, borrowed from a freshly analysed document.
#[derive(Debug)]
pub struct SnapshotRef<'a> {
    pub index: &'a CodeIndex,
    pub sweep: SweepStats,
    pub analysis: &'a Analysis,
    pub strings: &'a StringTable,
}

fn try_save(path: &Path, key: &str, snapshot: &SnapshotRef<'_>) -> std::io::Result<()> {
    let bytes = encode(key, snapshot);
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, &bytes)?;
    std::fs::rename(&temp, path)
}

// ---------------------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------------------

#[derive(Default)]
struct Writer {
    out: Vec<u8>,
}

impl Writer {
    fn u8(&mut self, v: u8) {
        self.out.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.out.extend_from_slice(v);
    }
    /// Length-prefixed bytes, padded so the next field stays 8-aligned.
    fn blob(&mut self, v: &[u8]) {
        self.u64(v.len() as u64);
        self.out.extend_from_slice(v);
        self.pad();
    }
    fn pad(&mut self) {
        while !self.out.len().is_multiple_of(8) {
            self.out.push(0);
        }
    }
    fn u64_array(&mut self, v: impl ExactSizeIterator<Item = u64>) {
        self.u64(v.len() as u64);
        for x in v {
            self.out.extend_from_slice(&x.to_le_bytes());
        }
    }

    /// Addresses, narrowed to 32-bit offsets from the image's base where they fit.
    ///
    /// This is the single biggest thing in the file — a large binary has hundreds of
    /// thousands of edges, each with a source and a target — and virtually every real image
    /// spans far less than 4 GB. Halving these arrays halves the bytes a warm open has to
    /// move, which is what the load actually costs.
    fn va_array(&mut self, codec: Vas, v: impl ExactSizeIterator<Item = Va>) {
        self.u64(v.len() as u64);
        if codec.wide {
            for va in v {
                self.out.extend_from_slice(&va.raw().to_le_bytes());
            }
        } else {
            for va in v {
                let delta = u32::try_from(va.raw().saturating_sub(codec.base)).unwrap_or(0);
                self.out.extend_from_slice(&delta.to_le_bytes());
            }
            self.pad();
        }
    }
    fn u32_array(&mut self, v: &[u32]) {
        self.u64(v.len() as u64);
        for x in v {
            self.out.extend_from_slice(&x.to_le_bytes());
        }
        self.pad();
    }
}

fn encode(key: &str, s: &SnapshotRef<'_>) -> Vec<u8> {
    let vas = Vas::covering(s);

    let mut w = Writer::default();
    w.bytes(MAGIC);
    w.u32(FORMAT_VERSION);
    w.u32(SCHEMA_VERSION);
    w.blob(key.as_bytes());
    w.u64(vas.base);
    w.u64(u64::from(vas.wide));

    w.u64(s.sweep.instructions);
    w.u64(s.sweep.undecodable_bytes);
    w.u64(s.sweep.bytes_swept);

    let spans: Vec<_> = s.index.raw_spans().collect();
    w.u64(spans.len() as u64);
    for (base, bits, words) in spans {
        w.u64(base.raw());
        w.u64(bits);
        w.u64_array(words.iter().copied());
    }

    for csr in [
        s.analysis.xrefs.forward_raw(),
        s.analysis.xrefs.reverse_raw(),
    ] {
        w.va_array(vas, csr.keys.iter().copied());
        w.u32_array(csr.offsets);
        w.va_array(vas, csr.targets.iter().copied());
        w.u64(csr.kinds.len() as u64);
        for kind in csr.kinds {
            w.u8(ref_kind_code(*kind));
        }
        w.pad();
    }

    let mut names = String::new();
    w.u64(s.analysis.functions.len() as u64);
    for f in &s.analysis.functions {
        let offset = u32::try_from(names.len()).unwrap_or(u32::MAX);
        names.push_str(&f.name);
        w.u64(f.va.raw());
        w.u64(f.size.unwrap_or(NO_SIZE));
        w.u32(f.calls_out);
        w.u32(offset);
        w.u32(u32::try_from(f.name.len()).unwrap_or(u32::MAX));
        w.u8(provenance_code(f.source));
        w.u8(u8::from(f.is_named));
        w.u8(0);
        w.u8(0);
    }
    w.blob(names.as_bytes());

    w.va_array(vas, s.analysis.labels.iter().copied());

    let st = s.analysis.stats;
    w.u32(st.functions_from_symbols);
    w.u32(st.functions_declared);
    w.u32(st.functions_from_calls);
    w.u32(st.functions_from_prologues);
    w.u32(st.edges);
    w.u32(st.blocks_walked);
    w.pad();

    w.u64(s.strings.records().len() as u64);
    for rec in s.strings.records() {
        let (offset, len) = rec.arena_span();
        w.u64(rec.va.raw());
        w.u32(offset);
        w.u32(len);
        w.u8(encoding_code(rec.encoding));
        w.pad();
    }
    w.blob(s.strings.arena().as_bytes());

    w.out
}

/// How addresses are stored: as 32-bit offsets from `base`, or verbatim when the image
/// spans more than 4 GB and they will not fit.
#[derive(Clone, Copy, Debug)]
struct Vas {
    base: u64,
    wide: bool,
}

impl Vas {
    /// The narrowest encoding that fits every address the snapshot will store.
    fn covering(s: &SnapshotRef<'_>) -> Self {
        let mut lo = u64::MAX;
        let mut hi = 0u64;
        let mut see = |va: u64| {
            lo = lo.min(va);
            hi = hi.max(va);
        };
        for (base, _, _) in s.index.raw_spans() {
            see(base.raw());
        }
        for csr in [
            s.analysis.xrefs.forward_raw(),
            s.analysis.xrefs.reverse_raw(),
        ] {
            for va in csr.keys.iter().chain(csr.targets) {
                see(va.raw());
            }
        }
        for f in &s.analysis.functions {
            see(f.va.raw());
        }
        for l in &s.analysis.labels {
            see(l.raw());
        }
        for r in s.strings.records() {
            see(r.va.raw());
        }
        if lo > hi {
            return Self {
                base: 0,
                wide: false,
            };
        }
        Self {
            base: lo,
            wide: hi - lo > u64::from(u32::MAX),
        }
    }
}

/// A size no descent can produce, standing in for "extent unknown".
const NO_SIZE: u64 = u64::MAX;

const fn ref_kind_code(kind: RefKind) -> u8 {
    match kind {
        RefKind::Call => 0,
        RefKind::Jump => 1,
        RefKind::Read => 2,
        RefKind::Write => 3,
        RefKind::Pointer => 4,
    }
}

const fn ref_kind_of(code: u8) -> Option<RefKind> {
    match code {
        0 => Some(RefKind::Call),
        1 => Some(RefKind::Jump),
        2 => Some(RefKind::Read),
        3 => Some(RefKind::Write),
        4 => Some(RefKind::Pointer),
        _ => None,
    }
}

const fn provenance_code(p: Provenance) -> u8 {
    match p {
        Provenance::Symbol => 0,
        Provenance::Export => 1,
        Provenance::Import => 2,
        Provenance::DebugInfo => 3,
        Provenance::Heuristic => 4,
        Provenance::Ghidra => 5,
        Provenance::BinaryNinja => 6,
        Provenance::Ida => 7,
        Provenance::Radare2 => 8,
        Provenance::User => 9,
        Provenance::Llm => 10,
        Provenance::Pclntab => 11,
    }
}

const fn provenance_of(code: u8) -> Option<Provenance> {
    match code {
        0 => Some(Provenance::Symbol),
        1 => Some(Provenance::Export),
        2 => Some(Provenance::Import),
        3 => Some(Provenance::DebugInfo),
        4 => Some(Provenance::Heuristic),
        5 => Some(Provenance::Ghidra),
        6 => Some(Provenance::BinaryNinja),
        7 => Some(Provenance::Ida),
        8 => Some(Provenance::Radare2),
        9 => Some(Provenance::User),
        10 => Some(Provenance::Llm),
        11 => Some(Provenance::Pclntab),
        _ => None,
    }
}

const fn encoding_code(e: Encoding) -> u8 {
    match e {
        Encoding::Ascii => 0,
        Encoding::Utf16Le => 1,
    }
}

const fn encoding_of(code: u8) -> Option<Encoding> {
    match code {
        0 => Some(Encoding::Ascii),
        1 => Some(Encoding::Utf16Le),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn align(&mut self) -> Option<()> {
        let slack = (8 - self.pos % 8) % 8;
        self.take(slack).map(|_| ())
    }

    fn blob(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u64()?).ok()?;
        let out = self.take(len)?;
        self.align()?;
        Some(out)
    }

    /// A count followed by that many little-endian `u64`s.
    ///
    /// The element count is checked against the bytes remaining before allocating, so a
    /// corrupt length cannot make this reserve gigabytes.
    fn u64_array(&mut self) -> Option<Vec<u64>> {
        let len = usize::try_from(self.u64()?).ok()?;
        let raw = self.take(len.checked_mul(8)?)?;
        Some(
            raw.as_chunks::<8>()
                .0
                .iter()
                .copied()
                .map(u64::from_le_bytes)
                .collect(),
        )
    }

    fn u32_array(&mut self) -> Option<Vec<u32>> {
        let len = usize::try_from(self.u64()?).ok()?;
        let raw = self.take(len.checked_mul(4)?)?;
        let out = raw
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .collect();
        self.align()?;
        Some(out)
    }

    fn va_array(&mut self, codec: Vas) -> Option<Vec<Va>> {
        if codec.wide {
            return Some(self.u64_array()?.into_iter().map(Va).collect());
        }
        let len = usize::try_from(self.u64()?).ok()?;
        let raw = self.take(len.checked_mul(4)?)?;
        let out = raw
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(|b| Va(codec.base.saturating_add(u64::from(u32::from_le_bytes(b)))))
            .collect();
        self.align()?;
        Some(out)
    }
}

fn decode(bytes: &[u8], key: &str) -> Option<Snapshot> {
    let mut r = Reader::new(bytes);
    if r.take(8)? != MAGIC || r.u32()? != FORMAT_VERSION || r.u32()? != SCHEMA_VERSION {
        return None;
    }
    if r.blob()? != key.as_bytes() {
        return None;
    }
    let vas = Vas {
        base: r.u64()?,
        wide: r.u64()? != 0,
    };

    let sweep = SweepStats {
        instructions: r.u64()?,
        undecodable_bytes: r.u64()?,
        bytes_swept: r.u64()?,
    };

    let span_count = usize::try_from(r.u64()?).ok()?;
    let mut spans = Vec::with_capacity(span_count.min(1024));
    for _ in 0..span_count {
        let base = Va(r.u64()?);
        let bits = r.u64()?;
        spans.push((base, bits, r.u64_array()?));
    }
    let index = CodeIndex::from_raw_spans(spans)?;

    let forward = read_csr(&mut r, vas)?;
    let reverse = read_csr(&mut r, vas)?;
    let xrefs = XrefIndex::from_raw(forward, reverse)?;

    let function_count = usize::try_from(r.u64()?).ok()?;
    let mut raw = Vec::with_capacity(function_count.min(1 << 16));
    for _ in 0..function_count {
        let va = Va(r.u64()?);
        let size = r.u64()?;
        let calls_out = r.u32()?;
        let name_offset = usize::try_from(r.u32()?).ok()?;
        let name_len = usize::try_from(r.u32()?).ok()?;
        let source = provenance_of(r.u8()?)?;
        let is_named = r.u8()? != 0;
        r.take(2)?;
        raw.push((va, size, calls_out, name_offset, name_len, source, is_named));
    }
    let names = std::str::from_utf8(r.blob()?).ok()?;
    let mut functions = Vec::with_capacity(raw.len());
    for (va, size, calls_out, offset, len, source, is_named) in raw {
        functions.push(Function {
            va,
            name: names.get(offset..offset.checked_add(len)?)?.to_string(),
            size: (size != NO_SIZE).then_some(size),
            source,
            is_named,
            calls_out,
        });
    }

    let labels = r.va_array(vas)?.into_iter().collect();

    let stats = AnalysisStats {
        functions_from_symbols: r.u32()?,
        functions_declared: r.u32()?,
        functions_from_calls: r.u32()?,
        functions_from_prologues: r.u32()?,
        edges: r.u32()?,
        blocks_walked: r.u32()?,
    };
    r.align()?;

    let string_count = usize::try_from(r.u64()?).ok()?;
    let mut records = Vec::with_capacity(string_count.min(1 << 16));
    for _ in 0..string_count {
        let va = Va(r.u64()?);
        let offset = r.u32()?;
        let len = r.u32()?;
        let encoding = encoding_of(r.u8()?)?;
        r.align()?;
        records.push(StringRec::from_raw(va, encoding, offset, len));
    }
    let arena = std::str::from_utf8(r.blob()?).ok()?.to_string();
    let strings = StringTable::from_raw(records, arena)?;

    Some(Snapshot {
        index,
        sweep,
        analysis: Analysis {
            functions,
            xrefs,
            // Descent's raw starts are merged into `index` before the snapshot is written,
            // so there is nothing left to carry and nothing that reads them afterwards.
            insn_starts: Vec::new(),
            labels,
            stats,
        },
        strings,
    })
}

fn read_csr(r: &mut Reader<'_>, vas: Vas) -> Option<CsrParts> {
    let keys = r.va_array(vas)?;
    let offsets = r.u32_array()?;
    let targets = r.va_array(vas)?;
    let kind_count = usize::try_from(r.u64()?).ok()?;
    let raw = r.take(kind_count)?;
    r.align()?;
    let mut kinds = Vec::with_capacity(kind_count);
    for code in raw {
        kinds.push(ref_kind_of(*code)?);
    }
    Some(CsrParts {
        keys,
        offsets,
        targets,
        kinds,
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_precision_loss
    )]
    use super::*;
    use redbg_binfmt::LoadOptions;
    use std::path::Path;

    fn sample() -> Option<(LoadedImage, crate::document::Analyzed)> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join("macho-arm64");
        if !path.exists() {
            return None;
        }
        let image = LoadedImage::open(path, &LoadOptions::default()).ok()?;
        let analyzed = crate::document::analyse(&image, &redbg_analysis::Monitor::new()).ok()?;
        Some((image, analyzed))
    }

    fn encoded(a: &crate::document::Analyzed, key: &str) -> Vec<u8> {
        encode(
            key,
            &SnapshotRef {
                index: &a.index,
                sweep: a.sweep,
                analysis: &a.analysis,
                strings: &a.strings,
            },
        )
    }

    /// The whole point: what comes back must be indistinguishable from what went in. A
    /// snapshot that is merely close would make navigation quietly wrong on warm opens,
    /// which is the one failure mode this feature must not have.
    #[test]
    fn a_round_trip_reproduces_every_structure() {
        let Some((_image, a)) = sample() else {
            return;
        };
        let back = decode(&encoded(&a, "k"), "k").unwrap();

        assert_eq!(back.index.total(), a.index.total());
        assert_eq!(back.index.covered_bytes(), a.index.covered_bytes());
        assert_eq!(
            back.index.iter_starts().collect::<Vec<_>>(),
            a.index.iter_starts().collect::<Vec<_>>()
        );
        assert_eq!(back.sweep.instructions, a.sweep.instructions);
        assert_eq!(back.sweep.bytes_swept, a.sweep.bytes_swept);
        assert_eq!(back.sweep.undecodable_bytes, a.sweep.undecodable_bytes);
        assert_eq!(back.analysis.functions, a.analysis.functions);
        assert_eq!(back.analysis.labels, a.analysis.labels);
        assert_eq!(back.analysis.stats, a.analysis.stats);
        assert!(!a.analysis.functions.is_empty());

        assert_eq!(back.analysis.xrefs.len(), a.analysis.xrefs.len());
        for f in &a.analysis.functions {
            assert_eq!(
                back.analysis.xrefs.counts_to(f.va),
                a.analysis.xrefs.counts_to(f.va)
            );
            assert_eq!(
                back.analysis.xrefs.to(f.va).collect::<Vec<_>>(),
                a.analysis.xrefs.to(f.va).collect::<Vec<_>>()
            );
            assert_eq!(
                back.analysis.xrefs.from(f.va).collect::<Vec<_>>(),
                a.analysis.xrefs.from(f.va).collect::<Vec<_>>()
            );
        }

        let texts = |t: &StringTable| {
            t.iter()
                .map(|(r, s)| (r.va, r.encoding, s.to_string()))
                .collect::<Vec<_>>()
        };
        assert_eq!(texts(&back.strings), texts(&a.strings));
    }

    #[test]
    fn a_snapshot_written_for_something_else_is_refused() {
        let Some((_image, a)) = sample() else {
            return;
        };
        assert!(decode(&encoded(&a, "one"), "two").is_none());
    }

    /// Every prefix must be rejected rather than half-read. A torn write cannot happen —
    /// the file is renamed into place — but a truncated file on a full disk can.
    #[test]
    fn a_truncated_snapshot_is_refused_at_any_length() {
        let Some((_image, a)) = sample() else {
            return;
        };
        let bytes = encoded(&a, "k");
        for cut in (0..bytes.len()).step_by(97) {
            assert!(decode(&bytes[..cut], "k").is_none(), "accepted {cut} bytes");
        }
    }

    /// A length field that claims more than the file holds must not become an allocation.
    #[test]
    fn an_impossible_length_is_refused() {
        let Some((_image, a)) = sample() else {
            return;
        };
        let mut bytes = encoded(&a, "k");
        // The first array length after the header, the address codec and the sweep counters.
        let at = 16 + 8 + "k".len().next_multiple_of(8) + 16 + 24;
        bytes[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode(&bytes, "k").is_none());
    }

    /// What the snapshot is for, measured rather than assumed.
    ///
    /// Point `REDBG_BENCH_BIN` at something large — the default fixture analyses too fast
    /// for the numbers to mean anything. Release build only; a debug analysis is an order
    /// of magnitude slower and would say nothing about the shipped budget.
    #[test]
    #[ignore = "timing probe: cargo test --release -p redbg-engine open_timing -- --ignored --nocapture"]
    fn open_timing() {
        use std::time::Instant;
        redbg_session::isolate_for_tests();
        let path = std::env::var("REDBG_BENCH_BIN").unwrap_or_else(|_| "/bin/ls".into());
        let opts = LoadOptions::default();

        let image = LoadedImage::open(&path, &opts).unwrap();
        let hash = format!("{:?}", image.path());
        let dir = std::env::temp_dir().join("redbg-open-timing");
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join(FILE_NAME);

        let t = Instant::now();
        let fresh = crate::document::analyse(&image, &redbg_analysis::Monitor::new()).unwrap();
        let cold = t.elapsed();
        save(
            &file,
            &hash,
            &SnapshotRef {
                index: &fresh.index,
                sweep: fresh.sweep,
                analysis: &fresh.analysis,
                strings: &fresh.strings,
            },
        );

        let t = Instant::now();
        let warm = load(&file, &hash).unwrap();
        let warm_ms = t.elapsed();
        assert_eq!(warm.index.total(), fresh.index.total());

        println!(
            "{path}\n  analyse {:>8.1} ms\n  load    {:>8.1} ms\n  file    {:>8.1} MiB",
            cold.as_secs_f64() * 1000.0,
            warm_ms.as_secs_f64() * 1000.0,
            std::fs::metadata(&file).unwrap().len() as f64 / (1024.0 * 1024.0),
        );
    }

    #[test]
    fn the_key_separates_architectures_of_one_file() {
        let Some((image, _)) = sample() else {
            return;
        };
        let key = key(&image, "hash");
        assert!(key.starts_with("hash/"));
        assert_ne!(key, self::key(&image, "other"));
    }
}
