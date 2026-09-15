//! An open binary, and the queries that can be asked of it.
//!
//! This is the layer both frontends talk to (PLAN.md §3 Law 1). The TUI and the CLI must be
//! able to ask the same questions and get the same answers; anything either one computes for
//! itself is a bug waiting for the two to disagree.

use crate::search::{Hit, SearchResults, find_bytes};
use redbg_analysis::{Monitor, SweepStats};
use redbg_binfmt::{LoadOptions, LoadedImage};
use redbg_disasm::{CapstoneDecoder, Decoder, decode_all};
use redbg_index::{CodeIndex, CodeIndexBuilder};
use redbg_model::{
    Arch, ErrorCode, FieldInstance, Instruction, MemorySource, RedbgError, Result, Section, Symbol,
    Va,
};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};

/// Bytes as a hex string, for a mark's text.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// Read back [`hex`].
fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<char> = text.chars().collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = pair.first()?.to_digit(16)?;
            let lo = pair.get(1)?.to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// One loaded binary.
pub struct Document {
    image: LoadedImage,
    decoder: CapstoneDecoder,
    index: CodeIndex,
    sweep: SweepStats,
    analysis: redbg_analysis::Analysis,
    strings: redbg_analysis::StringTable,
    session: Option<redbg_session::SessionDb>,
    session_dir: Option<PathBuf>,
    marks: redbg_model::Marks,
    types: redbg_model::TypeStore,
    session_warning: Option<String>,
    carve: Option<Vec<redbg_extern::Finding>>,
    entropy: Option<redbg_analysis::EntropyMap>,
    undo_stack: Vec<Change>,
    redo_stack: Vec<Change>,
    /// Names set aside by a swap, so swapping again restores them.
    swapped: std::collections::BTreeMap<u64, String>,
    /// Indices of the symbols that have an address, ascending by it.
    ///
    /// The status bar names the nearest symbol to the cursor on every frame, which over a
    /// symbol table the size of a Go binary's is a scan worth doing once rather than sixty
    /// times a second. Built on first use, because most sessions never ask.
    symbol_order: std::sync::OnceLock<Vec<u32>>,
}

/// One annotation change, and what it replaced.
#[derive(Clone, Debug)]
struct Change {
    va: Va,
    kind: redbg_model::MarkKind,
    /// The text before the change, or `None` when there was nothing there.
    previous: Option<String>,
}

/// How many annotation changes are kept for undo.
const MAX_UNDO: usize = 256;

/// Returned when entropy has not been computed, so the accessor can hand back a reference.
static EMPTY_ENTROPY: std::sync::LazyLock<redbg_analysis::EntropyMap> =
    std::sync::LazyLock::new(redbg_analysis::EntropyMap::default);

/// Where the cursor's last position is filed in the session's state table.
const CURSOR_KEY: &str = "cursor";

/// How far a function with no known extent is assumed to reach.
const UNKNOWN_EXTENT_LIMIT: u64 = 0x1000;

/// Strings shorter than this are almost always coincidence rather than content.
const MIN_STRING_LEN: usize = 4;
/// A cap, so a pathological input cannot exhaust memory before the first frame.
const MAX_STRINGS: usize = 500_000;

/// What a cold analysis produces, and what the snapshot stores.
pub(crate) struct Analyzed {
    pub(crate) index: CodeIndex,
    pub(crate) sweep: SweepStats,
    pub(crate) analysis: redbg_analysis::Analysis,
    pub(crate) strings: redbg_analysis::StringTable,
}

/// Analyse from scratch and leave a snapshot behind for the next open.
fn analyse_and_save(
    image: &LoadedImage,
    path: Option<&Path>,
    key: &str,
    monitor: &Monitor,
) -> Result<Analyzed> {
    let fresh = analyse(image, monitor)?;
    if let Some(path) = path {
        crate::snapshot::save(
            path,
            key,
            &crate::snapshot::SnapshotRef {
                index: &fresh.index,
                sweep: fresh.sweep,
                analysis: &fresh.analysis,
                strings: &fresh.strings,
            },
        );
    }
    Ok(fresh)
}

/// Run the analysis tiers from scratch (PLAN.md §7.5). Seconds on a large binary, which is
/// why the result is snapshotted.
///
/// T3 runs alongside T2 rather than after it: string extraction reads data sections and
/// descent reads code, so they contend for nothing, and on a large binary T3 finishes long
/// before T2 does. T1 has to come first — descent merges into the bitmap the sweep built.
pub(crate) fn analyse(image: &LoadedImage, monitor: &Monitor) -> Result<Analyzed> {
    // Sweep the executable ranges so navigation is exact from the first frame. The sweep
    // uses its own detail-free decoder, because it needs only instruction lengths and
    // turning detail off roughly doubles its throughput.
    let executable = image.executable_ranges();
    let (swept, sweep) = redbg_analysis::sweep_parallel(
        image,
        image.arch,
        image.endian,
        &executable,
        redbg_analysis::default_budget(image.arch),
        monitor,
    )
    .ok_or_else(cancelled)?;

    // T2: follow control flow to find the functions the symbol table does not declare, and
    // build the reference graph. This is what makes a stripped binary navigable — /bin/ls
    // on macOS declares exactly one symbol.
    let (analysis, strings) = std::thread::scope(|scope| {
        let strings = scope.spawn(|| {
            redbg_analysis::strings::scan_watched(
                image,
                &string_ranges(image),
                MIN_STRING_LEN,
                MAX_STRINGS,
                monitor,
            )
        });
        let analysis = CapstoneDecoder::new(image.arch, image.endian, true).map(|mut d| {
            redbg_analysis::functions::analyze_watched(
                image,
                &mut d,
                &image.symbols,
                image.entry,
                &executable,
                &image.function_starts,
                monitor,
            )
        });
        (analysis, strings.join().ok().flatten())
    });

    let mut analysis = analysis?.ok_or_else(cancelled)?;
    let mut strings = strings.ok_or_else(cancelled)?;

    // T3b: the strings that have no terminator. This has to follow descent rather than run
    // beside it, because what makes them recoverable is knowing which addresses the code
    // refers to — without that a Go or Rust binary's literals are one unbroken run of text.
    let ranges = string_ranges(image);
    let referenced: Vec<redbg_model::Va> = analysis.xrefs.reverse_raw().keys.to_vec();
    strings.merge(redbg_analysis::strings::scan_delimited(
        image,
        &redbg_analysis::strings::Delimited {
            ranges: &ranges,
            referenced: &referenced,
            ptr_size: image.bits / 8,
            endian: image.endian,
            min_len: MIN_STRING_LEN,
            max_strings: MAX_STRINGS,
        },
    ));

    // Merge the starts descent found into the boundary index. Descent is the authority: it
    // follows real control flow, where the sweep only walks forward and can drift into data.
    let mut builder = CodeIndexBuilder::new(&executable);
    for va in swept.iter_starts() {
        builder.mark(va);
    }
    builder.mark_all(analysis.insn_starts.drain(..));

    Ok(Analyzed {
        index: builder.build(),
        sweep,
        analysis,
        strings,
    })
}

fn cancelled() -> redbg_model::RedbgError {
    redbg_model::RedbgError::new(redbg_model::ErrorCode::Cancelled, "analysis cancelled")
}

/// Ranges worth scanning for strings: data sections that are actually present in the file.
///
/// Sections rather than segments, for two reasons. A segment covers the file headers, whose
/// load commands are full of section and library names that are not program strings and
/// would swamp the list. And code sections produce constant false positives, because any
/// stretch of instruction bytes that happens to be printable looks like text.
fn string_ranges(image: &LoadedImage) -> Vec<redbg_model::AddrRange> {
    image
        .sections
        .iter()
        .filter(|s| {
            // `kind` is the reliable test, not `perms`: on Mach-O a section inherits its
            // segment's permissions, so `__cstring` reports as executable purely because it
            // lives inside `__TEXT`.
            s.kind != redbg_model::SectionKind::Code && s.file_size > 0 && s.size > 0
        })
        .map(|s| redbg_model::AddrRange::new(s.va, s.size.min(s.file_size)))
        .collect()
}

impl std::fmt::Debug for Document {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Document")
            .field("path", &self.image.path())
            .field("arch", &self.image.arch)
            .finish_non_exhaustive()
    }
}

impl Document {
    /// How many instructions one search may decode before it gives up and says so.
    ///
    /// Law 3: nothing blocks the render. Streaming disassembly is fast but not free, and a
    /// query with no matches would otherwise walk a 200 MB firmware image to the end. The
    /// honest answer at that point is "I stopped looking", not silence.
    const SEARCH_BUDGET: usize = 2_000_000;

    /// How far back "what set this register" will look.
    ///
    /// Generous for a function and bounded for a listing: without it, a register that is
    /// never written would walk to the start of the section on every keypress.
    const DATAFLOW_LIMIT: usize = 4096;

    /// How often a running search asks whether it has been cancelled.
    const CANCEL_CHECK: usize = 4096;

    /// Open a binary: parse it, map it, and build an empty index over its code.
    ///
    /// The index is populated by the sweep, which is a later phase. Until then navigation
    /// falls back to decoding forward from a known address, which is correct but slower —
    /// and, importantly, never silently wrong.
    /// Open without touching the session store.
    ///
    /// Annotations live only as long as the `Document`. Useful for a one-shot query that
    /// should leave no trace, and for tests — which otherwise share a session directory
    /// with every other test opening the same fixture, and each other's marks with it.
    pub fn open_ephemeral(path: impl AsRef<Path>, options: &LoadOptions) -> Result<Self> {
        let mut doc = Self::open(path, options)?;
        doc.session = None;
        doc.session_dir = None;
        doc.marks = redbg_model::Marks::default();
        doc.types = redbg_model::TypeStore::default();
        doc.undo_stack.clear();
        doc.redo_stack.clear();
        Ok(doc)
    }

    pub fn open(path: impl AsRef<Path>, options: &LoadOptions) -> Result<Self> {
        Self::open_watched(path, options, &Monitor::new())
    }

    /// Open with a watcher: analysis reports its tiers' progress into `monitor` and stops
    /// when `monitor` is cancelled, in which case this returns `ErrorCode::Cancelled`.
    ///
    /// A warm open does no analysis at all — the snapshot is read back whole — so every tier
    /// reports finished immediately rather than flashing a bar nobody can see, and there is
    /// nothing for a cancel to stop.
    pub fn open_watched(
        path: impl AsRef<Path>,
        options: &LoadOptions,
        monitor: &Monitor,
    ) -> Result<Self> {
        let mut image = LoadedImage::open(path, options)?;
        // A stripped Go binary declares almost no symbols but still carries the runtime's
        // own function table. Merging it before analysis is what lets descent name what it
        // finds, rather than leaving a listing of `sub_*` next to a table full of names.
        image.add_symbols(redbg_analysis::golang::recovered_symbols(&image));
        let decoder = CapstoneDecoder::new(image.arch, image.endian, true)?;

        // The session store is keyed by the binary's content hash, so marks follow the file
        // when it moves or is renamed. A store that cannot be opened is reported once and
        // the session then runs in memory: losing bookmarks is bad, but refusing to open
        // the binary at all because a directory is read-only would be worse.
        //
        // Opened before analysis rather than after, because the session directory is also
        // where the analysis snapshot lives.
        let (session, session_dir, marks, session_warning) = open_session(&image);

        let snapshot_key = crate::snapshot::key(&image, &content_hash(&image));
        let snapshot_path = session_dir.as_deref().map(crate::snapshot::path_in);
        let cached = snapshot_path
            .as_deref()
            .and_then(|p| crate::snapshot::load(p, &snapshot_key));

        let Analyzed {
            index,
            sweep,
            analysis,
            strings,
        } = if let Some(s) = cached {
            monitor.finish_all();
            Analyzed {
                index: s.index,
                sweep: s.sweep,
                analysis: s.analysis,
                strings: s.strings,
            }
        } else {
            analyse_and_save(&image, snapshot_path.as_deref(), &snapshot_key, monitor)?
        };

        // Types are user work, loaded with the rest of the session; an unreadable store is
        // an empty one, consistent with how marks degrade.
        let types = session
            .as_ref()
            .and_then(|db| db.load_types().ok())
            .unwrap_or_default();

        Ok(Self {
            image,
            decoder,
            index,
            sweep,
            analysis,
            strings,
            session,
            session_dir,
            marks,
            types,
            session_warning,
            carve: None,
            entropy: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            swapped: std::collections::BTreeMap::new(),
            symbol_order: std::sync::OnceLock::new(),
        })
    }

    /// Remember where the cursor was left, so reopening this binary lands there.
    ///
    /// The rest of a session is written as it is made — a mark reaches the database the
    /// moment it is typed — so this is the one thing a close has to put away. Failing to
    /// write it is not worth reporting: the next open starts at the entry point, which is
    /// where it started before there was anything to remember.
    pub fn remember_cursor(&self, va: Va) {
        if let Some(db) = &self.session {
            let _ = db.set_state(CURSOR_KEY, &format!("{:#x}", va.raw()));
        }
    }

    /// Where the cursor was when this binary was last closed.
    pub fn last_cursor(&self) -> Option<Va> {
        let text = self.session.as_ref()?.state(CURSOR_KEY)?;
        let raw = u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()?;
        // A remembered address in a binary that has since changed shape is not an error,
        // it is simply stale — and opening somewhere unmapped would be worse than the
        // entry point.
        self.is_mapped(Va::new(raw)).then_some(Va::new(raw))
    }

    /// Where a provider may keep its working files for this session.
    /// Throw away everything derived from the binary, keeping everything the user made.
    ///
    /// What "re-analyse" means: the analysis snapshot, the cached pseudocode, the cached
    /// carve results and the decompiler's scratch directory all go, because all of them can
    /// be produced again from the file. Marks and types stay, because they cannot —
    /// they are the reason the session exists.
    ///
    /// Extracted files are left alone. They are output the user asked for rather than a
    /// cache, and a button that quietly deleted them would be a trap.
    pub fn clear_derived(&self) -> Result<()> {
        if let Some(db) = &self.session {
            db.clear_derived()?;
        }
        let Some(dir) = &self.session_dir else {
            return Ok(());
        };
        let _ = std::fs::remove_file(crate::snapshot::path_in(dir));
        let _ = std::fs::remove_dir_all(dir.join("decompiler"));
        let _ = std::fs::remove_dir_all(redbg_session::SessionPaths::from_root(dir).ghidra_dir());
        Ok(())
    }

    pub fn work_dir(&self) -> PathBuf {
        self.session_dir.clone().unwrap_or_else(std::env::temp_dir)
    }

    /// Count the bytes this binary's session occupies on disk, on a worker, handing back
    /// where the answer will land.
    ///
    /// `None` when there is no session — which is a different thing from an empty one, and
    /// the header should say so rather than showing a confident zero.
    ///
    /// On a worker because the count is a directory walk, and a session that has extracted
    /// a filesystem image holds tens of thousands of files. Doing that on the loop that
    /// reads input stalls every keystroke that arrives during it (Law 3).
    pub fn session_size_worker(&self) -> Option<Receiver<u64>> {
        let dir = self.session_dir.clone()?;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(redbg_session::SessionPaths::from_root(&dir).size_on_disk());
        });
        Some(rx)
    }

    /// This binary's session directory, if it has one.
    ///
    /// `None` for a document opened without a session store, where annotations live only as
    /// long as the process.
    pub fn session_dir(&self) -> Option<&Path> {
        self.session_dir.as_deref()
    }

    /// Every reference touching `va`, in both directions, ordered by address.
    ///
    /// Incoming references belong to the address itself. Outgoing ones belong to the
    /// *instructions inside a function*, not to its entry, so when `va` starts a function
    /// this collects the whole body's calls — which is what "this function has 16 outgoing
    /// references" means when the panel says so.
    pub fn references(&self, va: Va, limit: usize) -> Vec<Reference> {
        self.references_capped(va, limit).0
    }

    /// References to and from `va`, at most `limit` of them, and how many more there are.
    ///
    /// The count matters because the cap is not a detail: a function with two hundred
    /// callers shown as thirty-two looks like a function with thirty-two callers. Anything
    /// that truncates has to say so (Law 9), so the caller gets the number it dropped.
    pub fn references_capped(&self, va: Va, limit: usize) -> (Vec<Reference>, usize) {
        let mut out: Vec<Reference> = self
            .analysis
            .xrefs
            .to(va)
            .map(|r| Reference {
                addr: r.addr,
                kind: r.kind,
                direction: Direction::In,
            })
            .collect();

        let body = self
            .function_starting_at(va)
            .map(|f| (f.va, f.va.offset(f.size.unwrap_or(UNKNOWN_EXTENT_LIMIT))));
        match body {
            Some((start, end)) => out.extend(
                self.analysis
                    .xrefs
                    .from_range(start, end)
                    // A jump landing inside the same function is control flow, not an
                    // outgoing reference. Listing every loop head buries the calls that
                    // actually leave, which are the ones worth following.
                    .filter(|(_, r)| r.addr.raw() < start.raw() || r.addr.raw() >= end.raw())
                    .map(|(_, r)| Reference {
                        addr: r.addr,
                        kind: r.kind,
                        direction: Direction::Out,
                    }),
            ),
            None => out.extend(self.analysis.xrefs.from(va).map(|r| Reference {
                addr: r.addr,
                kind: r.kind,
                direction: Direction::Out,
            })),
        }

        out.sort_by_key(|r| (r.addr.raw(), r.direction as u8));
        out.dedup_by_key(|r| (r.addr.raw(), r.direction as u8, r.kind as u8));
        let hidden = out.len().saturating_sub(limit);
        out.truncate(limit);
        (out, hidden)
    }

    /// How many references touch `va` in both directions.
    pub fn reference_count(&self, va: Va) -> usize {
        self.references(va, usize::MAX).len()
    }

    /// Decompilations already cached for this binary and tool version.
    ///
    /// Read at startup so a session that has decompiled once never pays for it again: the
    /// result is deterministic for a fixed binary and tool, so nothing expires on a timer.
    pub fn cached_pseudocode(
        &self,
        provider: &str,
        version: &str,
    ) -> Vec<redbg_session::CachedCode> {
        self.session
            .as_ref()
            .and_then(|db| db.load_pseudocode(provider, version).ok())
            .unwrap_or_default()
    }

    /// Write decompilations through to the session store.
    ///
    /// The error is returned rather than dropped. Decompiling is the slowest thing redbg
    /// does, and a cache write that fails quietly means paying for it again on every open
    /// with nothing on screen to say why (Law 8).
    pub fn cache_pseudocode(
        &mut self,
        provider: &str,
        version: &str,
        entries: &[redbg_session::CachedCode],
    ) -> Result<()> {
        match self.session.as_mut() {
            Some(db) => db.save_pseudocode(provider, version, entries),
            None => Ok(()),
        }
    }

    /// Embedded files binwalk found, scanned on first request and then cached.
    pub fn carve(&mut self) -> Result<&[redbg_extern::Finding]> {
        if self.carve.is_none() {
            let work = self.work_dir().join("carve");
            let found = redbg_extern::Binwalk::discover().scan(self.image.path(), &work)?;
            self.carve = Some(found);
        }
        Ok(self.carve.as_deref().unwrap_or_default())
    }

    /// What has already been carved, without starting a scan.
    pub fn carved(&self) -> Option<&[redbg_extern::Finding]> {
        self.carve.as_deref()
    }

    /// Entropy across the whole file, computed once.
    ///
    /// Indexed by **file offset**, which is what carving speaks: binwalk reports offsets,
    /// and most of a firmware image is never mapped to an address at all.
    pub fn entropy(&mut self) -> &redbg_analysis::EntropyMap {
        if self.entropy.is_none() {
            self.entropy = Some(redbg_analysis::entropy::scan_bytes(
                self.image.file_bytes(),
                256,
            ));
        }
        self.entropy.as_ref().unwrap_or(&EMPTY_ENTROPY)
    }

    /// The file a decompiler should be given.
    ///
    /// For a universal binary this is **not** the original file. Handing Ghidra a fat
    /// Mach-O lets it pick a slice, and it picks the first — so on an Apple Silicon machine
    /// it analyses the `x86_64` half while redbg shows arm64. Every address then disagrees,
    /// which looks like the decompiler drifting out of step rather than decompiling a
    /// different program.
    ///
    /// Writing the selected slice out once per session costs a few megabytes and makes the
    /// two agree by construction.
    pub fn decompiler_input(&self, work_dir: &Path) -> Result<PathBuf> {
        let Some(slice) = self.selected_slice() else {
            return Ok(self.image.path().to_path_buf());
        };
        std::fs::create_dir_all(work_dir)
            .map_err(|e| redbg_model::RedbgError::from(e).with_path(work_dir))?;
        let out = work_dir.join(format!("slice-{}.macho", self.image.arch.as_str()));

        // Written once: the bytes cannot change for a given binary and slice.
        if std::fs::metadata(&out).is_ok_and(|m| m.len() == slice.size) {
            return Ok(out);
        }
        let start = usize::try_from(slice.offset.raw()).unwrap_or(0);
        let len = usize::try_from(slice.size).unwrap_or(0);
        let bytes = self
            .image
            .file_bytes()
            .get(start..start.saturating_add(len))
            .ok_or_else(|| {
                redbg_model::RedbgError::new(
                    ErrorCode::BadFormat,
                    "the selected slice lies outside the file",
                )
            })?;
        std::fs::write(&out, bytes)
            .map_err(|e| redbg_model::RedbgError::from(e).with_path(&out))?;
        Ok(out)
    }

    /// The slice of a universal binary that is being shown, if it is one.
    fn selected_slice(&self) -> Option<redbg_model::Slice> {
        if self.image.slices.is_empty() {
            return None;
        }
        self.image
            .slices
            .iter()
            .find(|s| s.offset == self.image.slice_offset)
            .copied()
    }

    /// Carve findings cached from an earlier scan, or `None` if never scanned.
    ///
    /// `None` and an empty list are different answers: a binary with nothing embedded
    /// should not be rescanned every time it is opened.
    pub fn cached_carve(&self, tool_version: &str) -> Option<Vec<redbg_extern::Finding>> {
        let db = self.session.as_ref()?;
        if !db.carve_scanned(tool_version) {
            return None;
        }
        Some(
            db.load_carve(tool_version)
                .unwrap_or_default()
                .into_iter()
                .map(|f| redbg_extern::Finding {
                    offset: f.offset,
                    size: f.size,
                    name: f.name,
                    description: f.description,
                    confidence: f.confidence,
                })
                .collect(),
        )
    }

    /// Write carve findings to the session store.
    pub fn cache_carve(
        &mut self,
        tool_version: &str,
        findings: &[redbg_extern::Finding],
    ) -> Result<()> {
        let Some(db) = self.session.as_mut() else {
            return Ok(());
        };
        let rows: Vec<_> = findings
            .iter()
            .map(|f| redbg_session::CachedFinding {
                offset: f.offset,
                size: f.size,
                name: f.name.clone(),
                description: f.description.clone(),
                confidence: f.confidence,
            })
            .collect();
        db.save_carve(tool_version, &rows)
    }

    /// Entropy across one file range, sampled at that range's own scale.
    ///
    /// The whole-file map uses a fixed 256-byte window, which is right for an overview and
    /// useless for a 99-byte finding: the region falls inside a single sample and the graph
    /// draws a flat line. Sizing the window to the range instead gives every finding a real
    /// shape, however small it is.
    pub fn entropy_graph(&self, offset: u64, size: u64, width: usize) -> Vec<u8> {
        if width == 0 {
            return Vec::new();
        }
        let bytes = self.image.file_bytes();
        let start = usize::try_from(offset).unwrap_or(0);
        let len = usize::try_from(size.max(1)).unwrap_or(1);
        let end = start.saturating_add(len).min(bytes.len());
        let Some(slice) = bytes.get(start..end).filter(|s| !s.is_empty()) else {
            return Vec::new();
        };
        // One window per column, floored so a tiny range still yields distinct samples.
        let window = (slice.len() / width).max(1) as u64;
        let map = redbg_analysis::entropy::scan_bytes(slice, window);
        map.resample(width)
    }

    /// Extract embedded files into the session, returning what was written.
    pub fn extract(&self) -> Result<Vec<PathBuf>> {
        let into = self.work_dir().join("extracted");
        self.extract_into(&into)
    }

    /// Extract into a directory of the caller's choosing.
    ///
    /// The session's own directory is the right default — carved files belong with the
    /// binary they came out of — but a script writing somewhere specific should not have to
    /// go and find them afterwards.
    pub fn extract_into(&self, into: &Path) -> Result<Vec<PathBuf>> {
        redbg_extern::Binwalk::discover().extract(self.image.path(), into)
    }

    /// Everything the user has written down at an address.
    pub const fn marks(&self) -> &redbg_model::Marks {
        &self.marks
    }

    /// The types the user has defined for this binary.
    pub const fn types(&self) -> &redbg_model::TypeStore {
        &self.types
    }

    /// Define or replace a type, persisting it as user work.
    pub fn define_type(&mut self, def: redbg_model::TypeDef) -> Result<()> {
        if let Some(db) = &self.session {
            db.save_type(&def)?;
        }
        self.types.insert(def);
        Ok(())
    }

    /// Remove a type by name. Returns whether it was there.
    pub fn remove_type(&mut self, name: &str) -> Result<bool> {
        if let Some(db) = &self.session {
            db.delete_type(name)?;
        }
        Ok(self.types.remove(name))
    }

    /// Apply a type at an address, so its shape can be laid over that memory.
    ///
    /// The type must be one that describes a value — a struct or an alias, not a bare
    /// prototype — and must be defined already: applying a name that resolves to nothing
    /// would record a binding that can never lay out.
    pub fn apply_type(&mut self, va: Va, type_name: &str) -> Result<()> {
        let def = self.types.get(type_name).ok_or_else(|| {
            RedbgError::new(
                ErrorCode::NotFound,
                format!("no type named {type_name:?} is defined"),
            )
            .with_hint("define it with `redbg type add`, or `redbg type list` to see them")
        })?;
        if matches!(def, redbg_model::TypeDef::Prototype(_)) {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                format!("{type_name:?} is a function prototype, not a value type"),
            )
            .with_hint("apply a prototype to a function with `redbg type sig` instead"));
        }
        if let Some(db) = &self.session {
            db.set_type_binding(va, type_name)?;
        }
        Ok(())
    }

    /// Bind a function prototype to a function's address.
    ///
    /// The same binding table as [`Self::apply_type`], because "this address has this type"
    /// is one fact either way; what differs is that a prototype describes the code at the
    /// address rather than the bytes there, so it is applied with its own verb and read back
    /// by [`Self::signature_at`].
    pub fn apply_signature(&mut self, va: Va, type_name: &str) -> Result<()> {
        let def = self.types.get(type_name).ok_or_else(|| {
            RedbgError::new(
                ErrorCode::NotFound,
                format!("no type named {type_name:?} is defined"),
            )
            .with_hint("define one with `redbg type add \"fn name(...) -> ret;\"`")
        })?;
        if !matches!(def, redbg_model::TypeDef::Prototype(_)) {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                format!("{type_name:?} is not a function prototype"),
            )
            .with_hint("apply a struct to an address with `redbg type apply`"));
        }
        if let Some(db) = &self.session {
            db.set_type_binding(va, type_name)?;
        }
        Ok(())
    }

    /// The prototype bound to this address, if one is.
    pub fn signature_at(&self, va: Va) -> Option<&redbg_model::Prototype> {
        let name = self
            .type_bindings()
            .into_iter()
            .find(|(bound, _)| *bound == va)
            .map(|(_, ty)| ty)?;
        match self.types.get(&name)? {
            redbg_model::TypeDef::Prototype(p) => Some(p),
            _ => None,
        }
    }

    /// Follow `reg` forward from `start`, naming every field of `type_name` it touches.
    ///
    /// This is what a struct type is *for*: applied to the register holding a pointer, it
    /// turns `[rdi + 0x60]` into `priority`. The walk stops when the register is written,
    /// because past that point it no longer holds the object the type described — attributing
    /// later accesses to it would be the confident-but-wrong answer. It is a straight-line
    /// trace for the same reason: redbg's dataflow follows the listing, not the control-flow
    /// graph, so a branch is where honest knowledge ends.
    pub fn trace_type(
        &mut self,
        start: Va,
        reg: &str,
        type_name: &str,
        limit: usize,
    ) -> Result<Vec<crate::typeflow::FieldAccess>> {
        let Some(redbg_model::TypeDef::Struct(def)) = self.types.get(type_name).cloned() else {
            return Err(RedbgError::new(
                ErrorCode::NotFound,
                format!("{type_name:?} is not a struct that can be traced"),
            )
            .with_hint("define one with `redbg type add \"struct ... { ... }\"`"));
        };
        let store = self.types.clone();
        let insns = self.disassemble(start, limit.clamp(1, 4096))?;

        let mut out = Vec::new();
        for insn in insns {
            let text = format!("{} {}", insn.mnemonic, insn.operands);
            if let Some(offset) = crate::typeflow::displacement(&insn.operands, reg) {
                let found = crate::typeflow::field_at(&def, &store, offset);
                out.push(crate::typeflow::FieldAccess {
                    va: format!("{:#x}", insn.va.raw()),
                    text: text.trim().to_string(),
                    offset,
                    field: found.as_ref().map(|(n, _, _)| n.clone()),
                    ty: found.as_ref().map(|(_, t, _)| t.render()),
                    interior: found.as_ref().is_some_and(|(_, _, i)| *i),
                });
            }
            // The access is recorded before the kill check, because an instruction can read
            // through the pointer and overwrite it in one go (`mov rdi, [rdi + 8]`).
            if self
                .registers_at(insn.va)
                .is_some_and(|used| used.writes(reg))
            {
                break;
            }
        }
        Ok(out)
    }

    /// Remove a type application at an address.
    pub fn clear_type(&mut self, va: Va) -> Result<()> {
        if let Some(db) = &self.session {
            db.delete_type_binding(va)?;
        }
        Ok(())
    }

    /// Every type applied to an address, in address order.
    pub fn type_bindings(&self) -> Vec<(Va, String)> {
        self.session
            .as_ref()
            .and_then(|db| db.load_type_bindings().ok())
            .unwrap_or_default()
    }

    /// Lay a struct out over `base`, reading each field's current value from the binary.
    ///
    /// This is the structure "propagating" onto memory: the type's field map plus the bytes
    /// actually there. A field whose bytes are not mapped reads as `None` rather than zero,
    /// so overlaying a struct past the end of a section shows the truth.
    pub fn layout_at(
        &self,
        base: Va,
        type_name: &str,
    ) -> Option<Vec<(FieldInstance, Option<u64>)>> {
        let fields = self.types.layout(type_name, base.raw())?;
        Some(
            fields
                .into_iter()
                .map(|f| {
                    let value = (f.size >= 1 && f.size <= 8)
                        .then(|| self.read_scalar(Va::new(f.va), f.size))
                        .flatten();
                    (f, value)
                })
                .collect(),
        )
    }

    /// Read a little-/big-endian scalar of `size` bytes (1..=8) from mapped memory.
    fn read_scalar(&self, va: Va, size: u64) -> Option<u64> {
        let len = usize::try_from(size).ok()?.min(8);
        let bytes = self.image.read_slice(va, len).ok()?;
        let slice = bytes.get(..len)?;
        let mut buf = [0u8; 8];
        match self.image.endian {
            redbg_model::Endian::Little => {
                buf.get_mut(..len)?.copy_from_slice(slice);
                Some(u64::from_le_bytes(buf))
            }
            redbg_model::Endian::Big => {
                buf.get_mut(8 - len..)?.copy_from_slice(slice);
                Some(u64::from_be_bytes(buf))
            }
        }
    }

    /// Why the session store is unavailable, if it is.
    pub fn session_warning(&self) -> Option<&str> {
        self.session_warning.as_deref()
    }

    /// Undo the most recent annotation change.
    ///
    /// Only annotations — renames, comments, bookmarks — because those are the only things
    /// the user creates. Analysis is derived and navigation has its own history, so putting
    /// them on one stack would make `Ctrl-Z` mean three different things depending on what
    /// happened last.
    ///
    /// Returns a description of what was undone.
    pub fn undo(&mut self) -> Option<String> {
        let change = self.undo_stack.pop()?;
        let what = Self::describe(change.kind);
        let inverse = self.apply_change(&change);
        self.redo_stack.push(inverse);
        Some(format!("undid {what} at {}", change.va))
    }

    /// Reapply what was undone.
    pub fn redo(&mut self) -> Option<String> {
        let change = self.redo_stack.pop()?;
        let what = Self::describe(change.kind);
        let inverse = self.apply_change(&change);
        self.undo_stack.push(inverse);
        Some(format!("redid {what} at {}", change.va))
    }

    pub fn redo_depth(&self) -> usize {
        self.redo_stack.len()
    }

    const fn describe(kind: redbg_model::MarkKind) -> &'static str {
        match kind {
            redbg_model::MarkKind::Name => "rename",
            redbg_model::MarkKind::Comment => "comment",
            redbg_model::MarkKind::Bookmark => "bookmark",
            redbg_model::MarkKind::Format => "operand format",
            redbg_model::MarkKind::Patch => "patch",
        }
    }

    /// Apply a recorded change, returning the change that reverses it.
    ///
    /// Undo and redo are one operation in opposite directions, so they share this. Building
    /// the inverse here rather than in each caller is what stops repeated undo and redo
    /// from drifting apart, and it is why restoring does not itself land on a stack.
    fn apply_change(&mut self, change: &Change) -> Change {
        let inverse = Change {
            va: change.va,
            kind: change.kind,
            previous: self
                .marks
                .get(change.va, change.kind)
                .map(|m| m.text.clone()),
        };
        if let Some(text) = &change.previous {
            let mark = self
                .marks
                .set(change.va, change.kind, text.clone(), redbg_session::now());
            if let Some(db) = &self.session {
                let _ = db.save_mark(&mark);
            }
        } else {
            self.marks.remove(change.va, change.kind);
            if let Some(db) = &self.session {
                let _ = db.delete_mark(change.va, change.kind);
            }
        }
        self.settle(change.va, change.kind);
        inverse
    }

    /// How many changes can still be undone.
    pub fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    /// Record what a change is about to replace.
    fn record_undo(&mut self, va: Va, kind: redbg_model::MarkKind) {
        let previous = self.marks.get(va, kind).map(|m| m.text.clone());
        self.undo_stack.push(Change { va, kind, previous });
        // A fresh edit makes the redo stack meaningless: it describes a future that no
        // longer follows from the present.
        self.redo_stack.clear();
        // Bounded: an unbounded stack on a long session is a slow memory leak, and nobody
        // undoes five hundred steps.
        if self.undo_stack.len() > MAX_UNDO {
            self.undo_stack.remove(0);
        }
    }

    /// Set or replace a mark, writing it through to the session store immediately.
    ///
    /// Written on every edit rather than on quit: the user's typing is the one thing that
    /// cannot be recomputed, so it should never be waiting in memory when the process dies
    /// (Law 8).
    pub fn set_mark(&mut self, va: Va, kind: redbg_model::MarkKind, text: impl Into<String>) {
        self.record_undo(va, kind);
        let mark = self.marks.set(va, kind, text, redbg_session::now());
        if let Some(db) = &self.session {
            let _ = db.save_mark(&mark);
        }
        self.settle(va, kind);
    }

    pub fn remove_mark(&mut self, va: Va, kind: redbg_model::MarkKind) -> bool {
        self.record_undo(va, kind);
        let removed = self.marks.remove(va, kind);
        if removed && let Some(db) = &self.session {
            let _ = db.delete_mark(va, kind);
        }
        self.settle(va, kind);
        removed
    }

    /// Toggle a bookmark, returning whether one now exists.
    pub fn toggle_bookmark(&mut self, va: Va, label: impl Into<String>) -> bool {
        if self.marks.has_bookmark(va) {
            self.remove_mark(va, redbg_model::MarkKind::Bookmark);
            false
        } else {
            self.set_mark(va, redbg_model::MarkKind::Bookmark, label);
            true
        }
    }

    /// Imported and exported symbols — the binary's system surface.
    ///
    /// Kept apart from discovered functions because they are a different kind of thing: an
    /// import is a promise that something else provides a function, not a function this
    /// binary contains.
    pub fn linked_symbols(&self) -> impl Iterator<Item = &redbg_model::Symbol> {
        self.image
            .symbols
            .iter()
            .filter(|s| s.is_import || s.is_export)
    }

    /// Functions, in address order.
    pub fn functions(&self) -> &[redbg_analysis::Function] {
        &self.analysis.functions
    }

    /// The cross-reference graph.
    pub const fn xrefs(&self) -> &redbg_index::XrefIndex {
        &self.analysis.xrefs
    }

    pub const fn strings(&self) -> &redbg_analysis::StringTable {
        &self.strings
    }

    /// Is this address a branch or call target? The listing marks those.
    pub fn is_label(&self, va: Va) -> bool {
        self.analysis.labels.contains(&va)
    }

    pub const fn analysis_stats(&self) -> redbg_analysis::AnalysisStats {
        self.analysis.stats
    }

    /// Is this address present in the image at all?
    pub fn is_mapped(&self, va: Va) -> bool {
        self.image.is_mapped(va)
    }

    /// Is this address inside a section that holds code?
    ///
    /// Section kind, not segment permissions: on Mach-O `__cstring` lives inside the `r-x`
    /// `__TEXT` segment, so asking about executability would call string data code and the
    /// listing would disassemble it into nonsense.
    pub fn is_code(&self, va: Va) -> bool {
        self.section_at(va)
            .is_some_and(|s| s.kind == redbg_model::SectionKind::Code)
    }

    /// How many bytes one row of the data view covers.
    pub const DATA_ROW: u64 = 8;

    /// The next listing row after `va`, whether that is an instruction or a row of data.
    ///
    /// The listing is rows, not instructions: a string constant is as navigable as a
    /// function, and jumping to one should show the bytes rather than a disassembly of
    /// something that was never code.
    pub fn next_line(&self, va: Va) -> Option<Va> {
        if self.is_code(va)
            && let Some(next) = self.index.next_start(va)
        {
            return Some(next);
        }
        // Rows run from wherever the cursor is rather than from an alignment boundary.
        // Jumping to a string that starts mid-row should put that string at the start of a
        // row, not bury it in the middle of an aligned one.
        let next = va.offset(Self::DATA_ROW);
        self.image.is_mapped(next).then_some(next)
    }

    /// The previous listing row before `va`.
    pub fn prev_line(&self, va: Va) -> Option<Va> {
        if (self.is_code(va) || self.index.is_start(va))
            && let Some(prev) = self.index.prev_start(va)
        {
            return Some(prev);
        }
        let prev = va.back(Self::DATA_ROW);
        (prev.raw() < va.raw() && self.image.is_mapped(prev)).then_some(prev)
    }

    /// Move `delta` listing rows.
    pub fn step_line(&self, va: Va, delta: i64) -> Option<Va> {
        let mut cur = va;
        if delta >= 0 {
            for _ in 0..delta {
                cur = self.next_line(cur)?;
            }
        } else {
            for _ in 0..delta.unsigned_abs() {
                cur = self.prev_line(cur)?;
            }
        }
        Some(cur)
    }

    /// Snap to the start of the row containing `va`.
    pub fn snap_line(&self, va: Va) -> Va {
        // Code snaps to an instruction boundary; data does not snap at all, because there
        // is no boundary to snap to and the address the user asked for is the one they
        // want to see at the top of a row.
        if self.is_code(va) { self.snap(va) } else { va }
    }

    /// The function whose entry is exactly `va`, if there is one.
    ///
    /// Binary search rather than a scan: the listing asks this of every row it draws, and
    /// walking ninety thousand functions per row is what made scrolling a Go binary crawl.
    pub fn function_starting_at(&self, va: Va) -> Option<&redbg_analysis::Function> {
        let i = self
            .analysis
            .functions
            .binary_search_by_key(&va.raw(), |f| f.va.raw())
            .ok()?;
        self.analysis.functions.get(i)
    }

    /// The function containing `va`, if any.
    pub fn function_at(&self, va: Va) -> Option<&redbg_analysis::Function> {
        let i = match self
            .analysis
            .functions
            .binary_search_by_key(&va.raw(), |f| f.va.raw())
        {
            Ok(i) => i,
            Err(0) => return None,
            Err(i) => i - 1,
        };
        let f = self.analysis.functions.get(i)?;
        // A function with an unknown extent must not claim every address after it — that is
        // what leaves a stale name in the listing's title while scrolling far past the end
        // of the function it names.
        let distance = va.raw().saturating_sub(f.va.raw());
        (distance < f.size.unwrap_or(UNKNOWN_EXTENT_LIMIT)).then_some(f)
    }

    /// The name of the function containing `va`, with any rename applied.
    ///
    /// A rename has to reach every place a name is shown, or the tool is telling the user
    /// two different things about one address depending on which pane they look at.
    pub fn function_name_at(&self, va: Va) -> Option<String> {
        let f = self.function_at(va)?;
        Some(self.name_at(f.va).unwrap_or(&f.name).to_string())
    }

    /// Rename an address. The user's name outranks everything redbg inferred.
    pub fn rename(&mut self, va: Va, name: impl Into<String>) {
        let name = name.into();
        // A fresh rename supersedes whatever a swap had put aside.
        if self.swapped.get(&va.raw()).is_some_and(|s| *s != name) {
            self.swapped.remove(&va.raw());
        }
        if name.trim().is_empty() {
            self.remove_mark(va, redbg_model::MarkKind::Name);
        } else {
            self.set_mark(va, redbg_model::MarkKind::Name, name);
        }
    }

    /// What redbg called an address before the user renamed it.
    ///
    /// Kept available rather than discarded: a rename is a hypothesis, and being able to
    /// see what it replaced — and swap back — is what makes renaming safe to do early.
    pub fn original_name(&self, va: Va) -> Option<String> {
        if let Some(sym) = self.symbol_at(va) {
            return Some(sym.display_name().to_string());
        }
        if let Ok(i) = self
            .analysis
            .functions
            .binary_search_by_key(&va.raw(), |f| f.va.raw())
            && let Some(f) = self.analysis.functions.get(i)
        {
            return Some(f.name.clone());
        }
        self.is_label(va).then(|| format!("loc_{:x}", va.raw()))
    }

    /// Swap a rename with the name it replaced.
    ///
    /// Renaming `loc_1000009b0` to `retry_loop` and pressing swap gives `loc_1000009b0`
    /// back with `retry_loop` recorded as what it replaced, so pressing it again returns.
    /// Neither name is lost, and no undo history is consumed to look at the other one.
    ///
    /// The name a previous swap put aside is what comes back first. Going only by
    /// `original_name` made the second press a no-op: after one swap the mark *is* the
    /// original, so there was nothing left to swap to and the user's name was stranded.
    pub fn swap_name(&mut self, va: Va) -> Option<String> {
        let current = self.marks.name(va).map(ToString::to_string);
        let stashed = self.swapped.get(&va.raw()).cloned();
        let other = match (&current, stashed) {
            // Mid-swap: bring back whatever the last swap set aside.
            (Some(current), Some(stashed)) if stashed != *current => stashed,
            // First swap: the name redbg gave the address before the rename.
            (Some(current), _) => self.original_name(va).filter(|o| o != current)?,
            // Nothing is renamed here, but a swap may have left a name to restore.
            (None, stashed) => stashed?,
        };
        self.rename(va, other.clone());
        // The swapped-away name becomes the thing this address "was", so a second swap
        // brings it back.
        if let Some(current) = current {
            self.swapped.insert(va.raw(), current);
        }
        Some(other)
    }

    /// The name a swap put aside, if any.
    pub fn swapped_name(&self, va: Va) -> Option<&str> {
        self.swapped.get(&va.raw()).map(String::as_str)
    }

    /// The best name for an address: a symbol, a discovered function, or a label.
    pub fn name_at(&self, va: Va) -> Option<&str> {
        // A name the user typed wins over anything the binary or the analysis supplied.
        if let Some(name) = self.marks.name(va) {
            return Some(name);
        }
        if let Some(sym) = self.symbol_at(va) {
            return Some(sym.display_name());
        }
        if let Ok(i) = self
            .analysis
            .functions
            .binary_search_by_key(&va.raw(), |f| f.va.raw())
            && let Some(f) = self.analysis.functions.get(i)
        {
            return Some(f.name.as_str());
        }
        None
    }

    /// A display name for a branch target, inventing `loc_` for a bare label.
    ///
    /// Separate from [`Self::name_at`] because it allocates: callers that only want a real
    /// name should not pay for a formatted one.
    pub fn label_at(&self, va: Va) -> Option<String> {
        if let Some(name) = self.name_at(va) {
            return Some(name.to_string());
        }
        self.is_label(va).then(|| format!("loc_{:x}", va.raw()))
    }

    /// The innermost named thing at or before `va` — the nearest header the listing draws.
    ///
    /// What the listing's title should say. Naming only the containing function meant the
    /// title never changed while scrolling through a long one, so it stopped answering the
    /// question a title is for: where am I. A `loc_` label inside the function is closer to
    /// the cursor than the function's own start, and so is a rename of a bare address.
    pub fn context_at(&self, va: Va) -> Option<String> {
        let mut best = self.function_at(va).map(|f| f.va);
        if let Some(label) = self.analysis.labels.range(..=va).next_back()
            && best.is_none_or(|b| *label > b)
        {
            best = Some(*label);
        }
        let renamed = self
            .marks
            .all()
            .iter()
            .filter(|m| m.kind == redbg_model::MarkKind::Name && m.va <= va)
            .map(|m| m.va)
            .max();
        if let Some(renamed) = renamed
            && best.is_none_or(|b| renamed > b)
        {
            best = Some(renamed);
        }
        best.and_then(|va| self.label_at(va))
    }

    /// How the linear sweep went. A low decode rate usually means the architecture is wrong
    /// or the region is data, and the UI should say so rather than present nonsense.
    pub const fn sweep_stats(&self) -> SweepStats {
        self.sweep
    }

    /// The next instruction start after `va`.
    pub fn next_instruction(&self, va: Va) -> Option<Va> {
        self.index.next_start(va)
    }

    /// The previous instruction start before `va` — exact, not a guess.
    pub fn prev_instruction(&self, va: Va) -> Option<Va> {
        self.index.prev_start(va)
    }

    /// Move `delta` instructions from `va`.
    pub fn step(&self, va: Va, delta: i64) -> Option<Va> {
        self.index.nth_from(va, delta)
    }

    /// Snap `va` to the instruction containing or preceding it.
    pub fn snap(&self, va: Va) -> Va {
        if self.index.is_start(va) {
            return va;
        }
        self.index.prev_start(va).unwrap_or(va)
    }

    pub fn image(&self) -> &LoadedImage {
        &self.image
    }

    /// The binary's content hash, the same identity the session store is keyed by.
    ///
    /// Recomputed rather than stored: it is asked for once, when a manifest is written, and
    /// keeping a copy on every open to save that would trade memory for a cost nobody pays.
    pub fn identity(&self) -> String {
        content_hash(&self.image)
    }

    /// Language-runtime metadata: Objective-C classes, Swift types, Go build info, and which
    /// languages the binary was built from. Read on demand — it is a research query, not
    /// something every open needs.
    /// Language-runtime metadata, with the parts that need the reference graph filled in.
    ///
    /// The analysis pass reads what the binary states about itself and stops there. Two
    /// things it finds are only useful once something knows who points at what: a Rust panic
    /// location names a file but not the function that would panic, and a goroutine's body
    /// is named nowhere at all — it is an argument to `runtime.newproc`.
    pub fn runtime(&self) -> redbg_analysis::runtime::RuntimeReport {
        let mut report = redbg_analysis::runtime::analyze(&self.image);
        redbg_analysis::rustlang::attribute(&mut report.rust.panics, |va| {
            self.analysis
                .xrefs
                .to(va)
                .find_map(|x| self.function_at(x.addr).map(|f| f.name.clone()))
        });
        report.go_goroutines = self.goroutines();
        report
    }

    /// Goroutine bodies: what each `go` statement actually starts.
    ///
    /// `go f()` compiles to a call to `runtime.newproc` with the address of a function value
    /// in a register, so the body is one dereference away from the pointer the call site
    /// takes — and invisible to the call graph without it, because nothing ever calls `f`.
    fn goroutines(&self) -> Vec<redbg_analysis::golang::Goroutine> {
        /// How far back from the call the funcval is loaded. Go emits the load immediately
        /// before the call; a few instructions of slack covers the cases where it does not.
        const LOOKBACK: u64 = 64;

        let Some(newproc) = self
            .analysis
            .functions
            .iter()
            .find(|f| f.name == "runtime.newproc")
        else {
            return Vec::new();
        };
        let mut out: Vec<redbg_analysis::golang::Goroutine> = Vec::new();
        for call in self.analysis.xrefs.to(newproc.va) {
            if call.kind != redbg_model::RefKind::Call {
                continue;
            }
            let from = Va::new(call.addr.raw().saturating_sub(LOOKBACK));
            let body = self
                .analysis
                .xrefs
                .from_range(from, call.addr)
                .filter(|(_, x)| x.kind == redbg_model::RefKind::Pointer)
                // The reference is to a function value, whose first word is the code the
                // goroutine runs. Requiring an exact function start keeps a stray pointer
                // into the middle of one from being reported as a goroutine.
                .filter_map(|(_, x)| self.image.resolve_pointer(x.addr))
                .filter_map(|entry| {
                    self.function_at(Va::new(entry))
                        .filter(|f| f.va.raw() == entry)
                })
                .last();
            if let Some(f) = body {
                out.push(redbg_analysis::golang::Goroutine {
                    site: call.addr,
                    function: f.name.clone(),
                });
            }
        }
        out.sort_by_key(|g| g.site.raw());
        out.dedup_by(|a, b| a.function == b.function && a.site == b.site);
        out
    }

    pub fn index(&self) -> &CodeIndex {
        &self.index
    }

    pub fn arch(&self) -> Arch {
        self.image.arch
    }

    pub fn sections(&self) -> &[Section] {
        &self.image.sections
    }

    /// What the loader actually maps, which is not the same list as the sections: the file
    /// headers are a segment nothing declares a section for.
    pub fn segments(&self) -> &[redbg_model::Segment] {
        &self.image.segments
    }

    /// The file's own headers, decoded, and what a signature scan found in it.
    pub fn headers(&self) -> &[redbg_model::HeaderGroup] {
        &self.image.headers
    }

    pub fn symbols(&self) -> &[Symbol] {
        &self.image.symbols
    }

    /// Where the listing opens.
    pub fn start_address(&self) -> Option<Va> {
        self.image.start_address()
    }

    /// Resolve a user-supplied location.
    ///
    /// Accepts `0x1000`, `1000h`, `4096`, `entry`, a symbol name, a section name, and sums
    /// of those: `main + 0x10`, `0x1000 - 8`, `entry+0x40`. Being generous here is worth
    /// the code — an address is the most-typed thing in the tool, and "which spelling does
    /// it want" is a small tax paid constantly.
    pub fn resolve(&self, text: &str) -> Result<Va> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(RedbgError::new(ErrorCode::InvalidArgument, "empty address"));
        }

        // Split into signed terms. Scanning by hand rather than by `split` because `-` is
        // also a legal character inside a symbol name, so only a `-` that separates two
        // terms counts as an operator.
        let mut total: i128 = 0;
        let mut term = String::new();
        let mut negate = false;
        let mut chars = trimmed.chars().peekable();
        while let Some(c) = chars.next() {
            let is_operator = matches!(c, '+' | '-')
                && !term.trim().is_empty()
                && chars.peek().is_some_and(|n| n.is_whitespace() || *n != '-');
            if is_operator {
                let value = self.resolve_term(term.trim())?;
                total += if negate {
                    -i128::from(value)
                } else {
                    i128::from(value)
                };
                negate = c == '-';
                term.clear();
            } else {
                term.push(c);
            }
        }
        let value = self.resolve_term(term.trim())?;
        total += if negate {
            -i128::from(value)
        } else {
            i128::from(value)
        };

        u64::try_from(total).map(Va).map_err(|_| {
            RedbgError::new(
                ErrorCode::InvalidArgument,
                format!("{trimmed} is outside the address space"),
            )
        })
    }

    /// Resolve one term of an address expression.
    fn resolve_term(&self, t: &str) -> Result<u64> {
        if t.is_empty() {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                "empty address term",
            ));
        }
        if t.eq_ignore_ascii_case("entry") {
            return self.start_address().map(Va::raw).ok_or_else(|| {
                RedbgError::new(ErrorCode::NotFound, "this binary declares no entry point")
            });
        }
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
            && let Ok(v) = u64::from_str_radix(hex, 16)
        {
            return Ok(v);
        }
        if let Some(hex) = t.strip_suffix('h').or_else(|| t.strip_suffix('H'))
            && let Ok(v) = u64::from_str_radix(hex, 16)
        {
            return Ok(v);
        }
        if let Ok(v) = t.parse::<u64>() {
            return Ok(v);
        }

        // Symbols, exact first, then ignoring Mach-O's leading underscore.
        let stripped = t.strip_prefix('_').unwrap_or(t);
        if let Some(sym) = self.symbols().iter().find(|s| {
            s.name == t || s.display_name() == t || s.name.trim_start_matches('_') == stripped
        }) {
            return Ok(sym.va.raw());
        }
        // Names the user gave, and functions redbg discovered.
        if let Some(mark) = self
            .marks
            .all()
            .iter()
            .find(|m| m.kind == redbg_model::MarkKind::Name && m.text == t)
        {
            return Ok(mark.va.raw());
        }
        if let Some(f) = self.analysis.functions.iter().find(|f| f.name == t) {
            return Ok(f.va.raw());
        }
        if let Some(section) = self.sections().iter().find(|s| s.name == t) {
            return Ok(section.va.raw());
        }

        Err(
            RedbgError::new(ErrorCode::NotFound, format!("cannot resolve {t:?}"))
                .with_hint("try 0x1000, a symbol or function name, a section, `entry`, or a sum"),
        )
    }

    /// Run a parsed query, returning matches at or after `from`.
    ///
    /// `from` is where a "find next" continues; the scan wraps to the beginning so a search
    /// started half-way down still finds what is above it. Disassembly is rendered into a
    /// reused buffer and thrown away rather than materialised anywhere, so memory stays
    /// flat and a result can never be stale (PLAN.md §9.6).
    pub fn search(
        &mut self,
        query: &crate::Query,
        from: Va,
        limit: usize,
    ) -> Result<SearchResults> {
        self.search_watched(query, from, limit, &Monitor::new())
    }

    /// Run a query that can be abandoned part-way.
    ///
    /// A scan over a large image takes seconds, and the answer to "this is taking too long"
    /// has to be a key rather than a wait. A cancelled search reports the matches it did
    /// find and says it was cancelled: those matches are real, and throwing them away would
    /// waste the wait the user already paid for. It is a different answer from a search that
    /// ran out of budget, and [`SearchResults`] keeps them apart.
    pub fn search_watched(
        &mut self,
        query: &crate::Query,
        from: Va,
        limit: usize,
        monitor: &Monitor,
    ) -> Result<SearchResults> {
        match query.scope {
            crate::Scope::Symbols => Ok(self.search_names(query, limit)),
            crate::Scope::Strings => Ok(self.search_strings(query, limit)),
            crate::Scope::Bytes => self.search_bytes(query, limit),
            crate::Scope::Call => self.search_calls(query, limit),
            crate::Scope::Pseudo => self.search_pseudocode(query, limit),
            crate::Scope::Insn | crate::Scope::Here | crate::Scope::Imm | crate::Scope::Reg => {
                Ok(self.search_code(query, from, limit, monitor))
            }
        }
    }

    /// Decompiled C, from whatever this session has already cached.
    ///
    /// Nothing is decompiled to answer a search: a whole-binary Ghidra run takes minutes,
    /// and starting one because someone typed `pseudo:` would be a surprise measured in
    /// coffee breaks. An empty cache is reported as an empty cache rather than as no
    /// matches, because those are different answers (Law 9).
    fn search_pseudocode(&self, query: &crate::Query, limit: usize) -> Result<SearchResults> {
        let Some(db) = self.session.as_ref() else {
            return Err(redbg_model::RedbgError::new(
                redbg_model::ErrorCode::Session,
                "this document has no session, so there is no pseudocode cache",
            ));
        };
        let cached = db.load_all_pseudocode()?;
        if cached.is_empty() {
            return Err(redbg_model::RedbgError::new(
                redbg_model::ErrorCode::NotFound,
                "no pseudocode is cached for this binary",
            )
            .with_hint("run `redbg decompile` first, or press `p` in the TUI"));
        }

        let mut hits = Vec::new();
        for (provider, code) in &cached {
            for (n, line) in code.code.lines().enumerate() {
                if !query.matches(line) {
                    continue;
                }
                hits.push(Hit {
                    va: Va(code.va),
                    text: format!("{}:{}  {}", code.name, n + 1, line.trim()),
                });
                if hits.len() >= limit {
                    return Ok(SearchResults {
                        hits,
                        truncated: true,
                        cancelled: false,
                    });
                }
            }
            let _ = provider;
        }
        Ok(SearchResults {
            hits,
            truncated: false,
            cancelled: false,
        })
    }

    /// Symbols, functions, and the names the user has given — everything the listing would
    /// put in a header.
    fn search_names(&self, query: &crate::Query, limit: usize) -> SearchResults {
        let mut hits: Vec<Hit> = Vec::new();
        for sym in self.symbols() {
            if query.matches(sym.display_name()) || query.matches(&sym.name) {
                hits.push(Hit {
                    va: sym.va,
                    text: sym.display_name().to_string(),
                });
            }
        }
        for f in &self.analysis.functions {
            // The name as it is shown, so searching for what is on screen finds it.
            let name = self.name_at(f.va).unwrap_or(&f.name);
            if query.matches(name) {
                hits.push(Hit {
                    va: f.va,
                    text: name.to_string(),
                });
            }
        }
        for mark in self.marks.all() {
            if mark.kind == redbg_model::MarkKind::Name && query.matches(&mark.text) {
                hits.push(Hit {
                    va: mark.va,
                    text: mark.text.clone(),
                });
            }
        }
        hits.sort_by_key(|h| (h.va.raw(), h.text.clone()));
        hits.dedup_by(|a, b| a.va == b.va && a.text == b.text);
        // A fuzzy query matches loosely on purpose, so the order is the answer: the best
        // match has to be first or the looseness is just noise. Everything else keeps
        // address order, which is what someone reading a listing expects.
        if matches!(query.matcher, crate::Matcher::Fuzzy(_)) {
            hits.sort_by_key(|h| {
                (
                    std::cmp::Reverse(query.matcher.score(&h.text).unwrap_or(i32::MIN)),
                    h.va.raw(),
                )
            });
        }
        let truncated = hits.len() > limit;
        hits.truncate(limit);
        SearchResults {
            hits,
            truncated,
            cancelled: false,
        }
    }

    fn search_strings(&self, query: &crate::Query, limit: usize) -> SearchResults {
        let mut hits = Vec::new();
        let mut truncated = false;
        for (rec, text) in self.strings().iter() {
            if !query.matches(text) {
                continue;
            }
            if hits.len() >= limit {
                truncated = true;
                break;
            }
            hits.push(Hit {
                va: rec.va,
                text: text.to_string(),
            });
        }
        SearchResults {
            hits,
            truncated,
            cancelled: false,
        }
    }

    /// A byte pattern over every region that has bytes behind it.
    ///
    /// Region by region rather than over the file, so a hit's address is the address the
    /// listing uses — and so that `.bss`, which has an address range but no bytes, is not
    /// searched for content it does not have.
    fn search_bytes(&self, query: &crate::Query, limit: usize) -> Result<SearchResults> {
        let crate::Matcher::Bytes(pattern) = &query.matcher else {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                "a byte search needs a byte pattern",
            ));
        };
        let mut hits = Vec::new();
        let mut truncated = false;
        for region in self.image.regions() {
            if !region.has_bytes || hits.len() >= limit {
                continue;
            }
            let len = usize::try_from(region.range.len).unwrap_or(usize::MAX);
            let Ok(bytes) = self.image.read_slice(region.range.start, len) else {
                continue;
            };
            let mut found = Vec::new();
            find_bytes(&bytes, pattern, &mut found, limit - hits.len() + 1);
            for at in found {
                if hits.len() >= limit {
                    truncated = true;
                    break;
                }
                let va = region.range.start.offset(at.try_into().unwrap_or(u64::MAX));
                hits.push(Hit {
                    va,
                    text: format!("{} bytes at {}", pattern.len(), region.name),
                });
            }
        }
        Ok(SearchResults {
            hits,
            truncated,
            cancelled: false,
        })
    }

    /// Call sites of a target, straight out of the reference graph.
    fn search_calls(&self, query: &crate::Query, limit: usize) -> Result<SearchResults> {
        if !matches!(query.matcher, crate::Matcher::Substring(_)) {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                "call: takes a name or an address, not a pattern",
            ));
        }
        let target = self.resolve(&query.text)?;
        let hits: Vec<Hit> = self
            .analysis
            .xrefs
            .to(target)
            .filter(|r| r.kind == redbg_model::RefKind::Call)
            .take(limit)
            .map(|r| Hit {
                va: r.addr,
                text: self
                    .function_name_at(r.addr)
                    .unwrap_or_else(|| format!("call to {target}")),
            })
            .collect();
        let truncated = hits.len() >= limit;
        Ok(SearchResults {
            hits,
            truncated,
            cancelled: false,
        })
    }

    /// Rendered disassembly, streamed.
    ///
    /// Four scopes share this walk, because all four need the same thing — every
    /// instruction, decoded once, in listing order — and differ only in what they test:
    ///
    /// - `insn:` the mnemonic alone.
    /// - `imm:` the operands' numeric literals, compared as numbers so `0x10` finds `#16`.
    /// - `reg:` the registers the instruction reads or writes, which needs the decoder's
    ///   operand detail rather than the text: `str x0, [x1]` uses `x1` without an `x1` the
    ///   user could have matched on, and `w0` and `x0` are the same register.
    /// - unscoped: the whole rendered line plus whatever header or comment sits on it,
    ///   which is what a person means by searching what they can see.
    fn search_code(
        &mut self,
        query: &crate::Query,
        from: Va,
        limit: usize,
        monitor: &Monitor,
    ) -> SearchResults {
        let mnemonic_only = query.scope == crate::Scope::Insn;
        // Wrapping means starting at `from` and coming back round, so a search begun in the
        // middle of a binary still reports what is above the cursor — last, where it belongs.
        let start = self.snap(from);
        let mut order = vec![start];
        if let Some(first) = self.index.select(0)
            && first != start
        {
            order.push(first);
        }

        let mut hits = Vec::new();
        let mut seen = 0usize;
        let mut truncated = false;
        let mut cancelled = false;
        let mut line = String::new();
        'scan: for (pass, begin) in order.iter().enumerate() {
            let mut va = *begin;
            loop {
                if seen >= Self::SEARCH_BUDGET {
                    truncated = true;
                    break 'scan;
                }
                // Checked every few thousand instructions rather than every one: the load
                // is cheap but not free, and a scan that stops within a millisecond of the
                // key is as responsive as one that stops instantly.
                if seen.is_multiple_of(Self::CANCEL_CHECK) && monitor.is_cancelled() {
                    cancelled = true;
                    break 'scan;
                }
                // The second pass only needs to reach where the first one started.
                if pass == 1 && va >= start {
                    break;
                }
                seen += 1;
                let Ok(insns) = self.disassemble(va, 1) else {
                    break;
                };
                let Some(insn) = insns.first() else { break };
                let matched = if mnemonic_only {
                    query.matches(&insn.mnemonic)
                } else if query.scope == crate::Scope::Imm {
                    query.matches(&insn.operands)
                } else if query.scope == crate::Scope::Reg {
                    self.registers_at(insn.va)
                        .is_some_and(|u| u.reads.iter().chain(&u.writes).any(|r| query.matches(r)))
                } else {
                    // Everything the listing puts on this row, and nothing it does not:
                    // the header above it, the instruction, the names shown inline in
                    // place of bare addresses, and the comment. Searching only the decoded
                    // text would have `_acl_get_entry` — which is right there on the
                    // screen — finding nothing.
                    line.clear();
                    if let Some(label) = self.label_at(insn.va) {
                        line.push_str(&label);
                        line.push(' ');
                    }
                    line.push_str(&insn.mnemonic);
                    line.push(' ');
                    line.push_str(&insn.operands);
                    for target in insn
                        .flow
                        .target()
                        .into_iter()
                        .chain(insn.refs.iter().map(|r| r.to))
                    {
                        if let Some(name) = self.label_at(target) {
                            line.push(' ');
                            line.push_str(&name);
                        }
                    }
                    if let Some(comment) = self.marks.comment(insn.va) {
                        line.push(' ');
                        line.push_str(comment);
                    }
                    query.matches(&line)
                };
                if matched {
                    // Shown the way the listing shows it, so a result is recognisable as
                    // the line it came from.
                    let named = insn
                        .flow
                        .target()
                        .or_else(|| insn.refs.first().map(|r| r.to))
                        .and_then(|t| self.label_at(t))
                        .map(|n| format!("  ; {n}"))
                        .unwrap_or_default();
                    let text = format!("{} {}{named}", insn.mnemonic, insn.operands);
                    hits.push(Hit { va: insn.va, text });
                    if hits.len() >= limit {
                        truncated = true;
                        break 'scan;
                    }
                }
                let Some(next) = self.next_instruction(insn.va) else {
                    break;
                };
                va = next;
            }
        }
        SearchResults {
            hits,
            truncated,
            cancelled,
        }
    }

    /// How the user asked for operand `index` of the instruction at `va` to be read.
    pub fn number_format(&self, va: Va, index: usize) -> Option<redbg_model::NumFormat> {
        let text = self.marks.get(va, redbg_model::MarkKind::Format)?;
        Self::parse_formats(&text.text)
            .into_iter()
            .find(|(i, _)| *i == index)
            .map(|(_, f)| f)
    }

    /// Move operand `index` to the next format, and return it.
    ///
    /// Cycling rather than choosing from a menu: there are seven, the question is usually
    /// "what else could this be", and pressing a key until it reads like something is a
    /// faster way to ask that than reading a list.
    pub fn cycle_number_format(&mut self, va: Va, index: usize) -> redbg_model::NumFormat {
        let next = self.number_format(va, index).unwrap_or_default().next();
        let mut formats: Vec<(usize, redbg_model::NumFormat)> = self
            .marks
            .get(va, redbg_model::MarkKind::Format)
            .map(|m| Self::parse_formats(&m.text))
            .unwrap_or_default();
        formats.retain(|(i, _)| *i != index);
        if next != redbg_model::NumFormat::Hex {
            formats.push((index, next));
        }
        formats.sort_by_key(|(i, _)| *i);

        if formats.is_empty() {
            // Back to hex is back to no override at all, so the mark goes rather than
            // lingering as a note that says nothing.
            self.remove_mark(va, redbg_model::MarkKind::Format);
        } else {
            let text = formats
                .iter()
                .map(|(i, f)| format!("{i}:{}", f.as_str()))
                .collect::<Vec<_>>()
                .join(",");
            self.set_mark(va, redbg_model::MarkKind::Format, text);
        }
        next
    }

    /// `1:dec,2:char` — one mark holds every override on an address.
    fn parse_formats(text: &str) -> Vec<(usize, redbg_model::NumFormat)> {
        text.split(',')
            .filter_map(|part| {
                let (index, name) = part.split_once(':')?;
                Some((
                    index.trim().parse().ok()?,
                    redbg_model::NumFormat::parse(name.trim())?,
                ))
            })
            .collect()
    }

    /// Replace the bytes at `va`.
    ///
    /// The mark is the record and the image is made to match it, which is what lets undo,
    /// redo, `z` and deleting the mark all revert a patch without any of them knowing how
    /// a patch works. `original` is kept for the life of the mark so there is always a way
    /// back (PLAN.md §1: the original bytes must stay recoverable).
    pub fn patch(&mut self, va: Va, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                "nothing to write",
            ));
        }
        // A replacement has to be exactly as long as the instruction it replaces. Anything
        // else moves every instruction after it, which is a different and far larger
        // operation than editing one line — and one that silently corrupts a binary if it
        // is done by accident.
        let room = if self.is_code(va) {
            self.disassemble(va, 1)
                .ok()
                .and_then(|i| i.first().map(|i| usize::from(i.len)))
                .unwrap_or(bytes.len())
        } else {
            bytes.len()
        };
        if bytes.len() != room {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                format!("that is {} bytes; this instruction is {room}", bytes.len()),
            )
            .with_hint("pad with nops to fill the rest"));
        }
        let original = match self.patch_marks(va) {
            // Already patched: the original is whatever it was before the first edit, not
            // what happens to be there now.
            Some((original, _, _)) => original,
            None => self
                .image
                .read_slice(va, room)
                .map_err(|e| e.with_hint("the bytes to replace are not all mapped"))?
                .to_vec(),
        };
        self.set_mark(
            va,
            redbg_model::MarkKind::Patch,
            format!("{}|{}|p", hex(&original), hex(bytes)),
        );
        self.realise_patch(va);
        Ok(())
    }

    /// Make the world agree with a mark that has just changed.
    ///
    /// Every route to a mark — setting one, deleting one, undoing, redoing — comes through
    /// here, which is what makes "delete it from the Marks tab" revert a patch without the
    /// Marks tab knowing that patches exist. A name or a comment needs nothing doing; the
    /// bytes do.
    fn settle(&mut self, va: Va, kind: redbg_model::MarkKind) {
        if kind == redbg_model::MarkKind::Patch {
            self.realise_patch(va);
        }
    }

    /// What `bytes` would read as at `va`, without writing them anywhere.
    ///
    /// The decoder is shared, so this needs `&self` to stay usable from a render; it
    /// builds its own rather than borrowing the document's mutably mid-frame.
    #[must_use]
    pub fn preview(&self, bytes: &[u8], va: Va) -> Option<String> {
        let mut decoder =
            redbg_disasm::CapstoneDecoder::new(self.image.arch, self.image.endian, true).ok()?;
        let insn = decoder.decode(bytes, va)?;
        Some(
            format!("{} {}", insn.mnemonic, insn.operands)
                .trim()
                .to_string(),
        )
    }

    /// The `original|current` bytes recorded at `va`, if it is patched.
    pub fn patch_marks(&self, va: Va) -> Option<(Vec<u8>, Vec<u8>, bool)> {
        let mark = self.marks.get(va, redbg_model::MarkKind::Patch)?;
        let mut parts = mark.text.split('|');
        let original = unhex(parts.next()?)?;
        let patched = unhex(parts.next()?)?;
        // Which of the two is live. A flag rather than swapping the halves: swapping loses
        // which one was the original, and then deleting the mark would restore the patch as
        // if it were the untouched binary.
        let live = parts.next() != Some("o");
        Some((original, patched, live))
    }

    /// Make the image agree with the mark at `va`.
    ///
    /// Called after anything that can change a patch mark — setting one, undoing, redoing,
    /// deleting — so there is exactly one place that knows how a patch reaches the bytes.
    fn realise_patch(&mut self, va: Va) {
        match self.patch_marks(va) {
            Some((original, patched, live)) => {
                self.image
                    .set_patch(va, if live { patched } else { original });
            }
            None => self.image.clear_patch(va),
        }
    }

    /// Swap a patch with the bytes it replaced, and back again.
    pub fn swap_patch(&mut self, va: Va) -> Option<bool> {
        let (original, patched, live) = self.patch_marks(va)?;
        self.set_mark(
            va,
            redbg_model::MarkKind::Patch,
            format!(
                "{}|{}|{}",
                hex(&original),
                hex(&patched),
                if live { "o" } else { "p" }
            ),
        );
        self.realise_patch(va);
        Some(!live)
    }

    /// Which registers the instruction at `va` reads and writes.
    ///
    /// `None` where redbg cannot tell — an architecture whose operands it does not read,
    /// or bytes that do not decode — which is a different answer from "none".
    pub fn registers_at(&mut self, va: Va) -> Option<redbg_disasm::RegisterUse> {
        let len = usize::from(self.decoder.max_insn_len());
        let bytes = self.image.read_slice(va, len).ok()?;
        self.decoder.registers(&bytes, va)
    }

    /// The most recent instruction at or before `before` that writes `reg`.
    ///
    /// The answer to "what set this". A backward walk rather than a dataflow analysis: it
    /// follows the listing, not the control-flow graph, so a value that arrives through a
    /// branch from somewhere else is not found. That limit is worth stating plainly rather
    /// than dressing up — within a basic block it is exactly right, and that is where the
    /// question is nearly always asked.
    ///
    /// Stops at the start of the containing function: a write in the function before this
    /// one is not the answer to anything.
    pub fn last_write_to(&mut self, reg: &str, before: Va) -> Option<Va> {
        let floor = self.function_at(before).map_or(Va::ZERO, |f| f.va);
        let mut va = before;
        for _ in 0..Self::DATAFLOW_LIMIT {
            va = self.prev_instruction(va)?;
            if va < floor {
                return None;
            }
            if self.registers_at(va).is_some_and(|used| used.writes(reg)) {
                return Some(va);
            }
        }
        None
    }

    /// Decode up to `count` instructions starting at `va`.
    pub fn disassemble(&mut self, va: Va, count: usize) -> Result<Vec<Instruction>> {
        if !self.image.is_mapped(va) {
            return Err(RedbgError::new(
                ErrorCode::NotFound,
                format!("address {va} is not mapped in this binary"),
            )
            .with_hint("`redbg info` lists the mapped sections"));
        }
        // Read enough for `count` instructions of the longest possible length, clamped to
        // what is actually readable so a decode never runs off the end of a mapping.
        let want = (count as u64).saturating_mul(u64::from(self.decoder.max_insn_len()));
        let available = self.image.readable_from(va).min(want);
        let bytes = self
            .image
            .read_slice(va, usize::try_from(available).unwrap_or(0))?;
        Ok(decode_all(&mut self.decoder, &bytes, va, count))
    }

    /// The section containing `va`, for the status line and for `info`.
    pub fn section_at(&self, va: Va) -> Option<&Section> {
        self.image.section_at(va)
    }

    /// The symbol exactly at `va`.
    pub fn symbol_at(&self, va: Va) -> Option<&Symbol> {
        self.image.symbol_at(va)
    }

    /// The nearest symbol at or before `va`, with the distance past it. This is what turns a
    /// bare address into `main+0x1c`.
    pub fn nearest_symbol(&self, va: Va) -> Option<(&Symbol, u64)> {
        let order = self.symbol_order.get_or_init(|| {
            let mut order: Vec<u32> = (0..self.image.symbols.len())
                .filter(|i| self.image.symbols.get(*i).is_some_and(|s| !s.is_import))
                .filter_map(|i| u32::try_from(i).ok())
                .collect();
            order.sort_by_key(|i| self.nth_symbol(*i).map_or(u64::MAX, |s| s.va.raw()));
            order
        });
        // The last symbol at or below `va`, and then the first of however many share that
        // address — the same one the scan this replaced settled on.
        let past =
            order.partition_point(|i| self.nth_symbol(*i).is_some_and(|s| s.va.raw() <= va.raw()));
        let addr = self.nth_symbol(*order.get(past.checked_sub(1)?)?)?.va.raw();
        let first = order
            .get(..past)?
            .partition_point(|i| self.nth_symbol(*i).is_some_and(|s| s.va.raw() < addr));
        let sym = self.nth_symbol(*order.get(first)?)?;
        Some((sym, va.raw().saturating_sub(sym.va.raw())))
    }

    fn nth_symbol(&self, i: u32) -> Option<&Symbol> {
        self.image.symbols.get(usize::try_from(i).ok()?)
    }
}

/// Open (or create) the session store for an image, and load whatever the user saved.
/// `(database, session directory, saved marks, why it is unavailable)`.
type SessionParts = (
    Option<redbg_session::SessionDb>,
    Option<PathBuf>,
    redbg_model::Marks,
    Option<String>,
);

fn open_session(image: &LoadedImage) -> SessionParts {
    fn unavailable(reason: &redbg_model::RedbgError) -> SessionParts {
        (
            None,
            None,
            redbg_model::Marks::default(),
            Some(reason.message().to_string()),
        )
    }

    let store = match redbg_session::Store::discover() {
        Ok(store) => store,
        Err(e) => return unavailable(&e),
    };
    if let Err(e) = store.ensure_created() {
        return unavailable(&e);
    }

    let hash = content_hash(image);
    let name = image.path().file_name().map_or_else(
        || "unnamed".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    // Reuse this binary's existing session if it has one, so the datestamp records when
    // work on it started rather than when it was last opened.
    let id = match store.find_by_hash(&hash) {
        Ok(Some(existing)) => existing,
        _ => redbg_session::SessionId::new(&redbg_session::stamp::now_utc(), &name, &hash),
    };
    let paths = store.paths_for(&id);
    if let Err(e) = paths.ensure_created() {
        return unavailable(&e);
    }

    let dir = Some(paths.root().to_path_buf());
    match redbg_session::SessionDb::open(&paths.session_db()) {
        Ok(db) => {
            let marks = db.load_marks().unwrap_or_default();
            (Some(db), dir, marks, None)
        }
        Err(e) => (
            None,
            dir,
            redbg_model::Marks::default(),
            Some(e.message().to_string()),
        ),
    }
}

/// Above this, identify by head, tail and length instead: hashing a multi-gigabyte
/// firmware image before the first frame would be a visible stall.
const HASH_FULL_LIMIT: usize = 64 << 20;

/// How a binary's identity hash was derived, recorded so a manifest is reproducible: a
/// head/tail hash and a full hash of the same file are different strings, and a reader has
/// to know which scheme produced the one they hold.
pub const fn hash_scheme(byte_len: usize) -> &'static str {
    if byte_len <= HASH_FULL_LIMIT {
        "blake3-full"
    } else {
        "blake3-head-tail-64MiB"
    }
}

/// Identity for the session store: the file's contents, so moving or renaming it keeps the
/// user's work attached.
fn content_hash(image: &LoadedImage) -> String {
    const FULL_LIMIT: usize = HASH_FULL_LIMIT;

    let bytes = image.file_bytes();
    let mut hasher = blake3::Hasher::new();
    if bytes.len() <= FULL_LIMIT {
        hasher.update(bytes);
    } else {
        let head = bytes.get(..FULL_LIMIT / 2).unwrap_or_default();
        let tail = bytes
            .get(bytes.len() - FULL_LIMIT / 2..)
            .unwrap_or_default();
        hasher.update(head);
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(tail);
    }
    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use std::path::PathBuf;

    /// Point the session store at a scratch directory for the whole test run.
    ///
    /// Without this every test that renames or bookmarks writes into the developer's real
    /// `~/.redbg`, which pollutes their sessions and — worse — makes tests pass or fail
    /// depending on what a previous run left behind.
    use redbg_session::isolate_for_tests as isolate_session_store;

    fn fixture(name: &str) -> Option<PathBuf> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name);
        p.exists().then_some(p)
    }

    /// A document with no session store, so tests cannot see each other's annotations.
    /// Re-analysing throws away what a tool produced and keeps what a person did. Getting
    /// that backwards would destroy the only part of a session that cannot be rebuilt.
    #[test]
    fn clearing_the_derived_caches_keeps_the_marks() {
        redbg_session::isolate_for_tests();
        let Some(path) = fixture("macho-x86_64") else {
            return;
        };
        // A real session, so there is a snapshot and a database to clear.
        let Ok(mut doc) = Document::open(&path, &LoadOptions::default()) else {
            return;
        };
        let Some(dir) = doc.session_dir().map(Path::to_path_buf) else {
            return;
        };
        let va = doc.start_address().unwrap_or(Va::ZERO);
        doc.set_mark(va, redbg_model::MarkKind::Comment, "mine");
        doc.rename(va, "my_name");

        let snapshot = crate::snapshot::path_in(&dir);
        assert!(snapshot.exists(), "a cold open leaves a snapshot behind");

        assert!(doc.clear_derived().is_ok(), "clearing should not fail");
        assert!(!snapshot.exists(), "the snapshot is derived and must go");

        // Re-open: the analysis is rebuilt from the file, the annotations come back.
        let Ok(again) = Document::open(&path, &LoadOptions::default()) else {
            return;
        };
        assert_eq!(
            again.marks().comment(va),
            Some("mine"),
            "a comment is not a cache"
        );
        assert_eq!(again.marks().name(va), Some("my_name"), "nor is a name");
        assert!(!again.functions().is_empty(), "and the analysis is back");
    }

    fn open(name: &str) -> Option<Document> {
        isolate_session_store();
        let path = fixture(name)?;
        Document::open_ephemeral(path, &LoadOptions::default()).ok()
    }

    /// A document that does use the session store, for the persistence tests themselves.
    #[allow(dead_code)]
    fn open_persistent(name: &str) -> Option<Document> {
        isolate_session_store();
        let path = fixture(name)?;
        Some(Document::open(path, &LoadOptions::default()).unwrap())
    }

    /// Cancelling must fail the analysis rather than hand back a partial index: a listing
    /// built on half a sweep is silently wrong about where instructions start.
    #[test]
    fn a_cancelled_analysis_fails_rather_than_returning_half_an_index() {
        let Some(path) = fixture("macho-arm64") else {
            return;
        };
        let Ok(image) = LoadedImage::open(path, &LoadOptions::default()) else {
            return;
        };
        let monitor = Monitor::new();
        monitor.cancel();
        let code = analyse(&image, &monitor).err().map(|e| e.code());
        assert_eq!(code, Some(redbg_model::ErrorCode::Cancelled));
    }

    /// Warm opens do no analysis, so a watcher must see finished tiers rather than a bar
    /// that never moves.
    #[test]
    fn a_warm_open_reports_every_tier_finished() {
        isolate_session_store();
        let Some(path) = fixture("macho-arm64") else {
            return;
        };
        let opts = LoadOptions::default();
        // The first open writes the snapshot; the second reads it.
        let _ = Document::open(&path, &opts);
        let monitor = Monitor::new();
        let Ok(_doc) = Document::open_watched(&path, &opts, &monitor) else {
            return;
        };
        for tier in redbg_analysis::Tier::ALL {
            assert_eq!(
                monitor.state(tier),
                redbg_analysis::TierState::Done,
                "{tier:?}"
            );
        }
    }

    #[test]
    fn opens_and_disassembles_a_real_binary() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let start = doc.start_address().unwrap();
        let insns = doc.disassemble(start, 10).unwrap();
        assert_eq!(insns.len(), 10);
        assert_eq!(insns[0].va, start);
    }

    #[test]
    fn a_patch_changes_the_bytes_and_every_way_back_restores_them() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let va = doc.start_address().unwrap();
        let original = doc.image().read_slice(va, 4).unwrap().to_vec();
        let replacement = vec![0x1f, 0x20, 0x03, 0xd5]; // aarch64 nop
        assert_ne!(original, replacement, "pick a patch that changes something");

        doc.patch(va, &replacement).unwrap();
        assert_eq!(doc.image().read_slice(va, 4).unwrap().to_vec(), replacement);
        assert!(doc.image().is_patched(va));

        // `z` swaps, and swaps back — and the mark still knows which one was the original,
        // so deleting it after an odd number of swaps restores the binary, not the patch.
        doc.swap_patch(va).unwrap();
        assert_eq!(doc.image().read_slice(va, 4).unwrap().to_vec(), original);
        doc.swap_patch(va).unwrap();
        assert_eq!(doc.image().read_slice(va, 4).unwrap().to_vec(), replacement);

        // Undo puts the bytes back without knowing anything about bytes.
        doc.undo().unwrap();
        doc.undo().unwrap();
        doc.undo().unwrap();
        assert_eq!(
            doc.image().read_slice(va, 4).unwrap().to_vec(),
            original,
            "undo must reach the bytes, not only the mark"
        );
    }

    #[test]
    fn deleting_the_mark_reverts_the_patch_even_mid_swap() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let va = doc.start_address().unwrap();
        let original = doc.image().read_slice(va, 4).unwrap().to_vec();
        doc.patch(va, &[0x1f, 0x20, 0x03, 0xd5]).unwrap();
        // Swapped to showing the original: the mark must still know which is which.
        doc.swap_patch(va).unwrap();

        // Exactly what the Marks tab does, with no idea that patches exist.
        doc.remove_mark(va, redbg_model::MarkKind::Patch);
        assert_eq!(doc.image().read_slice(va, 4).unwrap().to_vec(), original);
        assert!(!doc.image().is_patched(va));
    }

    #[test]
    fn a_patch_must_be_the_size_of_what_it_replaces() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let va = doc.start_address().unwrap();
        // Anything else would move every instruction after it, which is a different and
        // much larger operation than editing one line.
        let err = doc.patch(va, &[0x90]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(doc.patch(va, &[]).is_err(), "and nothing is not a patch");
    }

    #[test]
    fn a_rename_is_visible_through_every_accessor_a_pane_uses() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let main = doc.resolve("main").unwrap();
        doc.rename(main, "parse_args");

        // Each of these backs a different pane: the listing header and inline operands,
        // the Functions and Imports tabs, the pseudocode rewrite, and the "which function
        // is this in" column the panels and the CLI share. One address, one name.
        assert_eq!(doc.name_at(main), Some("parse_args"));
        assert_eq!(doc.label_at(main).as_deref(), Some("parse_args"));
        assert_eq!(doc.marks().name(main), Some("parse_args"));
        assert_eq!(doc.function_name_at(main).as_deref(), Some("parse_args"));
        assert!(
            doc.functions().iter().any(|f| f.va == main),
            "the function itself is untouched; only its name is the user's"
        );

        // And a swap has to move all of them back together, not just the one the key was
        // pressed on.
        let original = doc.swap_name(main).unwrap();
        assert_ne!(original, "parse_args");
        assert_eq!(doc.name_at(main), Some(original.as_str()));
        assert_eq!(
            doc.function_name_at(main).as_deref(),
            Some(original.as_str())
        );
        doc.swap_name(main);
        assert_eq!(doc.name_at(main), Some("parse_args"));
    }

    #[test]
    fn what_set_this_register_walks_back_to_the_instruction_that_wrote_it() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        // Find a line that reads a register, then ask what wrote it and check that the
        // answer really does write it. Asserting on a fixed address would only test that
        // the fixture had not been rebuilt.
        let start = doc.start_address().unwrap();
        let addrs: Vec<Va> = (0..200)
            .scan(start, |va, _| {
                let here = *va;
                *va = doc.next_instruction(here)?;
                Some(here)
            })
            .collect();

        let mut checked = 0;
        for va in addrs {
            let Some(used) = doc.registers_at(va) else {
                continue;
            };
            let Some(reg) = used.reads.first().map(ToString::to_string) else {
                continue;
            };
            let Some(wrote) = doc.last_write_to(&reg, va) else {
                continue;
            };
            assert!(wrote < va, "the answer must be earlier than the question");
            assert!(
                doc.registers_at(wrote).is_some_and(|u| u.writes(&reg)),
                "{wrote} was reported as setting {reg} but does not write it"
            );
            checked += 1;
            if checked >= 5 {
                break;
            }
        }
        assert!(
            checked > 0,
            "found nothing to check; the walk is not running"
        );
    }

    #[test]
    fn a_register_nothing_wrote_has_no_answer_rather_than_a_wrong_one() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let start = doc.start_address().unwrap();
        assert_eq!(
            doc.last_write_to("no_such_register", start),
            None,
            "a name no instruction writes must come back empty"
        );
    }

    #[test]
    fn searching_finds_what_the_listing_shows_not_what_the_decoder_returns() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let start = doc.start_address().unwrap();
        // `main` appears on a call line as the name the listing substitutes for the bare
        // address, and as the header on its own first instruction. Searching the decoded
        // text alone would find neither.
        let query = crate::Query::parse("main").unwrap();
        let found = doc.search(&query, start, 32).unwrap();
        assert!(
            !found.hits.is_empty(),
            "a name the listing puts on screen must be findable"
        );
        let main = doc.resolve("main").unwrap();
        assert!(
            found.hits.iter().any(|h| h.va == main),
            "including the function's own first line: {:x?}",
            found.hits.iter().map(|h| h.va.raw()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_register_search_reads_the_operands_the_decoder_knows_about() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let start = doc.start_address().unwrap();
        let Some(reg) = doc
            .registers_at(start)
            .and_then(|u| u.reads.first().or_else(|| u.writes.first()).cloned())
        else {
            return;
        };
        let hits = doc
            .search(
                &crate::Query::parse(&format!("reg:{reg}")).unwrap(),
                start,
                8,
            )
            .unwrap();
        assert!(!hits.hits.is_empty(), "{reg} is used at the entry point");
    }

    /// A search over a large image runs for seconds; stopping it must give back what it
    /// found and say it was stopped, which is a different answer from running out of budget.
    #[test]
    fn a_cancelled_search_says_it_was_cancelled() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let start = doc.start_address().unwrap();
        let monitor = Monitor::new();
        monitor.cancel();
        let found = doc
            .search_watched(
                &crate::Query::parse("insn:ret").unwrap(),
                start,
                64,
                &monitor,
            )
            .unwrap();
        assert!(found.cancelled);
        assert!(
            !found.truncated,
            "cancelled is not the same as out of budget"
        );
    }

    /// `pseudo:` reads the cache and never fills it: an empty cache is an empty cache, not
    /// an absence of matches, and not a reason to start a decompiler run nobody asked for.
    #[test]
    fn searching_pseudocode_with_an_empty_cache_says_so() {
        isolate_session_store();
        let Some(path) = fixture("macho-arm64") else {
            return;
        };
        let Ok(mut doc) = Document::open(path, &LoadOptions::default()) else {
            return;
        };
        let start = doc.start_address().unwrap();
        let query = crate::Query::parse("pseudo:return").unwrap();
        // A session that has decompiled before is a legitimate state, and then the search
        // simply runs; only the failure has to be informative.
        if let Err(e) = doc.search(&query, start, 8) {
            assert!(
                e.message().contains("pseudocode"),
                "unhelpful: {}",
                e.message()
            );
        }
    }

    #[test]
    fn a_scoped_search_asks_the_right_index() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let start = doc.start_address().unwrap();

        let names = doc
            .search(&crate::Query::parse("sym:helper").unwrap(), start, 32)
            .unwrap();
        assert!(names.hits.iter().any(|h| h.text.contains("helper_a")));

        // The first four bytes at the entry point, as a literal pattern, must find the
        // entry point.
        let bytes = doc.image().read_slice(start, 4).unwrap().to_vec();
        let pattern = bytes.iter().fold(String::new(), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02x} ");
            acc
        });
        let hits = doc
            .search(
                &crate::Query::parse(&format!("bytes:{pattern}")).unwrap(),
                start,
                64,
            )
            .unwrap();
        assert!(
            hits.hits.iter().any(|h| h.va == start),
            "a literal byte pattern must find the bytes it was taken from"
        );

        // A wildcard must widen the same search, never narrow it.
        let wild = format!("bytes:?? {}", &pattern[3..]);
        let wide = doc
            .search(&crate::Query::parse(&wild).unwrap(), start, 64)
            .unwrap();
        assert!(wide.hits.len() >= hits.hits.len());
    }

    #[test]
    fn a_search_with_no_matches_says_so_rather_than_guessing() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let start = doc.start_address().unwrap();
        let found = doc
            .search(
                &crate::Query::parse("sym:zzzz_no_such_symbol").unwrap(),
                start,
                8,
            )
            .unwrap();
        assert!(found.hits.is_empty());
        assert!(!found.truncated, "empty is not the same as cut short");
    }

    #[test]
    fn resolves_every_address_spelling() {
        let Some(doc) = open("elf-x86_64") else {
            return;
        };
        let entry = doc.start_address().unwrap();
        assert_eq!(doc.resolve("entry").unwrap(), entry);
        assert_eq!(doc.resolve(&format!("{:#x}", entry.raw())).unwrap(), entry);
        assert_eq!(doc.resolve(&format!("{:x}h", entry.raw())).unwrap(), entry);
        assert_eq!(doc.resolve(&entry.raw().to_string()).unwrap(), entry);
        assert!(doc.resolve("main").is_ok(), "symbol lookup");
        assert!(doc.resolve(".text").is_ok(), "section lookup");
        assert!(doc.resolve("no_such_thing").is_err());
        assert!(doc.resolve("").is_err());
    }

    #[test]
    fn addresses_can_be_arithmetic() {
        let Some(doc) = open("elf-x86_64") else {
            return;
        };
        let main = doc.resolve("main").unwrap();

        assert_eq!(doc.resolve("main + 0x10").unwrap(), main.offset(0x10));
        assert_eq!(doc.resolve("main+0x10").unwrap(), main.offset(0x10));
        assert_eq!(doc.resolve("main - 8").unwrap(), main.back(8));
        assert_eq!(doc.resolve("0x1000 + 0x10").unwrap(), Va(0x1010));
        assert_eq!(
            doc.resolve("entry + 4").unwrap(),
            doc.start_address().unwrap().offset(4)
        );
        // Several terms.
        assert_eq!(doc.resolve("0x1000 + 0x10 + 0x5").unwrap(), Va(0x1015));
        assert_eq!(doc.resolve("0x1000 + 0x20 - 0x10").unwrap(), Va(0x1010));
    }

    #[test]
    fn arithmetic_that_leaves_the_address_space_is_refused() {
        let Some(doc) = open("elf-x86_64") else {
            return;
        };
        // Going below zero is a mistake worth reporting, not wrapping around to the top of
        // the address space.
        let err = doc.resolve("0x10 - 0x100").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn a_symbol_containing_a_dash_is_not_split_into_terms() {
        // `-` is legal inside a name, so only one separating two terms is an operator.
        let Some(doc) = open("elf-x86_64") else {
            return;
        };
        assert!(
            doc.resolve("no-such-symbol").is_err(),
            "resolves as one name, not three"
        );
    }

    #[test]
    fn functions_and_user_names_resolve_too() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let Some(f) = doc.functions().first().map(|f| (f.va, f.name.clone())) else {
            return;
        };
        assert_eq!(
            doc.resolve(&f.1).unwrap(),
            f.0,
            "a discovered function name"
        );

        doc.rename(f.0, "my_renamed_thing");
        assert_eq!(
            doc.resolve("my_renamed_thing").unwrap(),
            f.0,
            "a name the user gave"
        );
    }

    #[test]
    fn mach_o_underscore_prefix_is_forgiven() {
        let Some(doc) = open("macho-arm64") else {
            return;
        };
        // The symbol is `_main`; typing `main` must still find it.
        let by_plain = doc.resolve("main");
        let by_underscore = doc.resolve("_main");
        assert!(by_plain.is_ok() && by_underscore.is_ok());
        assert_eq!(by_plain.unwrap(), by_underscore.unwrap());
    }

    #[test]
    fn undo_restores_the_previous_annotation() {
        let Some(mut doc) = open("macho-x86_64") else {
            return;
        };
        let va = Va(0x1_0000_0960);

        doc.rename(va, "first");
        assert_eq!(doc.marks().name(va), Some("first"));
        doc.rename(va, "second");
        assert_eq!(doc.marks().name(va), Some("second"));

        assert!(doc.undo().is_some());
        assert_eq!(
            doc.marks().name(va),
            Some("first"),
            "back to what it replaced"
        );
        assert!(doc.undo().is_some());
        assert_eq!(doc.marks().name(va), None, "and back to no name at all");
    }

    #[test]
    fn redo_reapplies_what_undo_took_away() {
        let Some(mut doc) = open("macho-fat") else {
            return;
        };
        let va = Va(0x1_0000_0960);
        doc.rename(va, "first");
        doc.rename(va, "second");

        doc.undo();
        assert_eq!(doc.marks().name(va), Some("first"));
        doc.redo();
        assert_eq!(doc.marks().name(va), Some("second"), "redo puts it back");

        doc.undo();
        doc.undo();
        assert_eq!(doc.marks().name(va), None);
        doc.redo();
        doc.redo();
        assert_eq!(
            doc.marks().name(va),
            Some("second"),
            "and all the way forward again"
        );
    }

    #[test]
    fn a_new_edit_discards_the_redo_future() {
        let Some(mut doc) = open("macho-fat") else {
            return;
        };
        let va = Va(0x1_0000_0960);
        doc.rename(va, "a");
        doc.undo();
        assert_eq!(doc.redo_depth(), 1);
        doc.rename(va, "b");
        assert_eq!(doc.redo_depth(), 0, "a fresh edit invalidates the future");
        assert!(doc.redo().is_none());
    }

    #[test]
    fn undo_on_an_empty_stack_does_nothing() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        assert!(doc.undo().is_none());
        assert_eq!(doc.undo_depth(), 0);
    }

    #[test]
    fn undoing_does_not_itself_become_undoable() {
        // Otherwise undo would only ever toggle between two states.
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let va = Va(0x1_0000_0960);
        doc.rename(va, "name");
        assert_eq!(doc.undo_depth(), 1);
        doc.undo();
        assert_eq!(doc.undo_depth(), 0);
        assert!(doc.undo().is_none());
    }

    #[test]
    fn undo_covers_every_kind_of_annotation() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let va = Va(0x1_0000_0960);
        doc.set_mark(va, redbg_model::MarkKind::Comment, "why");
        doc.set_mark(va, redbg_model::MarkKind::Bookmark, "here");
        doc.rename(va, "thing");

        doc.undo();
        assert_eq!(doc.marks().name(va), None);
        doc.undo();
        assert!(!doc.marks().has_bookmark(va));
        doc.undo();
        assert_eq!(doc.marks().comment(va), None);
    }

    #[test]
    fn the_undo_stack_is_bounded() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        for i in 0..(MAX_UNDO + 50) {
            doc.rename(Va(0x1_0000_0960), format!("n{i}"));
        }
        assert_eq!(
            doc.undo_depth(),
            MAX_UNDO,
            "an unbounded stack is a slow leak"
        );
    }

    #[test]
    fn unmapped_addresses_are_refused_with_a_hint() {
        let Some(mut doc) = open("macho-arm64") else {
            return;
        };
        let err = doc.disassemble(Va(0x10), 4).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert!(err.hint().is_some(), "must say how to find valid addresses");
    }

    #[test]
    fn references_are_ordered_by_address_and_carry_a_direction() {
        let Some(doc) = open("macho-arm64") else {
            return;
        };
        // A function with callers and callees both.
        let Some(f) = doc
            .functions()
            .iter()
            .find(|f| doc.reference_count(f.va) > 2 && f.size.is_some())
        else {
            return;
        };
        let refs = doc.references(f.va, 64);
        assert!(refs.len() > 2);

        let addrs: Vec<u64> = refs.iter().map(|r| r.addr.raw()).collect();
        let mut sorted = addrs.clone();
        sorted.sort_unstable();
        assert_eq!(addrs, sorted, "references must read in address order");
    }

    #[test]
    fn outgoing_references_exclude_jumps_inside_the_same_function() {
        // Every loop head would otherwise appear as an outgoing reference, burying the
        // calls that actually leave the function.
        let Some(doc) = open("macho-arm64") else {
            return;
        };
        for f in doc.functions().iter().filter(|f| f.size.is_some()).take(40) {
            let end = f.va.raw() + f.size.unwrap_or(0);
            for r in doc.references(f.va, 64) {
                if r.direction == Direction::Out {
                    let inside = r.addr.raw() >= f.va.raw() && r.addr.raw() < end;
                    assert!(!inside, "{} points inside its own body", r.addr);
                }
            }
        }
    }

    #[test]
    fn the_reference_limit_is_respected() {
        let Some(doc) = open("macho-arm64") else {
            return;
        };
        let Some(f) = doc
            .functions()
            .iter()
            .max_by_key(|f| doc.reference_count(f.va))
        else {
            return;
        };
        assert!(doc.references(f.va, 3).len() <= 3);
    }

    #[test]
    fn nearest_symbol_gives_an_offset() {
        let Some(doc) = open("elf-x86_64") else {
            return;
        };
        let main = doc.resolve("main").unwrap();
        let (sym, off) = doc.nearest_symbol(main.offset(4)).unwrap();
        assert_eq!(sym.va, main);
        assert_eq!(off, 4);
    }
}

/// Which way a reference points, relative to the address being asked about.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Direction {
    /// Something else refers here.
    In,
    /// This refers to something else.
    Out,
}

impl Direction {
    pub const fn label(self) -> &'static str {
        match self {
            Self::In => "in ",
            Self::Out => "out",
        }
    }
}

/// One reference, with the direction it points.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reference {
    pub addr: Va,
    pub kind: redbg_model::RefKind,
    pub direction: Direction,
}
