//! The loaded image: what every other crate sees instead of a file format.

use redbg_model::{
    AddrRange, Arch, BinFormat, Endian, ErrorCode, FileOffset, MemorySource, RedbgError, Region,
    Result, Section, Segment, Slice, Symbol, Va,
};
use std::borrow::Cow;
use std::path::Path;

use crate::addrmap::{AddressMap, MapEntry};
use crate::mmap::MappedFile;

/// Caps that bound work derived from header fields.
///
/// Every one of these numbers is read out of the file, so every one of them is an
/// attacker's choice. A 64-byte ELF can claim 65535 program headers and two million
/// symbols; without caps that becomes an allocation storm before a single instruction is
/// decoded (PLAN.md §3 Law 7).
pub(crate) const MAX_SECTIONS: usize = 65_536;
pub(crate) const MAX_SEGMENTS: usize = 4_096;
pub(crate) const MAX_SYMBOLS: usize = 4_000_000;

/// How the image was loaded, for the UI and for `redbg info`.
#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    /// Which slice of a universal binary to open. `None` picks the host architecture, then
    /// the first slice.
    pub arch: Option<Arch>,
    /// Treat the input as headerless bytes at this base address.
    pub raw: Option<RawOptions>,
}

#[derive(Clone, Copy, Debug)]
pub struct RawOptions {
    pub arch: Arch,
    pub base: Va,
}

/// A binary, parsed and mapped.
#[derive(Debug)]
pub struct LoadedImage {
    file: MappedFile,
    map: AddressMap,
    pub format: BinFormat,
    pub arch: Arch,
    pub endian: Endian,
    pub bits: u8,
    pub image_base: Va,
    pub entry: Option<Va>,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    pub symbols: Vec<Symbol>,
    /// Exact function addresses declared by the format, where it declares them.
    ///
    /// Mach-O's `LC_FUNCTION_STARTS` survives stripping, so this is often the only ground
    /// truth about functions a system binary offers.
    pub function_starts: Vec<Va>,
    /// Populated for universal binaries; empty otherwise.
    pub slices: Vec<Slice>,
    /// Where this architecture's slice begins in the file. Zero for a thin binary.
    pub slice_offset: FileOffset,
    /// Non-fatal problems found while parsing. Shown in the UI rather than swallowed: a
    /// binary that parsed "with reservations" is exactly the kind a reverse engineer wants
    /// to know about.
    pub warnings: Vec<String>,
    /// Bytes the user has changed, laid over the file on every read.
    ///
    /// Inside the image rather than beside it. A patch that only some readers saw would
    /// put the listing, the analysis and whatever gets written to disk on three different
    /// versions of the same binary.
    patches: std::collections::BTreeMap<u64, Vec<u8>>,
}

impl LoadedImage {
    /// Parse and map the file at `path`.
    pub fn open(path: impl AsRef<Path>, options: &LoadOptions) -> Result<Self> {
        let file = MappedFile::open(path)?;
        Self::from_mapped(file, options)
    }

    pub fn from_mapped(file: MappedFile, options: &LoadOptions) -> Result<Self> {
        if let Some(raw) = options.raw {
            return crate::formats::raw::load(file, raw);
        }
        let parsed = crate::formats::detect(file.bytes());
        match parsed {
            DetectedFormat::Elf => crate::formats::elf::load(file),
            DetectedFormat::MachO | DetectedFormat::FatMachO => {
                crate::formats::macho::load(file, options.arch)
            }
            DetectedFormat::Pe => crate::formats::pe::load(file),
            DetectedFormat::Unknown => Err(RedbgError::new(
                ErrorCode::BadFormat,
                "not a recognised object file (ELF, PE, or Mach-O)",
            )
            .with_path(file.path())
            .with_hint("use --raw --arch <arch> --base <addr> to open it as headerless bytes")),
        }
    }

    pub(crate) fn new(parts: ImageParts) -> Self {
        let ImageParts {
            file,
            format,
            arch,
            endian,
            image_base,
            entry,
            sections,
            segments,
            symbols,
            function_starts,
            slices,
            slice_offset,
            entries,
            warnings,
        } = parts;
        let map = AddressMap::new(entries);

        // Canonical symbol order: defined symbols by address, then imports by name.
        // Imports have no meaningful address — they are resolved at load time — so leaving
        // them interleaved puts a wall of zero-address entries at the top of every symbol
        // list, which is exactly where the useful ones should be.
        let mut symbols = symbols;
        symbols.sort_by(|a, b| {
            a.is_import
                .cmp(&b.is_import)
                .then(a.va.raw().cmp(&b.va.raw()))
                .then_with(|| a.name.cmp(&b.name))
        });

        Self {
            file,
            map,
            format,
            arch,
            endian,
            bits: arch.bits(),
            image_base,
            entry,
            sections,
            segments,
            symbols,
            function_starts,
            slices,
            slice_offset,
            warnings,
            patches: std::collections::BTreeMap::new(),
        }
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }

    pub fn file_len(&self) -> u64 {
        self.file.len()
    }

    pub fn file_bytes(&self) -> &[u8] {
        self.file.bytes()
    }

    pub fn address_map(&self) -> &AddressMap {
        &self.map
    }

    /// Where the listing should open.
    ///
    /// The declared entry point, if it is actually mapped. A stripped or damaged binary can
    /// name an entry that is not in any segment — falling back to the first executable
    /// address is better than opening on nothing, and the caller can tell the difference
    /// because [`Self::entry`] stays `None`.
    pub fn start_address(&self) -> Option<Va> {
        self.entry
            .filter(|va| self.map.entry_at(*va).is_some())
            .or_else(|| self.map.first_executable())
            .or_else(|| self.map.min_va())
    }

    /// Executable ranges, in address order — what the sweep in §7.5 walks.
    /// The ranges that actually hold instructions.
    ///
    /// Sections where there are sections, segment permissions only as a fallback. Mach-O
    /// maps the whole `__TEXT` segment `r-x`, so trusting the permission bits puts
    /// `__cstring` and `__const` in the list: the sweep then disassembles string literals,
    /// and a function whose extent runs to the next one claims addresses in them. On
    /// `/bin/ls` that was the difference between 3,817 instructions and 7,858.
    pub fn executable_ranges(&self) -> Vec<AddrRange> {
        let code: Vec<AddrRange> = self
            .sections
            .iter()
            .filter(|s| s.kind == redbg_model::SectionKind::Code && s.size > 0)
            .map(|s| AddrRange::new(s.va, s.size))
            .collect();
        if !code.is_empty() {
            return code;
        }
        // A raw image, or a binary whose section table is gone. The permissions are all
        // there is left to go on, and they are better than nothing.
        self.map
            .entries()
            .iter()
            .filter(|e| e.perms.execute)
            .map(MapEntry::range)
            .collect()
    }

    pub fn section_at(&self, va: Va) -> Option<&Section> {
        self.sections.iter().find(|s| s.contains(va))
    }

    /// Symbol exactly at `va`.
    pub fn symbol_at(&self, va: Va) -> Option<&Symbol> {
        self.symbols.iter().find(|s| s.va == va)
    }

    pub fn va_to_file(&self, va: Va) -> Option<FileOffset> {
        self.map.va_to_file(va)
    }

    pub fn file_to_va(&self, off: FileOffset) -> Option<Va> {
        self.map.file_to_va(off)
    }
}

/// Everything a format parser produces. Keeps [`LoadedImage::new`] from having a dozen
/// positional arguments.
pub(crate) struct ImageParts {
    pub file: MappedFile,
    pub format: BinFormat,
    pub arch: Arch,
    pub endian: Endian,
    pub image_base: Va,
    pub entry: Option<Va>,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    pub symbols: Vec<Symbol>,
    pub function_starts: Vec<Va>,
    pub slices: Vec<Slice>,
    pub slice_offset: FileOffset,
    pub entries: Vec<MapEntry>,
    pub warnings: Vec<String>,
}

impl LoadedImage {
    /// Lay `bytes` over the image at `va`.
    pub fn set_patch(&mut self, va: Va, bytes: Vec<u8>) {
        if bytes.is_empty() {
            self.patches.remove(&va.raw());
        } else {
            self.patches.insert(va.raw(), bytes);
        }
    }

    pub fn clear_patch(&mut self, va: Va) {
        self.patches.remove(&va.raw());
    }

    #[must_use]
    pub fn is_patched(&self, va: Va) -> bool {
        self.patches.contains_key(&va.raw())
    }

    /// Every patch, in address order — what a writer needs to put them on disk.
    pub fn patches(&self) -> impl Iterator<Item = (Va, &[u8])> {
        self.patches.iter().map(|(va, b)| (Va(*va), b.as_slice()))
    }

    /// Does any patch fall inside `[va, va + len)`?
    fn patched_within(&self, va: Va, len: usize) -> bool {
        let end = va.raw().saturating_add(len as u64);
        self.patches
            .range(..end)
            .next_back()
            .is_some_and(|(at, bytes)| at.saturating_add(bytes.len() as u64) > va.raw())
    }

    /// Overwrite the parts of `buf` that patches cover. `buf` starts at `va`.
    fn overlay(&self, va: Va, buf: &mut [u8]) {
        let end = va.raw().saturating_add(buf.len() as u64);
        for (at, bytes) in self.patches.range(..end) {
            let patch_end = at.saturating_add(bytes.len() as u64);
            if patch_end <= va.raw() {
                continue;
            }
            // Clip the patch to the window, on both sides: a read can begin in the middle
            // of a patch or end in the middle of one.
            let from = va.raw().saturating_sub(*at);
            let into = at.saturating_sub(va.raw());
            let (Ok(from), Ok(into)) = (usize::try_from(from), usize::try_from(into)) else {
                continue;
            };
            let Some(src) = bytes.get(from..) else {
                continue;
            };
            let Some(dst) = buf.get_mut(into..) else {
                continue;
            };
            let n = src.len().min(dst.len());
            if let (Some(dst), Some(src)) = (dst.get_mut(..n), src.get(..n)) {
                dst.copy_from_slice(src);
            }
        }
    }
}

impl MemorySource for LoadedImage {
    fn regions(&self) -> &[Region] {
        self.map.regions()
    }

    fn read(&self, va: Va, buf: &mut [u8]) -> Result<usize> {
        let entry = self.map.entry_at(va).ok_or_else(|| unmapped(va))?;
        let Some(within) = entry.range().offset_of(va) else {
            return Err(unmapped(va));
        };

        // Split the request at the boundary between file-backed bytes and the zero-filled
        // tail, so a read straddling the end of `.bss`-style storage behaves the way the
        // loader would: real bytes, then zeroes, in one read.
        let from_file = entry.file_size.saturating_sub(within);
        let n_file = usize::try_from(from_file)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        if n_file > 0 {
            let off = entry.file_off.raw().saturating_add(within);
            let src = self.file.slice(off, from_file).unwrap_or_default();
            let n = n_file.min(src.len());
            buf.get_mut(..n)
                .and_then(|dst| src.get(..n).map(|s| dst.copy_from_slice(s)))
                .ok_or_else(|| unmapped(va))?;
        }
        let virtual_left = usize::try_from(entry.size.saturating_sub(within)).unwrap_or(usize::MAX);
        let total = virtual_left.min(buf.len());
        if let Some(tail) = buf.get_mut(n_file..total) {
            tail.fill(0);
        }
        if let Some(window) = buf.get_mut(..total) {
            self.overlay(va, window);
        }
        Ok(total)
    }

    fn read_slice(&self, va: Va, len: usize) -> Result<Cow<'_, [u8]>> {
        let entry = self.map.entry_at(va).ok_or_else(|| unmapped(va))?;
        let Some(within) = entry.range().offset_of(va) else {
            return Err(unmapped(va));
        };

        let from_file = entry.file_size.saturating_sub(within);
        // A patch in the window has to be laid over the bytes, which means owning them.
        // Unpatched reads keep the borrow, and that is nearly all of them.
        if from_file >= len as u64 && !self.patched_within(va, len) {
            // The common case: entirely file-backed, so hand back a borrow of the mapping
            // with no copy at all. This is the path the listing takes on every frame.
            let off = entry.file_off.raw().saturating_add(within);
            let slice = self
                .file
                .slice(off, len as u64)
                .ok_or_else(|| unmapped(va))?;
            return Ok(Cow::Borrowed(slice));
        }

        // Patched, or straddling the zero-filled tail: either way the result has to be
        // materialised.
        let mut out = vec![0u8; len.min(usize::try_from(entry.size - within).unwrap_or(len))];
        let n = self.read(va, &mut out)?;
        out.truncate(n);
        Ok(Cow::Owned(out))
    }
}

fn unmapped(va: Va) -> RedbgError {
    RedbgError::new(ErrorCode::NotFound, format!("address {va} is not mapped"))
}

/// What the magic bytes say this is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DetectedFormat {
    Elf,
    MachO,
    FatMachO,
    Pe,
    Unknown,
}

pub(crate) fn segment(name: &str, e: &MapEntry) -> Segment {
    Segment {
        name: name.to_string(),
        va: e.va,
        size: e.size,
        file_off: e.file_off,
        file_size: e.file_size,
        perms: e.perms,
    }
}
