//! Go binaries: the `pclntab`, the module data, and the build-info blob.
//!
//! Go's runtime needs function names at runtime — a panic prints a stack trace — so every
//! binary carries a complete function table, and `strip` cannot remove it. On a stripped Go
//! binary that table is the only source of function names, sizes, source files and line
//! numbers there is, which makes reading it correctly the highest-value thing redbg can do
//! for Go. The names recovered here are merged into the image's symbol table
//! ([`recovered_symbols`]), so everything downstream — address resolution, the function
//! list, listing labels, cross-references — sees `main.main` rather than `sub_10a4320`.
//!
//! Four table layouts have shipped. They are told apart by the header magic and read by
//! their own rules rather than by one optimistic guess, because reading a 1.16 table with
//! 1.20's rules yields confident nonsense rather than an error.

use redbg_binfmt::LoadedImage;
use redbg_model::{Endian, MemorySource, Provenance, Section, SectionKind, Symbol, SymbolKind, Va};
use serde::Serialize;

use crate::runtime::{read_cstr, read_ptr, read_u32, read_uint};

/// Caps, so a corrupt count cannot turn into an allocation (Law 7).
const MAX_FUNCS: u64 = 500_000;
const MAX_TYPES: usize = 200_000;
const MAX_ITABS: usize = 50_000;
/// No Go function is anywhere near this large; a bigger apparent extent means the next
/// table entry is not what it claimed to be.
const MAX_FUNC_SIZE: u64 = 1 << 24;

/// Go build information, embedded by the toolchain in every binary.
#[derive(Clone, Debug, Default, Serialize)]
pub struct GoBuildInfo {
    pub version: String,
    pub path: String,
    pub main: String,
    pub deps: Vec<String>,
    pub settings: Vec<(String, String)>,
}

/// One function from Go's `pclntab`.
#[derive(Clone, Debug, Serialize)]
pub struct GoFunc {
    pub name: String,
    #[serde(serialize_with = "hex")]
    pub va: Va,
    /// From the next table entry: the table is sorted and covers the text section without
    /// gaps, so one function's end is the next one's start.
    pub size: Option<u64>,
    pub file: Option<String>,
    pub line: Option<u32>,
}

/// A type named in the module's `typelinks` table.
#[derive(Clone, Debug, Serialize)]
pub struct GoType {
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
}

/// One interface-to-concrete-type binding, and the methods that implement it.
#[derive(Clone, Debug, Serialize)]
pub struct GoItab {
    pub interface_name: String,
    pub concrete_name: String,
    #[serde(serialize_with = "hex_all")]
    pub methods: Vec<Va>,
}

/// A goroutine's body, and the `go` statement that starts it.
#[derive(Clone, Debug, Serialize)]
pub struct Goroutine {
    #[serde(serialize_with = "hex")]
    pub site: Va,
    pub function: String,
}

/// Everything the Go pass found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct GoReport {
    pub build: Option<GoBuildInfo>,
    pub functions: Vec<GoFunc>,
    pub types: Vec<GoType>,
    pub itabs: Vec<GoItab>,
    /// Set when a table was located but could not be read — a layout this code does not
    /// know, or pointers it could not follow. Saying so beats an empty list that reads as
    /// "this binary has none".
    pub note: Option<String>,
}

// Taken by reference because that is the signature serde's `serialize_with` calls with.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn hex<S: serde::Serializer>(va: &Va, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{:#x}", va.raw()))
}

fn hex_all<S: serde::Serializer>(vas: &[Va], s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = s.serialize_seq(Some(vas.len()))?;
    for va in vas {
        seq.serialize_element(&format!("{:#x}", va.raw()))?;
    }
    seq.end()
}

/// Read everything Go leaves behind in `image`.
#[must_use]
pub fn analyze(image: &LoadedImage) -> GoReport {
    let mem: &dyn MemorySource = image;
    let mut report = GoReport {
        build: build_info(mem, &image.sections),
        ..GoReport::default()
    };

    let Some(tab) = PclnTab::find(mem, &image.sections) else {
        return report;
    };
    report.functions = tab.functions(mem);

    match Types::locate(image, &tab) {
        Some(types) => {
            report.types = types.all(image);
            report.itabs = types.itabs(image);
        }
        None => {
            report.note = Some(
                "the type region was not found, so no type or interface tables were read".into(),
            );
        }
    }
    report
}

/// The Go function table as symbols, ready to merge into the image's own.
///
/// Kept separate from [`analyze`] because it runs before analysis rather than for a report:
/// descent seeds functions from the symbol table, so these have to be there first.
#[must_use]
pub fn recovered_symbols(image: &LoadedImage) -> Vec<Symbol> {
    let Some(tab) = PclnTab::find(image, &image.sections) else {
        return Vec::new();
    };
    tab.functions(image)
        .into_iter()
        .map(|f| Symbol {
            name: f.name,
            demangled: None,
            va: f.va,
            size: f.size,
            kind: SymbolKind::Function,
            source: Provenance::Pclntab,
            is_import: false,
            is_export: false,
        })
        .collect()
}

/// Is there a Go build-info blob? The surest sign of Go, and it survives stripping.
#[must_use]
pub fn has_build_info(mem: &dyn MemorySource, sections: &[Section]) -> bool {
    build_info_offset(mem, sections).is_some()
}

// --- pclntab ----------------------------------------------------------------------------

/// Which `pclntab` layout a binary uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Layout {
    /// Go 1.2 – 1.15. No header past the magic; the table holds absolute addresses and
    /// every offset is measured from the table's own start.
    V12,
    /// Go 1.16 – 1.17. A full header, but no `textStart`, and pointer-width table entries.
    V116,
    /// Go 1.18 – 1.19. `textStart` arrives and table entries shrink to 32 bits.
    V118,
    /// Go 1.20 and later. As 1.18, plus `startLine` in each `_func`.
    V120,
}

impl Layout {
    const fn from_magic(magic: u32) -> Option<Self> {
        match magic {
            0xFFFF_FFFB => Some(Self::V12),
            0xFFFF_FFFA => Some(Self::V116),
            0xFFFF_FFF0 => Some(Self::V118),
            0xFFFF_FFF1 => Some(Self::V120),
            _ => None,
        }
    }

    /// Are table entries and `_func.entry` offsets from `textStart` rather than addresses?
    const fn relative(self) -> bool {
        matches!(self, Self::V118 | Self::V120)
    }

    /// Does this layout carry the file and line tables the way 1.16 introduced them?
    const fn has_line_tables(self) -> bool {
        !matches!(self, Self::V12)
    }
}

struct PclnTab {
    base: u64,
    ptr_size: u8,
    endian: Endian,
    layout: Layout,
    nfunc: u64,
    text_start: u64,
    /// Where `_func.nameoff` is measured from.
    funcname: u64,
    cutab: u64,
    filetab: u64,
    pctab: u64,
    functab: u64,
}

impl PclnTab {
    /// Locate the table by its magic rather than by section name: it is `__gopclntab` on
    /// Mach-O, `.gopclntab` on ELF, and unnamed on PE.
    fn find(mem: &dyn MemorySource, sections: &[Section]) -> Option<Self> {
        for s in sections {
            if s.name.to_lowercase().contains("gopclntab")
                && let Some(found) = Self::at(mem, s.va.raw(), sections)
            {
                return Some(found);
            }
        }
        for s in sections {
            if !s.is_materialised() || s.size < 16 {
                continue;
            }
            let len = usize::try_from(s.size).unwrap_or(0).min(16 << 20);
            let Ok(bytes) = mem.read_slice(s.va, len) else {
                continue;
            };
            let mut off = 0;
            // The linker always puts the table on an 8-byte boundary.
            while off + 8 <= bytes.len() {
                if let Some(found) = Self::at(mem, s.va.raw() + off as u64, sections) {
                    return Some(found);
                }
                off += 8;
            }
        }
        None
    }

    fn at(mem: &dyn MemorySource, va: u64, sections: &[Section]) -> Option<Self> {
        for endian in [Endian::Little, Endian::Big] {
            let layout = Layout::from_magic(read_u32(mem, va, endian)?)?;
            // The two pad bytes must be zero and the pointer size must be 4 or 8. Without
            // both checks a stray four bytes that happen to match the magic would be read
            // as a table.
            let bytes = mem.read_slice(Va::new(va), 8).ok()?;
            let ptr_size = *bytes.get(7)?;
            if *bytes.get(4)? != 0 || *bytes.get(5)? != 0 || !matches!(ptr_size, 4 | 8) {
                continue;
            }
            if let Some(tab) = Self::header(mem, va, layout, ptr_size, endian, sections) {
                return Some(tab);
            }
        }
        None
    }

    fn header(
        mem: &dyn MemorySource,
        base: u64,
        layout: Layout,
        ptr_size: u8,
        endian: Endian,
        sections: &[Section],
    ) -> Option<Self> {
        let p = u64::from(ptr_size);
        let field = |i: u64| read_uint(mem, base + 8 + i * p, ptr_size, endian);
        let mut tab = Self {
            base,
            ptr_size,
            endian,
            layout,
            nfunc: 0,
            text_start: 0,
            funcname: base,
            cutab: 0,
            filetab: 0,
            pctab: 0,
            functab: 0,
        };
        match layout {
            Layout::V12 => {
                tab.nfunc = field(0)?;
                tab.functab = base + 8 + p;
            }
            Layout::V116 => {
                tab.nfunc = field(0)?;
                tab.funcname = base.saturating_add(field(2)?);
                tab.cutab = base.saturating_add(field(3)?);
                tab.filetab = base.saturating_add(field(4)?);
                tab.pctab = base.saturating_add(field(5)?);
                tab.functab = base.saturating_add(field(6)?);
            }
            Layout::V118 | Layout::V120 => {
                tab.nfunc = field(0)?;
                tab.text_start = text_base(mem, sections, field(2)?);
                tab.funcname = base.saturating_add(field(3)?);
                tab.cutab = base.saturating_add(field(4)?);
                tab.filetab = base.saturating_add(field(5)?);
                tab.pctab = base.saturating_add(field(6)?);
                tab.functab = base.saturating_add(field(7)?);
            }
        }
        (tab.nfunc > 0).then_some(tab)
    }

    /// `(entry address, offset of the `_func` record)` for one table slot.
    fn entry(&self, mem: &dyn MemorySource, index: u64) -> Option<(u64, u64)> {
        if self.layout.relative() {
            let at = self.functab.checked_add(index.checked_mul(8)?)?;
            let entry = read_u32(mem, at, self.endian)?;
            let func = read_u32(mem, at + 4, self.endian)?;
            Some((
                self.text_start.saturating_add(u64::from(entry)),
                u64::from(func),
            ))
        } else {
            let p = u64::from(self.ptr_size);
            let at = self.functab.checked_add(index.checked_mul(p * 2)?)?;
            Some((
                read_uint(mem, at, self.ptr_size, self.endian)?,
                read_uint(mem, at + p, self.ptr_size, self.endian)?,
            ))
        }
    }

    fn functions(&self, mem: &dyn MemorySource) -> Vec<GoFunc> {
        let nfunc = self.nfunc.min(MAX_FUNCS);
        // `_func.nameoff` sits one 32-bit field past `entry`, whose width is the only thing
        // that differs between layouts; everything after it keeps the same spacing.
        let name_field = if self.layout.relative() {
            4
        } else {
            u64::from(self.ptr_size)
        };
        let mut out: Vec<GoFunc> = Vec::with_capacity(usize::try_from(nfunc).unwrap_or(0));
        for i in 0..nfunc {
            let Some((entry, func_off)) = self.entry(mem, i) else {
                break;
            };
            let func = self.functab.saturating_add(func_off);
            let Some(name_off) = read_u32(mem, func + name_field, self.endian) else {
                continue;
            };
            let Some(name) = read_cstr(mem, self.funcname.saturating_add(u64::from(name_off)))
                .filter(|n| !n.is_empty())
            else {
                continue;
            };
            let (file, line) = self.source_position(mem, func, name_field, entry);
            out.push(GoFunc {
                name,
                va: Va::new(entry),
                size: None,
                file,
                line,
            });
        }

        // The table carries one extra entry past the last function, holding the address the
        // text ends at; that is what closes the final extent.
        let end = self.entry(mem, nfunc).map(|(entry, _)| entry);
        out.sort_by_key(|f| f.va.raw());
        out.dedup_by_key(|f| f.va.raw());
        for i in 0..out.len() {
            let next = match out.get(i + 1) {
                Some(f) => Some(f.va.raw()),
                None => end,
            };
            let Some(f) = out.get_mut(i) else { break };
            f.size = next
                .and_then(|n| n.checked_sub(f.va.raw()))
                .filter(|s| *s > 0 && *s <= MAX_FUNC_SIZE);
        }
        out
    }

    /// The source file and line a function starts on.
    fn source_position(
        &self,
        mem: &dyn MemorySource,
        func: u64,
        name_field: u64,
        entry: u64,
    ) -> (Option<String>, Option<u32>) {
        if !self.layout.has_line_tables() || entry == 0 {
            return (None, None);
        }
        let pcfile = read_u32(mem, func + name_field + 16, self.endian);
        let pcln = read_u32(mem, func + name_field + 20, self.endian);
        let cu_offset = read_u32(mem, func + name_field + 28, self.endian);

        let line = pcln
            .and_then(|off| pcvalue_at_entry(mem, self.pctab.saturating_add(u64::from(off))))
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0);
        let file = match (pcfile, cu_offset) {
            (Some(off), Some(cu)) => {
                pcvalue_at_entry(mem, self.pctab.saturating_add(u64::from(off)))
                    .and_then(|index| self.file_name(mem, cu, index))
            }
            _ => None,
        };
        (file, line)
    }

    /// Resolve a file index through the compilation unit's slice of `cutab`.
    fn file_name(&self, mem: &dyn MemorySource, cu_offset: u32, index: i32) -> Option<String> {
        if cu_offset == u32::MAX || index < 0 {
            return None;
        }
        let slot = u64::from(cu_offset).checked_add(u64::try_from(index).ok()?)?;
        let off = read_u32(
            mem,
            self.cutab.checked_add(slot.checked_mul(4)?)?,
            self.endian,
        )?;
        if off == u32::MAX {
            return None;
        }
        read_cstr(mem, self.filetab.saturating_add(u64::from(off)))
    }
}

/// Where the text actually starts.
///
/// `textStart` is a relocated field, and an externally linked Mach-O leaves it zero in the
/// file — every recovered address would then be an offset rather than an address. The text
/// section's own address is the value the linker would have written, so it is the fallback
/// rather than trusting a zero.
fn text_base(mem: &dyn MemorySource, sections: &[Section], declared: u64) -> u64 {
    if mem.is_mapped(Va::new(declared)) {
        return declared;
    }
    sections
        .iter()
        .filter(|s| s.kind == SectionKind::Code && s.size > 0)
        .map(|s| s.va.raw())
        .min()
        .unwrap_or(declared)
}

/// The value a pc-value table holds at its function's entry address.
///
/// Each table is a run of `(zig-zag value delta, pc delta)` varint pairs starting from -1,
/// and the first pair covers the entry, so there is no need to walk the rest.
fn pcvalue_at_entry(mem: &dyn MemorySource, table: u64) -> Option<i32> {
    let bytes = mem.read_slice(Va::new(table), 10).ok()?;
    let (raw, _) = uvarint(&bytes)?;
    let raw = u32::try_from(raw).ok()?;
    let delta = if raw & 1 != 0 {
        (!(raw >> 1)).cast_signed()
    } else {
        (raw >> 1).cast_signed()
    };
    delta.checked_add(-1)
}

// --- type descriptors ------------------------------------------------------------------

/// The module's type region: where `internal/abi.Type` records live, and the base every
/// name offset inside one is measured from.
///
/// Located rather than looked up. The region's bounds are two fields of Go's `moduledata`,
/// whose field order has changed with almost every release — a table of per-version offsets
/// would be wrong the day the next one ships. So the candidates are checked by reading what
/// they point at: a pair of words is the type region only if type records decode out of it.
struct Types {
    base: u64,
    end: u64,
    ptr_size: u8,
    endian: Endian,
}

impl Types {
    fn locate(image: &LoadedImage, tab: &PclnTab) -> Option<Self> {
        let region = |base: u64, end: u64| {
            let candidate = Self {
                base,
                end,
                ptr_size: tab.ptr_size,
                endian: tab.endian,
            };
            candidate.looks_real(image).then_some(candidate)
        };
        if let Some(at) = module_data(image, tab) {
            let p = u64::from(tab.ptr_size);
            // Everything before `noptrdata` has kept its place since 1.16; the type region
            // is somewhere in the tail, so the tail is what gets searched.
            for i in 28..72 {
                let Some(base) = image.resolve_pointer(Va::new(at + i * p)) else {
                    continue;
                };
                for j in 1..3 {
                    let Some(end) = image.resolve_pointer(Va::new(at + (i + j) * p)) else {
                        continue;
                    };
                    if let Some(found) = region(base, end) {
                        return Some(found);
                    }
                }
            }
        }
        // Mach-O gives the region its own section, which is a usable fallback when the
        // module data cannot be found at all.
        let section = image
            .sections
            .iter()
            .find(|s| s.name.contains("go_type") && s.is_materialised())?;
        region(section.va.raw(), section.va.raw() + section.size)
    }

    /// Does this region hold enough decodable type records to be the real one?
    fn looks_real(&self, image: &LoadedImage) -> bool {
        let span = self.end.checked_sub(self.base);
        if !span.is_some_and(|n| (0x40..(64 << 20)).contains(&n)) {
            return false;
        }
        let probe = self.end.min(self.base + (64 << 10));
        self.scan(image, probe, 8).len() >= 4
    }

    /// Every named type in the region.
    fn all(&self, image: &LoadedImage) -> Vec<GoType> {
        let mut found = self.scan(image, self.end, usize::MAX);
        found.sort_by(|a, b| a.name.cmp(&b.name));
        found.dedup_by(|a, b| a.name == b.name);
        found
    }

    /// Walk the region for type records, stopping at `until` or after `limit` of them.
    fn scan(&self, image: &LoadedImage, until: u64, limit: usize) -> Vec<GoType> {
        let p = u64::from(self.ptr_size);
        let min_record = 4 * p + 16;
        let mut out = Vec::new();
        let mut at = self.base;
        while at + min_record <= until && out.len() < limit.min(MAX_TYPES) {
            match self.read(image, at) {
                Some(t) => {
                    out.push(t);
                    at += min_record;
                }
                None => at += p,
            }
        }
        out
    }

    /// One `internal/abi.Type`, read only when every field it declares is self-consistent.
    ///
    /// The checks are what make a linear walk safe: a record is accepted only if its size,
    /// kind, flags and pointers all agree, and its name offset lands on a decodable name.
    fn read(&self, image: &LoadedImage, at: u64) -> Option<GoType> {
        let p = u64::from(self.ptr_size);
        let size = read_ptr(image, at, self.ptr_size as usize, self.endian)?;
        let ptrdata = read_ptr(image, at + p, self.ptr_size as usize, self.endian)?;
        if size > (1 << 32) || ptrdata > size {
            return None;
        }
        let flags = image.read_slice(Va::new(at + 2 * p + 4), 4).ok()?;
        let tflag = *flags.first()?;
        let kind = *flags.get(3)? & 0x1f;
        // Only the low six flag bits have ever been defined, and kind 0 is `invalid`.
        // Nothing stronger: requiring `TFlagNamed` would drop the `*T` and `[]T` records
        // that make up most of the table and carry perfectly good names.
        if tflag & 0xc0 != 0 || !(1..=26).contains(&kind) {
            return None;
        }
        let equal = read_ptr(image, at + 2 * p + 8, self.ptr_size as usize, self.endian)?;
        if equal != 0 && !image.is_executable(Va::new(equal)) {
            return None;
        }
        let name_off = u64::from(read_u32(image, at + 4 * p + 8, self.endian)?);
        if name_off == 0 || name_off >= self.end - self.base {
            return None;
        }
        let name = read_name(image, self.base + name_off)?;
        // `tflagExtraStar` marks a name the compiler wrote with a leading `*` it does not
        // actually have.
        let name = if tflag & 0x2 != 0 {
            name.strip_prefix('*').unwrap_or(&name).to_string()
        } else {
            name
        };
        Some(GoType {
            name,
            kind: kind_name(kind),
            size,
        })
    }

    /// The name of the type record at `va`, for following a pointer to one.
    fn name_of(&self, image: &LoadedImage, va: u64) -> Option<(String, u8)> {
        if va < self.base || va >= self.end {
            return None;
        }
        let p = u64::from(self.ptr_size);
        let kind = *image.read_slice(Va::new(va + 2 * p + 4), 4).ok()?.get(3)? & 0x1f;
        let off = u64::from(read_u32(image, va + 4 * p + 8, self.endian)?);
        let name = read_name(image, self.base.checked_add(off)?)?;
        Some((name.trim_start_matches('*').to_string(), kind))
    }

    /// Interface method tables, found by shape.
    ///
    /// An itab opens with pointers to the interface type and the concrete type, both of
    /// which have to land in this region and decode — two constraints strong enough that a
    /// scan of the data sections finds the real ones and nothing else.
    fn itabs(&self, image: &LoadedImage) -> Vec<GoItab> {
        let p = u64::from(self.ptr_size);
        let mut out: Vec<GoItab> = Vec::new();
        for section in &image.sections {
            if !section.is_materialised() || section.kind == SectionKind::Code {
                continue;
            }
            let limit = section.size.min(4 << 20);
            let mut off = 0;
            while off + 3 * p <= limit && out.len() < MAX_ITABS {
                let at = section.va.raw() + off;
                off += p;
                let (Some(inter), Some(concrete)) = (
                    image.resolve_pointer(Va::new(at)),
                    image.resolve_pointer(Va::new(at + p)),
                ) else {
                    continue;
                };
                let (Some((interface_name, 20)), Some((concrete_name, concrete_kind))) =
                    (self.name_of(image, inter), self.name_of(image, concrete))
                else {
                    continue;
                };
                // A concrete type is never itself an interface, and Go builds no itab for
                // one with no methods — both rule out the pairs of type pointers that
                // reflection's own caches leave lying in the same sections.
                if concrete_kind == 20 {
                    continue;
                }
                // The method pointers follow the hash word; the run ends at the first slot
                // that does not hold code.
                let methods: Vec<Va> = (0u64..64)
                    .map_while(|m| image.resolve_pointer(Va::new(at + 3 * p + m * p)))
                    .take_while(|va| image.is_executable(Va::new(*va)))
                    .map(Va::new)
                    .collect();
                if methods.is_empty() {
                    continue;
                }
                out.push(GoItab {
                    interface_name,
                    concrete_name,
                    methods,
                });
            }
        }
        out.sort_by(|a, b| {
            (&a.interface_name, &a.concrete_name).cmp(&(&b.interface_name, &b.concrete_name))
        });
        out.dedup_by(|a, b| {
            a.interface_name == b.interface_name && a.concrete_name == b.concrete_name
        });
        out
    }
}

/// A Go `Name`: a flag byte, a varint length, then the bytes. Rejected unless the result
/// reads as a type name, which is what keeps the linear walk from inventing types.
fn read_name(image: &LoadedImage, at: u64) -> Option<String> {
    let bytes = image.read_slice(Va::new(at), 160).ok()?;
    let (len, used) = uvarint(bytes.get(1..)?)?;
    if !(1..=128).contains(&len) {
        return None;
    }
    let start = 1 + used;
    let text = std::str::from_utf8(bytes.get(start..start + usize::try_from(len).ok()?)?).ok()?;
    let plausible = text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._/*[]{}<>-, ()`~$;:".contains(c));
    plausible.then(|| text.to_string())
}

/// Find `runtime.firstmoduledata`: the struct opens with a pointer to the `pclntab` header,
/// so every pointer-aligned word holding that address is a candidate, and the fields that
/// bracket the text section say which one is real.
fn module_data(image: &LoadedImage, tab: &PclnTab) -> Option<u64> {
    let p = u64::from(tab.ptr_size);
    for section in &image.sections {
        if !section.is_materialised() || section.kind == SectionKind::Code {
            continue;
        }
        let limit = section.size.min(4 << 20);
        let mut off = 0;
        while off + p <= limit {
            let at = section.va.raw() + off;
            off += p;
            if image.resolve_pointer(Va::new(at)) != Some(tab.base) {
                continue;
            }
            let word = |i: u64| image.resolve_pointer(Va::new(at + i * p));
            let (Some(minpc), Some(maxpc), Some(text)) = (word(20), word(21), word(22)) else {
                continue;
            };
            if minpc < maxpc && text <= minpc && image.is_executable(Va::new(minpc)) {
                return Some(at);
            }
        }
    }
    None
}

const fn kind_name(kind: u8) -> &'static str {
    match kind {
        1 => "bool",
        2 => "int",
        3 => "int8",
        4 => "int16",
        5 => "int32",
        6 => "int64",
        7 => "uint",
        8 => "uint8",
        9 => "uint16",
        10 => "uint32",
        11 => "uint64",
        12 => "uintptr",
        13 => "float32",
        14 => "float64",
        15 => "complex64",
        16 => "complex128",
        17 => "array",
        18 => "chan",
        19 => "func",
        20 => "interface",
        21 => "map",
        22 => "pointer",
        23 => "slice",
        24 => "string",
        25 => "struct",
        26 => "unsafe.Pointer",
        _ => "invalid",
    }
}

// --- build info ---------------------------------------------------------------------------

const GO_MAGIC: &[u8; 14] = b"\xff Go buildinf:";
/// The sentinels Go wraps the module-info blob in. Both are printable in places, so they
/// have to be matched exactly rather than trimmed as leading junk.
const INFO_START: [u8; 16] = [
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const INFO_END: [u8; 16] = [
    0xf9, 0x32, 0x43, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2, 0x00,
];

fn build_info(mem: &dyn MemorySource, sections: &[Section]) -> Option<GoBuildInfo> {
    let at = build_info_offset(mem, sections)?;
    let header = mem.read_slice(Va::new(at), 32).ok()?;
    if header.get(..14) != Some(GO_MAGIC.as_slice()) {
        return None;
    }
    let ptr_size = *header.get(14)? as usize;
    let flags = *header.get(15)?;
    let endian = if flags & 0x1 != 0 {
        Endian::Big
    } else {
        Endian::Little
    };

    let (version, mod_info) = if flags & 0x2 != 0 {
        // Go 1.18+: version and module info are varint-length-prefixed strings starting at
        // offset 32.
        let blob = mem.read_slice(Va::new(at + 32), 1 << 16).ok()?;
        let (v, rest) = uvarint_bytes(&blob)?;
        let v = v.to_vec();
        let (m, _) = uvarint_bytes(rest)?;
        (v, m.to_vec())
    } else {
        // Older layout: two pointers at offset 16 to the version and modinfo strings.
        let vaddr = read_ptr(mem, at + 16, ptr_size, endian)?;
        let maddr = read_ptr(mem, at + 16 + ptr_size as u64, ptr_size, endian)?;
        (
            go_string(mem, vaddr, endian, ptr_size)?,
            go_string(mem, maddr, endian, ptr_size)?,
        )
    };

    Some(parse_modinfo(&String::from_utf8_lossy(&version), &mod_info))
}

/// Find the 16-byte-aligned `go:buildinfo` header. Go gives it its own section, but redbg
/// names sections as the format does, so it is found by content rather than by name.
fn build_info_offset(mem: &dyn MemorySource, sections: &[Section]) -> Option<u64> {
    for s in sections {
        let n = s.name.to_lowercase();
        let interesting = n.contains("go_buildinfo")
            || n.contains("buildinfo")
            || n.contains("__data")
            || n.contains(".data")
            || n.contains("rodata");
        if !interesting || !s.is_materialised() {
            continue;
        }
        let len = usize::try_from(s.size).unwrap_or(0).min(4 << 20);
        let Ok(bytes) = mem.read_slice(s.va, len) else {
            continue;
        };
        let mut off = 0;
        while let Some(window) = bytes.get(off..off + GO_MAGIC.len()) {
            if window == GO_MAGIC.as_slice() {
                return Some(s.va.raw() + off as u64);
            }
            off += 16;
        }
    }
    None
}

/// Turn the raw modinfo blob into structured build settings: tab-separated `path`, `mod`,
/// `dep` and `build` records between two 16-byte sentinels.
fn parse_modinfo(version: &str, mod_info: &[u8]) -> GoBuildInfo {
    let mut info = GoBuildInfo {
        version: version.to_string(),
        ..GoBuildInfo::default()
    };
    let head = mod_info
        .strip_prefix(INFO_START.as_slice())
        .unwrap_or(mod_info);
    let text = head.strip_suffix(INFO_END.as_slice()).unwrap_or(head);
    for line in String::from_utf8_lossy(text).lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["path", path] => info.path = (*path).to_string(),
            ["mod", module, ..] => info.main = (*module).to_string(),
            ["dep", module, ver, ..] => info.deps.push(format!("{module} {ver}")),
            ["build", rest] => {
                if let Some((k, v)) = rest.split_once('=') {
                    info.settings.push((k.to_string(), v.to_string()));
                }
            }
            [key, value] if !key.is_empty() => {
                info.settings
                    .push(((*key).to_string(), (*value).to_string()));
            }
            _ => {}
        }
    }
    info
}

// --- shared readers -----------------------------------------------------------------------

/// A Go `string` header (pointer + length) at `va`, dereferenced.
fn go_string(mem: &dyn MemorySource, va: u64, endian: Endian, ptr_size: usize) -> Option<Vec<u8>> {
    let data = read_ptr(mem, va, ptr_size, endian)?;
    let len = usize::try_from(read_ptr(mem, va + ptr_size as u64, ptr_size, endian)?).unwrap_or(0);
    let bytes = mem.read_slice(Va::new(data), len.min(1 << 16)).ok()?;
    Some(bytes.into_owned())
}

/// A uvarint-length-prefixed byte string. Returns it and the bytes after it.
fn uvarint_bytes(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, used) = uvarint(bytes)?;
    let end = used.checked_add(usize::try_from(len).ok()?)?;
    Some((bytes.get(used..end)?, bytes.get(end..)?))
}

pub(crate) fn uvarint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for (i, &b) in bytes.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((result, i + 1));
        }
        shift += 7;
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation
    )]
    use super::*;
    use crate::runtime::tests::Fake;
    use redbg_model::{FileOffset, Perms};

    fn section(name: &str, va: u64, size: u64) -> Section {
        Section {
            name: name.into(),
            va: Va::new(va),
            size,
            file_off: FileOffset(0),
            file_size: size,
            perms: Perms {
                read: true,
                write: false,
                execute: false,
            },
            kind: SectionKind::Other,
        }
    }

    /// Build a Go 1.20 pclntab holding two functions, exactly as the linker lays it out.
    /// `declared_text` is what goes in the header's `textStart`.
    fn synthetic_pclntab(declared_text: u64) -> Vec<u8> {
        let (functab_off, pctab_off, funcname_off, cutab_off, filetab_off) =
            (0x80u64, 0x140u64, 0x180u64, 0x1c0u64, 0x1d0u64);
        let mut b = Vec::new();
        b.extend_from_slice(&0xFFFF_FFF1u32.to_le_bytes());
        b.extend_from_slice(&[0, 0, 1, 8]); // pad, pad, minLC, ptrSize
        for field in [
            2,             // nfunc
            1,             // nfiles
            declared_text, // textStart
            funcname_off,
            cutab_off,
            filetab_off,
            pctab_off,
            functab_off,
        ] {
            b.extend_from_slice(&field.to_le_bytes());
        }
        b.resize(0x200, 0);
        let put32 = |b: &mut Vec<u8>, at: u64, v: u32| {
            let at = at as usize;
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };

        // functab: a {entryOff, funcOff} slot per function, then the end marker.
        let (fn0, fn1) = (0x40u64, 0x70u64);
        for (slot, entry_off, func_off) in [(0, 0x10, fn0), (1, 0x50, fn1)] {
            put32(&mut b, functab_off + slot * 8, entry_off);
            put32(&mut b, functab_off + slot * 8 + 4, func_off as u32);
        }
        put32(&mut b, functab_off + 16, 0x90); // where the last function ends

        // _func: entryOff, nameOff, then args, deferreturn, pcsp, pcfile, pcln, npcdata,
        // cuOffset at four-byte intervals after it.
        put32(&mut b, functab_off + fn0, 0x10);
        put32(&mut b, functab_off + fn0 + 4, 0);
        put32(&mut b, functab_off + fn0 + 20, 0x4); // pcfile
        put32(&mut b, functab_off + fn0 + 24, 0x8); // pcln
        put32(&mut b, functab_off + fn0 + 32, 0); // cuOffset
        put32(&mut b, functab_off + fn1, 0x50);
        put32(&mut b, functab_off + fn1 + 4, 6);

        let names = funcname_off as usize;
        b[names..names + 17].copy_from_slice(b"main\0\0runtime.gc\0");

        // pctab: the file table at +4, the line table at +8. Each is a zig-zag value delta
        // from -1 followed by a pc delta.
        let pctab = pctab_off as usize;
        b[pctab + 4] = 2; // +1 -> file index 0
        b[pctab + 5] = 1;
        b[pctab + 8] = 26; // +13 -> line 12
        b[pctab + 9] = 1;

        put32(&mut b, cutab_off, 0); // the unit's first file is at filetab + 0
        b[filetab_off as usize..filetab_off as usize + 8].copy_from_slice(b"main.go\0");
        b
    }

    #[test]
    fn go_functions_are_recovered_from_a_pclntab() {
        let base = 0x1_0000_0000u64;
        let text = 0x1_0100_0000u64;
        let mem = Fake::new(base, synthetic_pclntab(text));
        let tab = PclnTab::find(&mem, &[section("__DATA_CONST,__gopclntab", base, 0x200)]).unwrap();
        let found = tab.functions(&mem);
        assert_eq!(found.len(), 2, "both functions: {found:?}");
        assert_eq!(found[0].name, "main");
        assert_eq!(found[0].va.raw(), text + 0x10);
        assert_eq!(found[0].size, Some(0x40));
        assert_eq!(found[0].file.as_deref(), Some("main.go"));
        assert_eq!(found[0].line, Some(12));
        assert_eq!(found[1].name, "runtime.gc");
        assert_eq!(found[1].va.raw(), text + 0x50);
        assert_eq!(found[1].size, Some(0x40));
    }

    #[test]
    fn a_zero_text_start_falls_back_to_the_text_section() {
        // An externally linked Mach-O leaves `textStart` unrelocated. Every address would
        // otherwise come back as a bare offset from zero.
        let base = 0x1_0000_0000u64;
        let mem = Fake::new(base, synthetic_pclntab(0));
        let mut text = section("__TEXT,__text", 0x1_0100_0000, 0x1000);
        text.kind = SectionKind::Code;
        let sections = vec![section("__DATA_CONST,__gopclntab", base, 0x200), text];
        let tab = PclnTab::find(&mem, &sections).unwrap();
        assert_eq!(tab.functions(&mem)[0].va.raw(), 0x1_0100_0010);
    }

    #[test]
    fn a_binary_with_no_pclntab_yields_no_go_functions() {
        let mem = Fake::new(0x1000, vec![0u8; 256]);
        assert!(PclnTab::find(&mem, &[section("__DATA,__data", 0x1000, 256)]).is_none());
    }

    #[test]
    fn go_uvarint_strings_round_trip() {
        let blob = [5u8, b'h', b'e', b'l', b'l', b'o', 3, b'a', b'b', b'c'];
        let (first, rest) = uvarint_bytes(&blob).unwrap();
        assert_eq!(first, b"hello");
        let (second, _) = uvarint_bytes(rest).unwrap();
        assert_eq!(second, b"abc");
    }

    #[test]
    fn go_modinfo_is_parsed_into_fields() {
        let info = parse_modinfo(
            "go1.22.0",
            b"path\texample.com/tool\nmod\texample.com/tool\t(devel)\t\ndep\tgithub.com/pkg/errors\tv0.9.1\th1:abc\nbuild\t-compiler=gc\nbuild\tGOOS=darwin\n",
        );
        assert_eq!(info.version, "go1.22.0");
        assert_eq!(info.path, "example.com/tool");
        assert_eq!(info.main, "example.com/tool");
        assert_eq!(info.deps, vec!["github.com/pkg/errors v0.9.1"]);
        assert!(
            info.settings
                .contains(&("-compiler".to_string(), "gc".to_string()))
        );
    }

    #[test]
    fn the_modinfo_sentinel_is_stripped_rather_than_trimmed() {
        // The opening sentinel starts with printable bytes, so trimming non-graphic
        // characters left it glued to the first record and lost the module path.
        let mut blob = Vec::from(INFO_START);
        blob.extend_from_slice(b"path\texample.com/tool\n");
        blob.extend_from_slice(&INFO_END);
        let info = parse_modinfo("go1.24.0", &blob);
        assert_eq!(info.path, "example.com/tool");
        assert!(info.settings.is_empty(), "{:?}", info.settings);
    }
}
