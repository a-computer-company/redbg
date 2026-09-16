//! Mach-O, thin and universal.
//!
//! The development platform's native format, and the one where slice selection matters:
//! most system binaries on macOS are universal, so "which architecture am I looking at" is
//! a question that has to be answered before anything else works.

use goblin::mach::{Mach, MachO, constants::cputype};
use redbg_model::{
    Arch, BinFormat, Endian, ErrorCode, FileOffset, HeaderGroup, Perms, Provenance, RedbgError,
    Result, Section, SectionKind, Segment, Slice, Symbol, SymbolKind, Va,
};

use crate::addrmap::MapEntry;
use crate::demangle::demangle;
use crate::loader::{ImageParts, LoadedImage, MAX_SECTIONS, MAX_SYMBOLS, segment};
use crate::mmap::MappedFile;

/// VM protection bits from `<mach/vm_prot.h>`.
const VM_PROT_READ: u32 = 1;
const VM_PROT_WRITE: u32 = 2;
const VM_PROT_EXECUTE: u32 = 4;

pub fn load(file: MappedFile, wanted: Option<Arch>) -> Result<LoadedImage> {
    let bytes = file.bytes();
    let mach = Mach::parse(bytes).map_err(|e| {
        RedbgError::new(ErrorCode::BadFormat, format!("malformed Mach-O: {e}"))
            .with_path(file.path())
    })?;

    match mach {
        Mach::Binary(macho) => {
            let parsed = parse_macho(&file, &macho, FileOffset::ZERO, Vec::new());
            Ok(LoadedImage::new(parsed.into_parts(file)))
        }
        Mach::Fat(fat) => {
            let arches = fat.arches().map_err(|e| {
                RedbgError::new(ErrorCode::BadFormat, format!("bad fat header: {e}"))
                    .with_path(file.path())
            })?;
            let slices: Vec<Slice> = arches
                .iter()
                .map(|a| Slice {
                    arch: arch_from_cputype(a.cputype, a.cpusubtype),
                    offset: FileOffset(u64::from(a.offset)),
                    size: u64::from(a.size),
                })
                .collect();

            let index = choose_slice(&slices, wanted).ok_or_else(|| {
                let available: Vec<&str> = slices.iter().map(|s| s.arch.as_str()).collect();
                RedbgError::new(
                    ErrorCode::NotFound,
                    format!(
                        "no {} slice in this universal binary",
                        wanted.map_or_else(|| "usable".into(), |a| a.to_string())
                    ),
                )
                .with_path(file.path())
                .with_hint(format!("available: {}", available.join(", ")))
            })?;

            let slice = slices.get(index).copied().ok_or_else(|| {
                RedbgError::new(ErrorCode::BadFormat, "fat slice index out of range")
            })?;
            let sub = file.slice(slice.offset.raw(), slice.size).ok_or_else(|| {
                RedbgError::new(ErrorCode::BadFormat, "fat slice lies outside the file")
                    .with_path(file.path())
            })?;
            let macho = MachO::parse(sub, 0).map_err(|e| {
                RedbgError::new(ErrorCode::BadFormat, format!("malformed Mach-O slice: {e}"))
                    .with_path(file.path())
            })?;
            let parsed = parse_macho(&file, &macho, slice.offset, slices);
            Ok(LoadedImage::new(parsed.into_parts(file)))
        }
    }
}

/// Pick a slice: what was asked for, else the host architecture, else the first.
///
///
/// Defaulting to the host is what makes `redbg /bin/ls` do the obvious thing on an Apple
/// Silicon machine, where the `x86_64` slice is present but not what anyone means.
fn choose_slice(slices: &[Slice], wanted: Option<Arch>) -> Option<usize> {
    if let Some(arch) = wanted {
        return slices.iter().position(|s| s.arch == arch);
    }
    let host = host_arch();
    slices
        .iter()
        .position(|s| s.arch == host)
        .or_else(|| slices.iter().position(|s| s.arch != Arch::Unknown))
        .or(if slices.is_empty() { None } else { Some(0) })
}

const fn host_arch() -> Arch {
    if cfg!(target_arch = "aarch64") {
        Arch::Aarch64
    } else if cfg!(target_arch = "x86_64") {
        Arch::X86_64
    } else {
        Arch::Unknown
    }
}

/// Everything parsed out of a Mach-O, minus the mapped file.
///
/// The file is added back by the caller, once the borrow taken to parse it has ended.
/// Re-opening it here instead would map the same file twice for no reason.
struct ParsedMachO {
    format: BinFormat,
    arch: Arch,
    endian: Endian,
    image_base: Va,
    entry: Option<Va>,
    sections: Vec<Section>,
    segments: Vec<Segment>,
    symbols: Vec<Symbol>,
    headers: Vec<HeaderGroup>,
    function_starts: Vec<Va>,
    slices: Vec<Slice>,
    slice_offset: FileOffset,
    entries: Vec<MapEntry>,
    warnings: Vec<String>,
    fixups: crate::fixups::ChainedFixups,
}

impl ParsedMachO {
    fn into_parts(self, file: MappedFile) -> ImageParts {
        ImageParts {
            file,
            format: self.format,
            arch: self.arch,
            endian: self.endian,
            image_base: self.image_base,
            entry: self.entry,
            sections: self.sections,
            segments: self.segments,
            symbols: self.symbols,
            headers: self.headers,
            function_starts: self.function_starts,
            slices: self.slices,
            slice_offset: self.slice_offset,
            entries: self.entries,
            warnings: self.warnings,
            fixups: self.fixups,
        }
    }
}

fn parse_macho(
    file: &MappedFile,
    macho: &MachO,
    slice_offset: FileOffset,
    slices: Vec<Slice>,
) -> ParsedMachO {
    let mut warnings = Vec::new();
    let mut entries = Vec::new();
    let mut segments = Vec::new();
    let mut sections = Vec::new();
    map_segments(
        file,
        macho,
        slice_offset,
        &mut entries,
        &mut segments,
        &mut sections,
        &mut warnings,
    );

    let image_base = entries
        .iter()
        .map(|e| e.va.raw())
        .min()
        .map_or(Va::ZERO, Va);

    ParsedMachO {
        format: if slices.is_empty() {
            BinFormat::MachO
        } else {
            BinFormat::FatMachO
        },
        arch: arch_from_cputype(macho.header.cputype(), macho.header.cpusubtype()),
        endian: if macho.little_endian {
            Endian::Little
        } else {
            Endian::Big
        },
        image_base,
        entry: entry_point(macho, image_base),
        sections,
        segments,
        symbols: {
            let mut symbols = collect_symbols(macho);
            bind_import_slots(file, macho, slice_offset, &mut symbols);
            symbols
        },
        headers: headers(file, macho, &slices, slice_offset),
        function_starts: function_starts(file, macho, slice_offset),
        fixups: crate::fixups::ChainedFixups::parse(
            file,
            macho,
            slice_offset.raw(),
            image_base.raw(),
        ),
        slices,
        slice_offset,
        entries,
        warnings,
    }
}

/// `LC_MAIN` gives an offset from the image base; `LC_UNIXTHREAD` gives an absolute
/// address. Telling them apart by magnitude is the pragmatic test every tool uses: a value
/// below the image base cannot be an absolute address inside the image.
fn entry_point(macho: &MachO, image_base: Va) -> Option<Va> {
    (macho.entry != 0).then(|| {
        if macho.entry < image_base.raw() {
            Va(image_base.raw().saturating_add(macho.entry))
        } else {
            Va(macho.entry)
        }
    })
}

fn map_segments(
    file: &MappedFile,
    macho: &MachO,
    slice_offset: FileOffset,
    entries: &mut Vec<MapEntry>,
    segments: &mut Vec<Segment>,
    sections: &mut Vec<Section>,
    warnings: &mut Vec<String>,
) {
    for seg in &macho.segments {
        let name = seg.name().unwrap_or("?").to_string();
        // __PAGEZERO exists only to make null dereferences fault. Mapping it would put a
        // 4 GB unreadable region at address zero and make every "is this mapped" check
        // answer yes for addresses that are deliberately invalid.
        if name == "__PAGEZERO" {
            continue;
        }
        // File offsets inside a fat binary are relative to the slice, not to the file.
        let file_off = slice_offset.raw().saturating_add(seg.fileoff);
        if !file.contains_range(file_off, seg.filesize) {
            warnings.push(format!(
                "segment {name} claims file bytes past the end of the file; clamped"
            ));
        }
        let file_size = seg
            .filesize
            .min(file.len().saturating_sub(file_off.min(file.len())));
        let perms = perms_from_prot(seg.initprot);
        let entry = MapEntry {
            va: Va(seg.vmaddr),
            size: seg.vmsize.max(file_size),
            file_off: FileOffset(file_off),
            file_size,
            perms,
            name: name.clone(),
        };
        segments.push(segment(&name, &entry));
        entries.push(entry);

        let Ok(sects) = seg.sections() else { continue };
        collect_sections(&sects, slice_offset, perms, sections);
    }
}

fn collect_sections(
    sects: &[(
        goblin::mach::segment::Section,
        goblin::mach::segment::SectionData,
    )],
    slice_offset: FileOffset,
    perms: Perms,
    out: &mut Vec<Section>,
) {
    for (sect, _) in sects.iter().take(MAX_SECTIONS) {
        let name = format!(
            "{},{}",
            sect.segname().unwrap_or("?"),
            sect.name().unwrap_or("?")
        );
        // A section with no file offset but a non-zero size is zero-fill storage.
        let is_zerofill = sect.offset == 0 && sect.size > 0;
        out.push(Section {
            kind: section_kind(&name, sect.flags, is_zerofill),
            perms,
            va: Va(sect.addr),
            size: sect.size,
            file_off: FileOffset(slice_offset.raw().saturating_add(u64::from(sect.offset))),
            file_size: if is_zerofill { 0 } else { sect.size },
            name,
        });
    }
}

/// Function starts from `LC_FUNCTION_STARTS`.
///
/// This is the single most valuable thing in a stripped Mach-O. Apple strips the symbol
/// table of system binaries — `/bin/ls` declares exactly one symbol — but the linker still
/// emits an exact list of every function's address, because the unwinder needs it. So a
/// binary with no symbols at all still tells us precisely where its functions begin.
///
/// The table is ULEB128 deltas: the first is an offset from the text segment's base, each
/// subsequent one a distance from the previous function, terminated by a zero.
fn function_starts(file: &MappedFile, macho: &MachO, slice_offset: FileOffset) -> Vec<Va> {
    use goblin::mach::load_command::CommandVariant;

    let Some(cmd) = macho.load_commands.iter().find_map(|lc| match lc.command {
        CommandVariant::FunctionStarts(c) => Some(c),
        _ => None,
    }) else {
        return Vec::new();
    };

    let off = slice_offset.raw().saturating_add(u64::from(cmd.dataoff));
    let Some(data) = file.slice(off, u64::from(cmd.datasize)) else {
        return Vec::new();
    };

    // Deltas are relative to the first segment with a non-zero address, which is the text
    // segment once __PAGEZERO is skipped.
    let base = macho
        .segments
        .iter()
        .filter(|s| s.vmaddr != 0)
        .map(|s| s.vmaddr)
        .min()
        .unwrap_or(0);

    let mut starts = Vec::new();
    let mut va = base;
    let mut i = 0usize;
    while i < data.len() {
        let Some((delta, used)) = read_uleb128(data, i) else {
            break;
        };
        i += used;
        if delta == 0 {
            break; // terminator
        }
        va = va.saturating_add(delta);
        starts.push(Va(va));
        if starts.len() > 1_000_000 {
            break; // a damaged table must not produce unbounded work
        }
    }
    starts
}

/// Read one ULEB128 value, returning it and how many bytes it used.
fn read_uleb128(data: &[u8], start: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    let mut used = 0usize;
    loop {
        let byte = *data.get(start + used)?;
        used += 1;
        // 64 bits is ten 7-bit groups at most; beyond that the input is malformed.
        if shift < 64 {
            value |= u64::from(byte & 0x7f) << shift;
        }
        shift += 7;
        if byte & 0x80 == 0 {
            return Some((value, used));
        }
        if used > 10 {
            return None;
        }
    }
}

/// Section types and indirect-table markers from `<mach-o/loader.h>`.
const SECTION_TYPE: u32 = 0xff;
const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
const S_SYMBOL_STUBS: u32 = 0x8;
const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;
const INDIRECT_SYMBOL_ABS: u32 = 0x4000_0000;

/// A section whose entries are named by a run of the indirect symbol table.
struct IndirectSection {
    addr: u64,
    /// Bytes per entry: the stub size for stubs, a pointer width for slots.
    stride: u64,
    count: u64,
    /// Where this section's run begins in the indirect symbol table.
    first: u32,
    /// A stub is code a call branches to; a slot is data the loader writes into.
    is_stub: bool,
}

/// Give each import the address of the stub that calls it.
///
/// A Mach-O import's `nlist` value is zero — the loader resolves the real address — so the
/// symbol table alone leaves every import address-less. That is what made the import list
/// unnavigable and left `bl` to an imported function showing a bare number.
///
/// The indirect symbol table supplies the address. Each `__stubs` entry and each GOT slot
/// sits at a fixed position in its section, and that position indexes a run of the indirect
/// table that names the symbol. This works on every Mach-O, which the obvious alternative
/// does not: goblin's `imports()` reads the `LC_DYLD_INFO` bind opcodes, and Apple stopped
/// emitting those in favour of `LC_DYLD_CHAINED_FIXUPS`, so on anything built for macOS 12
/// or later it returns nothing at all.
///
/// A stub address wins over a slot address when a symbol has both, because the stub is what
/// a call site branches to.
fn bind_import_slots(
    file: &MappedFile,
    macho: &MachO,
    slice_offset: FileOffset,
    symbols: &mut [Symbol],
) -> usize {
    use std::collections::HashMap;
    use std::collections::hash_map::Entry;

    let Some(indirect) = indirect_table(file, macho, slice_offset) else {
        return 0;
    };
    let names = symtab_names(macho);
    if names.is_empty() {
        return 0;
    }

    let mut bindings: HashMap<&str, (u64, u64, bool)> = HashMap::new();
    for sect in indirect_sections(file, macho, slice_offset) {
        for i in 0..sect.count {
            let Ok(index) = usize::try_from(i) else {
                break;
            };
            let slot = (sect.first as usize).saturating_add(index);
            let Some(&entry) = indirect.get(slot) else {
                break;
            };
            if entry & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS) != 0 {
                continue;
            }
            let Some(&name) = names.get(entry as usize) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let address = sect.addr.saturating_add(i.saturating_mul(sect.stride));
            if address == 0 {
                continue;
            }
            match bindings.entry(name) {
                Entry::Occupied(mut slot) => {
                    if sect.is_stub && !slot.get().2 {
                        slot.insert((address, sect.stride, true));
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert((address, sect.stride, sect.is_stub));
                }
            }
        }
    }

    let mut bound = 0usize;
    for sym in symbols
        .iter_mut()
        .filter(|s| s.is_import && s.va.raw() == 0)
    {
        let Some(&(address, stride, is_stub)) = bindings.get(sym.name.as_str()) else {
            continue;
        };
        sym.va = Va(address);
        // A stub really does occupy those bytes, so the listing can render it as code of a
        // known extent instead of a zero-length label.
        if is_stub && sym.size.is_none() {
            sym.size = Some(stride);
        }
        bound += 1;
    }
    bound
}

/// The indirect symbol table: one symbol index per stub and per pointer slot.
fn indirect_table(file: &MappedFile, macho: &MachO, slice_offset: FileOffset) -> Option<Vec<u32>> {
    use goblin::mach::load_command::CommandVariant;

    let cmd = macho.load_commands.iter().find_map(|lc| match lc.command {
        CommandVariant::Dysymtab(c) => Some(c),
        _ => None,
    })?;
    let off = slice_offset
        .raw()
        .saturating_add(u64::from(cmd.indirectsymoff));
    let len = u64::from(cmd.nindirectsyms).saturating_mul(4);
    let data = file.slice(off, len)?;
    let le = macho.little_endian;
    Some(
        (0..data.len() / 4)
            .filter_map(|i| u32_at(data, i * 4, le))
            .collect(),
    )
}

/// Every symbol name in symbol-table order, because the indirect table indexes by position.
/// A name that fails to read still takes its slot, so the positions stay aligned.
fn symtab_names<'a>(macho: &MachO<'a>) -> Vec<&'a str> {
    macho.symbols.as_ref().map_or_else(Vec::new, |syms| {
        syms.into_iter()
            .map(|item| item.map_or("", |(name, _)| name))
            .collect()
    })
}

/// Walk the raw section headers for the ones the indirect table describes.
///
/// This reads the load commands by hand because goblin's normalised `Section` drops
/// `reserved1` and `reserved2` — and those two fields are the whole mechanism: the first
/// says where the section's run starts in the indirect table, the second how big a stub is.
fn indirect_sections(
    file: &MappedFile,
    macho: &MachO,
    slice_offset: FileOffset,
) -> Vec<IndirectSection> {
    const LC_SEGMENT: u32 = 0x1;
    const LC_SEGMENT_64: u32 = 0x19;

    let bytes = file.bytes();
    let le = macho.little_endian;
    let wide = macho.is_64;
    let Ok(base) = usize::try_from(slice_offset.raw()) else {
        return Vec::new();
    };

    let mut found = Vec::new();
    let mut off = base.saturating_add(if wide { 32 } else { 28 });
    for _ in 0..macho.header.ncmds {
        let (Some(cmd), Some(size)) = (u32_at(bytes, off, le), u32_at(bytes, off + 4, le)) else {
            break;
        };
        let size = size as usize;
        if size < 8 {
            break; // a zero-sized command would loop forever
        }
        let wanted = if wide { LC_SEGMENT_64 } else { LC_SEGMENT };
        if cmd == wanted {
            let (head, stride) = if wide { (72, 80) } else { (56, 68) };
            let nsects = u32_at(bytes, off + head - 8, le).unwrap_or(0);
            for i in 0..nsects as usize {
                let sect = off + head + i * stride;
                if sect + stride > off + size {
                    break; // the command does not actually hold this many sections
                }
                if let Some(entry) = indirect_section(bytes, sect, le, wide) {
                    found.push(entry);
                }
            }
        }
        off = off.saturating_add(size);
    }
    found
}

/// Read one section header, keeping it only if the indirect table names its entries.
fn indirect_section(bytes: &[u8], at: usize, le: bool, wide: bool) -> Option<IndirectSection> {
    let (addr, size, flags_at) = if wide {
        (
            u64_at(bytes, at + 32, le)?,
            u64_at(bytes, at + 40, le)?,
            at + 64,
        )
    } else {
        (
            u64::from(u32_at(bytes, at + 32, le)?),
            u64::from(u32_at(bytes, at + 36, le)?),
            at + 56,
        )
    };
    let flags = u32_at(bytes, flags_at, le)?;
    let first = u32_at(bytes, flags_at + 4, le)?;
    let reserved2 = u32_at(bytes, flags_at + 8, le)?;

    let kind = flags & SECTION_TYPE;
    let is_stub = kind == S_SYMBOL_STUBS;
    if !is_stub && kind != S_NON_LAZY_SYMBOL_POINTERS && kind != S_LAZY_SYMBOL_POINTERS {
        return None;
    }
    // Stubs carry their own size; pointer slots are one pointer wide.
    let stride = if is_stub {
        u64::from(reserved2)
    } else if wide {
        8
    } else {
        4
    };
    if stride == 0 {
        return None;
    }
    Some(IndirectSection {
        addr,
        stride,
        count: size / stride,
        first,
        is_stub,
    })
}

fn u32_at(bytes: &[u8], off: usize, le: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn u64_at(bytes: &[u8], off: usize, le: bool) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    })
}

fn collect_symbols(macho: &MachO) -> Vec<Symbol> {
    let mut symbols = Vec::new();
    let Some(syms) = macho.symbols.as_ref() else {
        return symbols;
    };
    for item in syms {
        if symbols.len() >= MAX_SYMBOLS {
            break;
        }
        let Ok((name, nlist)) = item else { continue };
        if name.is_empty() {
            continue;
        }
        let is_import = nlist.is_undefined();
        if nlist.n_value == 0 && !is_import {
            continue;
        }
        symbols.push(Symbol {
            demangled: demangle(name),
            name: name.to_string(),
            va: Va(nlist.n_value),
            // Mach-O nlist entries carry no size; function extents come from analysis.
            size: None,
            kind: if nlist.is_stab() {
                SymbolKind::Unknown
            } else {
                SymbolKind::Function
            },
            source: if is_import {
                Provenance::Import
            } else {
                Provenance::Symbol
            },
            is_import,
            is_export: nlist.is_global() && !is_import,
        });
    }
    symbols
}

const fn perms_from_prot(prot: u32) -> Perms {
    Perms::new(
        prot & VM_PROT_READ != 0,
        prot & VM_PROT_WRITE != 0,
        prot & VM_PROT_EXECUTE != 0,
    )
}

/// Section type and attribute bits from `<mach-o/loader.h>`.
const S_ZEROFILL: u32 = 0x1;
const S_CSTRING_LITERALS: u32 = 0x2;
const S_4BYTE_LITERALS: u32 = 0x3;
const S_8BYTE_LITERALS: u32 = 0x4;
const S_LITERAL_POINTERS: u32 = 0x5;
const S_16BYTE_LITERALS: u32 = 0xe;
const SECTION_TYPE_MASK: u32 = 0xff;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

/// Classify a section from its own flags, not its segment's permissions.
///
/// `__TEXT` is mapped `r-x` as a whole, so taking executability from the segment marks
/// `__cstring` and `__const` as code — and then the sweep would disassemble string
/// literals. Mach-O records what a section actually holds in its type and attribute bits,
/// which is the only trustworthy answer.
fn section_kind(name: &str, flags: u32, zerofill: bool) -> SectionKind {
    let section_type = flags & SECTION_TYPE_MASK;
    let is_code = flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0;

    if is_code {
        return SectionKind::Code;
    }
    if zerofill || section_type == S_ZEROFILL {
        return SectionKind::Zero;
    }
    if matches!(
        section_type,
        S_CSTRING_LITERALS
            | S_4BYTE_LITERALS
            | S_8BYTE_LITERALS
            | S_16BYTE_LITERALS
            | S_LITERAL_POINTERS
    ) {
        return SectionKind::ReadOnlyData;
    }
    if name.contains("__const") {
        SectionKind::ReadOnlyData
    } else if name.contains("__debug") || name.contains("__DWARF") {
        SectionKind::Debug
    } else if name.contains("__data") {
        SectionKind::Data
    } else {
        SectionKind::Other
    }
}

fn arch_from_cputype(cputype: u32, _subtype: u32) -> Arch {
    match cputype {
        cputype::CPU_TYPE_X86_64 => Arch::X86_64,
        cputype::CPU_TYPE_X86 => Arch::X86,
        cputype::CPU_TYPE_ARM64 | cputype::CPU_TYPE_ARM64_32 => Arch::Aarch64,
        cputype::CPU_TYPE_ARM => Arch::Arm,
        cputype::CPU_TYPE_POWERPC => Arch::PowerPc,
        cputype::CPU_TYPE_POWERPC64 => Arch::PowerPc64,
        _ => Arch::Unknown,
    }
}

/// Every header this file carries, decoded, plus what a signature scan found in it.
fn headers(
    file: &MappedFile,
    macho: &MachO,
    slices: &[Slice],
    slice_offset: FileOffset,
) -> Vec<HeaderGroup> {
    let mut groups = Vec::new();
    if !slices.is_empty() {
        groups.push(fat_group(slices, slice_offset));
    }
    groups.push(mach_header_group(macho));
    groups.push(load_command_group(macho));
    groups.push(code_signature_group(macho));
    groups.push(crate::headers::magic_scan(file.bytes()));
    groups
}

fn fat_group(slices: &[Slice], slice_offset: FileOffset) -> HeaderGroup {
    let mut g = HeaderGroup::new("universal header", format!("{} slices", slices.len()))
        .at(FileOffset::ZERO);
    for slice in slices {
        // Slices do not overlap, so only the open one's offset falls inside the address
        // map: giving every row its offset is also what makes exactly that row jumpable.
        let shown = if slice.offset == slice_offset {
            "  \u{2190} shown"
        } else {
            ""
        };
        g.push_at(
            slice.arch.as_str(),
            format!("{} + {:#x} bytes{shown}", slice.offset, slice.size),
            slice.offset,
        );
    }
    g
}

fn mach_header_group(macho: &MachO) -> HeaderGroup {
    use goblin::mach::header;
    let h = &macho.header;
    let mut g = HeaderGroup::new(
        "mach header",
        format!(
            "{}, {}, {} load commands",
            header::filetype_to_str(h.filetype),
            arch_from_cputype(h.cputype(), h.cpusubtype()),
            h.ncmds
        ),
    );
    g.push("magic", format!("{:#010x}", h.magic));
    g.push(
        "cputype",
        format!(
            "{:#x}  {}",
            h.cputype(),
            arch_from_cputype(h.cputype(), h.cpusubtype())
        ),
    );
    g.push("cpusubtype", format!("{:#x}", h.cpusubtype()));
    g.push(
        "filetype",
        format!("{:#x}  {}", h.filetype, header::filetype_to_str(h.filetype)),
    );
    g.push("ncmds", h.ncmds.to_string());
    g.push("sizeofcmds", format!("{:#x}", h.sizeofcmds));
    g.push("flags", crate::headers::flags(u64::from(h.flags), MH_FLAGS));
    g
}

const MH_FLAGS: &[(u64, &str)] = &[
    (0x0000_0001, "NOUNDEFS"),
    (0x0000_0004, "DYLDLINK"),
    (0x0000_0008, "BINDATLOAD"),
    (0x0000_0080, "TWOLEVEL"),
    (0x0010_0000, "NO_HEAP_EXECUTION"),
    (0x0020_0000, "PIE"),
    (0x0080_0000, "HAS_TLV_DESCRIPTORS"),
    (0x0000_2000, "ALLOW_STACK_EXECUTION"),
    (0x0000_8000, "ROOT_SAFE"),
    (0x0001_0000, "SETUID_SAFE"),
    (0x0000_0200, "SPLIT_SEGS"),
];

/// Every load command in order, including the ones that map nothing and so never reach the
/// Segments list: the linked dylibs, the version minimums, the linkedit tables.
fn load_command_group(macho: &MachO) -> HeaderGroup {
    use goblin::mach::load_command::cmd_to_str;
    let mut g = HeaderGroup::new(
        "load commands",
        format!(
            "{} commands, {:#x} bytes",
            macho.header.ncmds, macho.header.sizeofcmds
        ),
    );
    for lc in macho.load_commands.iter().take(MAX_LOAD_COMMANDS) {
        g.push_at(
            cmd_to_str(lc.command.cmd()),
            format!("{:#x}  {} bytes", lc.offset, lc.command.cmdsize()),
            FileOffset(u64::try_from(lc.offset).unwrap_or(u64::MAX)),
        );
    }
    g
}

/// A cap: `ncmds` is a header field like any other.
const MAX_LOAD_COMMANDS: usize = 4_096;

/// The code signature, the build uuid, and whether the text is encrypted — the three
/// things that say whether this binary is the one Apple shipped.
fn code_signature_group(macho: &MachO) -> HeaderGroup {
    use goblin::mach::load_command::CommandVariant;
    let mut g = HeaderGroup::new("code signature", "unsigned".to_string());
    for lc in macho.load_commands.iter().take(MAX_LOAD_COMMANDS) {
        match &lc.command {
            CommandVariant::CodeSignature(c) => {
                g.summary = format!("{} bytes at {:#x}", c.datasize, c.dataoff);
                g.push_at(
                    "LC_CODE_SIGNATURE",
                    format!("file {:#x}, {:#x} bytes", c.dataoff, c.datasize),
                    FileOffset(u64::from(c.dataoff)),
                );
            }
            CommandVariant::Uuid(c) => g.push("LC_UUID", uuid_text(&c.uuid)),
            CommandVariant::EncryptionInfo32(c) => g.push(
                "LC_ENCRYPTION_INFO",
                format!(
                    "cryptid {}, file {:#x}, {:#x} bytes",
                    c.cryptid, c.cryptoff, c.cryptsize
                ),
            ),
            CommandVariant::EncryptionInfo64(c) => g.push(
                "LC_ENCRYPTION_INFO_64",
                format!(
                    "cryptid {}, file {:#x}, {:#x} bytes",
                    c.cryptid, c.cryptoff, c.cryptsize
                ),
            ),
            _ => {}
        }
    }
    if g.is_empty() {
        g.push("code signature", "no LC_CODE_SIGNATURE");
    }
    g
}

fn uuid_text(uuid: &[u8; 16]) -> String {
    let hex = crate::headers::hex(uuid);
    let mut out = String::with_capacity(36);
    for (i, c) in hex.chars().enumerate() {
        if matches!(i, 8 | 12 | 16 | 20) {
            out.push('-');
        }
        out.push(c);
    }
    out
}
