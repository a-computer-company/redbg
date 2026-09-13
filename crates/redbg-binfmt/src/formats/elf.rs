//! ELF.

use goblin::elf::{Elf, program_header::PT_LOAD, section_header};
use redbg_model::{
    Arch, BinFormat, Endian, ErrorCode, FileOffset, Perms, Provenance, RedbgError, Result, Section,
    SectionKind, Segment, Symbol, SymbolKind, Va,
};

use crate::addrmap::MapEntry;
use crate::demangle::demangle;
use crate::loader::{ImageParts, LoadedImage, MAX_SECTIONS, MAX_SEGMENTS, MAX_SYMBOLS, segment};
use crate::mmap::MappedFile;

pub fn load(file: MappedFile) -> Result<LoadedImage> {
    let elf = Elf::parse(file.bytes()).map_err(|e| {
        RedbgError::new(ErrorCode::BadFormat, format!("malformed ELF: {e}")).with_path(file.path())
    })?;

    let mut warnings = Vec::new();
    let (mut entries, segments) = map_segments(&file, &elf, &mut warnings);
    if entries.is_empty() {
        warnings.push("no PT_LOAD segments; mapping from section headers instead".into());
        entries = map_from_sections(&elf);
    }

    let mut symbols = Vec::new();
    collect_symbols(
        &elf.syms,
        &elf.strtab,
        Provenance::Symbol,
        false,
        &mut symbols,
    );
    collect_symbols(
        &elf.dynsyms,
        &elf.dynstrtab,
        Provenance::Export,
        true,
        &mut symbols,
    );

    let image_base = entries
        .iter()
        .map(|e| e.va.raw())
        .min()
        .map_or(Va::ZERO, Va);

    Ok(LoadedImage::new(ImageParts {
        format: BinFormat::Elf,
        arch: arch_of(&elf),
        endian: if elf.little_endian {
            Endian::Little
        } else {
            Endian::Big
        },
        image_base,
        entry: (elf.header.e_entry != 0).then_some(Va(elf.header.e_entry)),
        sections: collect_sections(&elf),
        segments,
        symbols,
        // ELF has no equivalent of LC_FUNCTION_STARTS; its symbol table is the source.
        function_starts: Vec::new(),
        slices: Vec::new(),
        slice_offset: FileOffset::ZERO,
        entries,
        warnings,
        file,
    }))
}

/// `PT_LOAD` segments are what the kernel maps, so they define the address space.
fn map_segments(
    file: &MappedFile,
    elf: &Elf,
    warnings: &mut Vec<String>,
) -> (Vec<MapEntry>, Vec<Segment>) {
    let mut entries: Vec<MapEntry> = Vec::new();
    let mut segments = Vec::new();

    for ph in elf.program_headers.iter().filter(|ph| ph.p_type == PT_LOAD) {
        if entries.len() >= MAX_SEGMENTS {
            warnings.push(format!("stopping after {MAX_SEGMENTS} segments"));
            break;
        }
        if !file.contains_range(ph.p_offset, ph.p_filesz) {
            warnings.push(format!(
                "segment at {:#x} claims {} file bytes beyond the end of the file; clamped",
                ph.p_vaddr, ph.p_filesz
            ));
        }
        let file_size = clamp_to_file(file, ph.p_offset, ph.p_filesz);
        let entry = MapEntry {
            va: Va(ph.p_vaddr),
            // `p_memsz` may legitimately exceed `p_filesz` (.bss lives in the difference),
            // but a malformed header can also state a memsz smaller than its own filesz.
            size: ph.p_memsz.max(file_size),
            file_off: FileOffset(ph.p_offset),
            file_size,
            perms: Perms::new(ph.is_read(), ph.is_write(), ph.is_executable()),
            name: format!("LOAD[{:#x}]", ph.p_vaddr),
        };
        segments.push(segment(&entry.name, &entry));
        entries.push(entry);
    }
    (entries, segments)
}

/// A relocatable object, or a damaged executable, may have no `PT_LOAD` at all. Section
/// headers are then the only description of the address space there is.
fn map_from_sections(elf: &Elf) -> Vec<MapEntry> {
    let mut entries = Vec::new();
    for sh in elf.section_headers.iter().take(MAX_SECTIONS) {
        if sh.sh_addr == 0 || sh.sh_size == 0 {
            continue;
        }
        let is_nobits = sh.sh_type == section_header::SHT_NOBITS;
        entries.push(MapEntry {
            va: Va(sh.sh_addr),
            size: sh.sh_size,
            file_off: FileOffset(sh.sh_offset),
            file_size: if is_nobits { 0 } else { sh.sh_size },
            perms: Perms::new(true, sh.is_writable(), is_executable(sh)),
            name: elf
                .shdr_strtab
                .get_at(sh.sh_name)
                .unwrap_or("?")
                .to_string(),
        });
    }
    entries
}

fn collect_sections(elf: &Elf) -> Vec<Section> {
    let mut sections = Vec::new();
    for sh in elf.section_headers.iter().take(MAX_SECTIONS) {
        if sh.sh_size == 0 {
            continue;
        }
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        let executable = is_executable(sh);
        let is_nobits = sh.sh_type == section_header::SHT_NOBITS;
        sections.push(Section {
            kind: section_kind(&name, executable, is_nobits),
            perms: Perms::new(true, sh.is_writable(), executable),
            va: Va(sh.sh_addr),
            size: sh.sh_size,
            file_off: FileOffset(sh.sh_offset),
            file_size: if is_nobits { 0 } else { sh.sh_size },
            name,
        });
    }
    sections
}

fn collect_symbols(
    syms: &goblin::elf::Symtab,
    strtab: &goblin::strtab::Strtab,
    source: Provenance,
    dynamic: bool,
    out: &mut Vec<Symbol>,
) {
    for sym in syms {
        if out.len() >= MAX_SYMBOLS {
            return;
        }
        let Some(name) = strtab.get_at(sym.st_name) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        // An undefined symbol in the dynamic table is an import: it names something this
        // binary calls but does not contain.
        let is_import = dynamic && sym.st_shndx == 0;
        if sym.st_value == 0 && !is_import {
            continue;
        }
        out.push(Symbol {
            demangled: demangle(name),
            name: name.to_string(),
            va: Va(sym.st_value),
            size: (sym.st_size > 0).then_some(sym.st_size),
            kind: match sym.st_type() {
                goblin::elf::sym::STT_FUNC => SymbolKind::Function,
                goblin::elf::sym::STT_OBJECT => SymbolKind::Object,
                goblin::elf::sym::STT_SECTION => SymbolKind::Section,
                goblin::elf::sym::STT_FILE => SymbolKind::File,
                _ => SymbolKind::Unknown,
            },
            source: if is_import {
                Provenance::Import
            } else {
                source
            },
            is_import,
            is_export: dynamic && !is_import && sym.st_value != 0,
        });
    }
}

fn clamp_to_file(file: &MappedFile, offset: u64, len: u64) -> u64 {
    len.min(file.len().saturating_sub(offset.min(file.len())))
}

fn is_executable(sh: &section_header::SectionHeader) -> bool {
    sh.sh_flags & u64::from(section_header::SHF_EXECINSTR) != 0
}

fn section_kind(name: &str, executable: bool, nobits: bool) -> SectionKind {
    if executable {
        SectionKind::Code
    } else if nobits {
        SectionKind::Zero
    } else if name.starts_with(".debug") {
        SectionKind::Debug
    } else if name.starts_with(".rela") || name.starts_with(".rel") {
        SectionKind::Relocations
    } else if matches!(name, ".symtab" | ".dynsym" | ".strtab") {
        SectionKind::Symbols
    } else if name == ".rodata" {
        SectionKind::ReadOnlyData
    } else if matches!(name, ".data" | ".got") {
        SectionKind::Data
    } else {
        SectionKind::Other
    }
}

fn arch_of(elf: &Elf) -> Arch {
    use goblin::elf::header;
    match elf.header.e_machine {
        header::EM_X86_64 => Arch::X86_64,
        header::EM_386 => Arch::X86,
        header::EM_AARCH64 => Arch::Aarch64,
        header::EM_ARM => Arch::Arm,
        header::EM_MIPS => {
            if elf.is_64 {
                Arch::Mips64
            } else {
                Arch::Mips
            }
        }
        header::EM_PPC => Arch::PowerPc,
        header::EM_PPC64 => Arch::PowerPc64,
        header::EM_RISCV => {
            if elf.is_64 {
                Arch::RiscV64
            } else {
                Arch::RiscV32
            }
        }
        header::EM_SPARC | header::EM_SPARCV9 => Arch::Sparc,
        _ => Arch::Unknown,
    }
}
