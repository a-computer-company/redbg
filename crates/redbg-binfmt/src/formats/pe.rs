//! PE / COFF.

use goblin::pe::{PE, section_table};
use redbg_model::{
    Arch, BinFormat, Endian, ErrorCode, FileOffset, Perms, Provenance, RedbgError, Result, Section,
    SectionKind, Segment, Symbol, SymbolKind, Va,
};

use crate::addrmap::MapEntry;
use crate::demangle::demangle;
use crate::loader::{ImageParts, LoadedImage, MAX_SECTIONS, MAX_SYMBOLS, segment};
use crate::mmap::MappedFile;

pub fn load(file: MappedFile) -> Result<LoadedImage> {
    let pe = PE::parse(file.bytes()).map_err(|e| {
        RedbgError::new(ErrorCode::BadFormat, format!("malformed PE: {e}")).with_path(file.path())
    })?;

    let image_base = Va(pe.image_base);
    let mut warnings = Vec::new();
    let mut entries = Vec::new();
    let mut segments = Vec::new();

    if let Some(headers) = map_headers(&file, &pe, image_base) {
        segments.push(segment("headers", &headers));
        entries.push(headers);
    }
    let sections = map_sections(
        &file,
        &pe,
        image_base,
        &mut entries,
        &mut segments,
        &mut warnings,
    );

    Ok(LoadedImage::new(ImageParts {
        format: BinFormat::Pe,
        arch: arch_of(&pe),
        endian: Endian::Little,
        image_base,
        entry: (pe.entry != 0).then(|| image_base.offset(u64::from(pe.entry))),
        sections,
        segments,
        symbols: collect_symbols(&pe, image_base),
        // PE records function extents in .pdata on x64; decoding it is a later refinement.
        function_starts: Vec::new(),
        slices: Vec::new(),
        slice_offset: FileOffset::ZERO,
        entries,
        warnings,
        file,
    }))
}

/// PE headers are mapped at the image base, and code genuinely reads from there — packers
/// and anti-debug checks in particular walk their own headers at runtime.
fn map_headers(file: &MappedFile, pe: &PE, image_base: Va) -> Option<MapEntry> {
    let header_size = pe
        .header
        .optional_header
        .map_or(0x1000, |o| u64::from(o.windows_fields.size_of_headers));
    let size = header_size.min(file.len());
    (size > 0).then(|| MapEntry {
        va: image_base,
        size,
        file_off: FileOffset::ZERO,
        file_size: size,
        perms: Perms::R,
        name: "headers".into(),
    })
}

fn map_sections(
    file: &MappedFile,
    pe: &PE,
    image_base: Va,
    entries: &mut Vec<MapEntry>,
    segments: &mut Vec<Segment>,
    warnings: &mut Vec<String>,
) -> Vec<Section> {
    let mut sections = Vec::new();
    for sect in pe.sections.iter().take(MAX_SECTIONS) {
        let name = sect.name().unwrap_or("?").to_string();
        let va = image_base.offset(u64::from(sect.virtual_address));
        let file_off = u64::from(sect.pointer_to_raw_data);
        let raw_size = u64::from(sect.size_of_raw_data);
        if raw_size > 0 && !file.contains_range(file_off, raw_size) {
            warnings.push(format!(
                "section {name} claims raw data past the end of the file; clamped"
            ));
        }
        let file_size = raw_size.min(file.len().saturating_sub(file_off.min(file.len())));

        let ch = sect.characteristics;
        let perms = Perms::new(
            ch & section_table::IMAGE_SCN_MEM_READ != 0,
            ch & section_table::IMAGE_SCN_MEM_WRITE != 0,
            ch & section_table::IMAGE_SCN_MEM_EXECUTE != 0,
        );
        // A `virtual_size` of zero means "same as the raw size" in older linkers' output.
        let virt_size = if sect.virtual_size == 0 {
            raw_size
        } else {
            u64::from(sect.virtual_size)
        };

        let entry = MapEntry {
            va,
            size: virt_size.max(file_size),
            file_off: FileOffset(file_off),
            file_size,
            perms,
            name: name.clone(),
        };
        sections.push(Section {
            kind: section_kind(&name, perms.execute, file_size == 0),
            perms,
            va,
            size: entry.size,
            file_off: FileOffset(file_off),
            file_size,
            name: name.clone(),
        });
        segments.push(segment(&name, &entry));
        entries.push(entry);
    }
    sections
}

fn collect_symbols(pe: &PE, image_base: Va) -> Vec<Symbol> {
    let mut symbols = Vec::new();
    for export in &pe.exports {
        if symbols.len() >= MAX_SYMBOLS {
            break;
        }
        let Some(name) = export.name else { continue };
        symbols.push(Symbol {
            demangled: demangle(name),
            name: name.to_string(),
            va: image_base.offset(export.rva as u64),
            size: None,
            kind: SymbolKind::Function,
            source: Provenance::Export,
            is_import: false,
            is_export: true,
        });
    }
    for import in &pe.imports {
        if symbols.len() >= MAX_SYMBOLS {
            break;
        }
        symbols.push(Symbol {
            demangled: demangle(&import.name),
            // Qualify with the DLL: `printf` from `msvcrt.dll` and from `ucrtbase.dll` are
            // different things, and a listing that says only `printf` hides that.
            name: format!("{}!{}", import.dll, import.name),
            va: image_base.offset(import.rva as u64),
            size: None,
            kind: SymbolKind::Thunk,
            source: Provenance::Import,
            is_import: true,
            is_export: false,
        });
    }
    symbols
}

fn section_kind(name: &str, executable: bool, no_raw_data: bool) -> SectionKind {
    if executable {
        SectionKind::Code
    } else if no_raw_data {
        SectionKind::Zero
    } else {
        match name {
            ".rdata" => SectionKind::ReadOnlyData,
            ".data" => SectionKind::Data,
            ".reloc" => SectionKind::Relocations,
            ".debug" | ".pdata" => SectionKind::Debug,
            _ => SectionKind::Other,
        }
    }
}

fn arch_of(pe: &PE) -> Arch {
    use goblin::pe::header;
    match pe.header.coff_header.machine {
        header::COFF_MACHINE_X86_64 => Arch::X86_64,
        header::COFF_MACHINE_X86 => Arch::X86,
        header::COFF_MACHINE_ARM64 => Arch::Aarch64,
        header::COFF_MACHINE_ARM | header::COFF_MACHINE_ARMNT => Arch::Arm,
        _ => Arch::Unknown,
    }
}
