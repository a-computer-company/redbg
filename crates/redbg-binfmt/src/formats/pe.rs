//! PE / COFF.

use goblin::pe::{PE, data_directories, header, optional_header, section_table};
use redbg_model::{
    Arch, BinFormat, Endian, ErrorCode, FileOffset, HeaderGroup, Perms, Provenance, RedbgError,
    Result, Section, SectionKind, Segment, Symbol, SymbolKind, Va,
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
        headers: headers(&file, &pe, image_base),
        function_starts: pdata_starts(&pe, image_base),
        slices: Vec::new(),
        slice_offset: FileOffset::ZERO,
        entries,
        warnings,
        fixups: crate::fixups::ChainedFixups::default(),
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
            // `offset` is the import address table slot, despite the name; `rva` is the
            // hint/name string the loader reads to fill that slot in. The slot is what code
            // calls through, so it is the address a listing must resolve.
            va: image_base.offset(import.offset as u64),
            size: None,
            kind: SymbolKind::Thunk,
            source: Provenance::Import,
            is_import: true,
            is_export: false,
        });
    }
    symbols
}

/// Function starts from the exception directory (`.pdata`).
///
/// x64 and ARM64 Windows require every non-leaf function to have a `RUNTIME_FUNCTION` entry
/// so the unwinder can walk the stack, which makes `.pdata` the PE equivalent of Mach-O's
/// `LC_FUNCTION_STARTS`: declared by the format, present in stripped binaries, and exact. It
/// is what turns a stripped PE from a wall of `sub_` addresses into a function list.
///
/// x86-32 has no exception directory at all — SEH lives in the stack frame there — so this
/// is empty for those, and descent is on its own.
fn pdata_starts(pe: &PE, image_base: Va) -> Vec<Va> {
    let Some(data) = pe.exception_data.as_ref() else {
        return Vec::new();
    };
    let mut starts: Vec<Va> = if arch_of(pe) == Arch::Aarch64 {
        data.functions_arm64()
            .take(MAX_FUNCTION_STARTS)
            .filter_map(std::result::Result::ok)
            .map(|f| image_base.offset(u64::from(f.begin_address)))
            .collect()
    } else {
        data.functions()
            .take(MAX_FUNCTION_STARTS)
            .filter_map(std::result::Result::ok)
            .map(|f| image_base.offset(u64::from(f.begin_address)))
            .collect()
    };
    // One function can have several entries — a chained unwind info record describes a
    // fragment of an existing function rather than a new one — so the list needs deduping
    // before it is treated as a list of functions.
    starts.sort_unstable_by_key(|va| va.raw());
    starts.dedup();
    starts
}

/// A cap, so a corrupt exception directory cannot allocate without bound.
const MAX_FUNCTION_STARTS: usize = 500_000;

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

/// Every header this file carries, decoded, plus what a signature scan found in it.
fn headers(file: &MappedFile, pe: &PE, image_base: Va) -> Vec<HeaderGroup> {
    let mut groups = vec![dos_group(&pe.header)];
    if let Some(rich) = pe.header.rich_header.as_ref() {
        groups.push(rich_group(rich));
    }
    groups.push(coff_group(&pe.header));
    if let Some(opt) = pe.header.optional_header.as_ref() {
        groups.push(optional_group(opt));
        groups.push(directory_group(opt, image_base));
    }
    groups.push(certificate_group(pe));
    groups.push(crate::headers::magic_scan(file.bytes()));
    groups
}

fn dos_group(header: &header::Header) -> HeaderGroup {
    let dos = &header.dos_header;
    let mut g = HeaderGroup::new(
        "dos header",
        format!("MZ, PE header at {:#x}", dos.pe_pointer),
    )
    .at(FileOffset::ZERO);
    g.push("e_magic", format!("{:#06x}  MZ", dos.signature));
    g.push("e_cblp", format!("{:#x}", dos.bytes_on_last_page));
    g.push("e_cp", format!("{:#x}", dos.pages_in_file));
    g.push("e_crlc", format!("{:#x}", dos.relocations));
    g.push(
        "e_cparhdr",
        format!("{:#x}", dos.size_of_header_in_paragraphs),
    );
    g.push(
        "e_minalloc",
        format!("{:#x}", dos.minimum_extra_paragraphs_needed),
    );
    g.push(
        "e_maxalloc",
        format!("{:#x}", dos.maximum_extra_paragraphs_needed),
    );
    g.push(
        "e_ss:e_sp",
        format!("{:#x}:{:#x}", dos.initial_relative_ss, dos.initial_sp),
    );
    g.push("e_csum", format!("{:#x}", dos.checksum));
    g.push(
        "e_cs:e_ip",
        format!("{:#x}:{:#x}", dos.initial_relative_cs, dos.initial_ip),
    );
    g.push(
        "e_lfarlc",
        format!("{:#x}", dos.file_address_of_relocation_table),
    );
    g.push("e_ovno", format!("{:#x}", dos.overlay_number));
    g.push("e_oemid", format!("{:#x}", dos.oem_id));
    g.push("e_oeminfo", format!("{:#x}", dos.oem_info));
    g.push_at(
        "e_lfanew",
        format!("{:#x}", dos.pe_pointer),
        FileOffset(u64::from(dos.pe_pointer)),
    );
    g.push("dos stub", format!("{} bytes", header.dos_stub.data.len()));
    g
}

/// The Rich header: which compilers built this, and how much of it each one produced.
///
/// Undocumented, absent from anything not linked by MSVC, and the single most useful thing
/// in a packed PE — a stub whose Rich header says "one object from ml.exe" is not the
/// program it claims to be.
fn rich_group(rich: &header::RichHeader) -> HeaderGroup {
    let mut g =
        HeaderGroup::new("rich header", String::new()).at(FileOffset(u64::from(rich.start_offset)));
    g.push("xor key", format!("{:#010x}", rich.key));
    g.push(
        "span",
        format!("{:#x}..{:#x}", rich.start_offset, rich.end_offset),
    );
    let mut tools = 0;
    if rich.padding_size <= rich.data.len() {
        for entry in rich.metadatas().take(MAX_RICH_ENTRIES).flatten() {
            tools += 1;
            g.push(
                format!("product {:#06x}", entry.product),
                format!(
                    "{:<24} build {:<6} used {}",
                    rich_product(entry.product),
                    entry.build,
                    entry.use_count
                ),
            );
        }
    }
    g.summary = format!("{tools} toolchain records, key {:#010x}", rich.key);
    g
}

/// A cap: the record count is read out of the file like everything else.
const MAX_RICH_ENTRIES: usize = 256;

/// The product ids that actually turn up. The full Microsoft table runs to hundreds of
/// entries and is not published; an unmapped id still shows its number, which is what a
/// lookup table would be consulted for anyway.
fn rich_product(id: u16) -> &'static str {
    match id {
        0x0000 => "unknown",
        0x0001 => "import, linker 5.10",
        0x0002..=0x000a => "Visual Studio 97/6.0",
        0x000b..=0x0015 => "Visual Studio 6.0 SP5+",
        0x0016..=0x005e => "Visual Studio .NET 2002/2003",
        0x005f..=0x0083 => "Visual Studio 2005",
        0x0084..=0x00aa => "Visual Studio 2008",
        0x00ab..=0x00c9 => "Visual Studio 2010",
        0x00ca..=0x00e0 => "Visual Studio 2012",
        0x00e1..=0x00ff => "Visual Studio 2013",
        0x0100..=0x0105 => "Visual Studio 2015",
        0x0106..=0x010d => "Visual Studio 2017",
        0x010e..=0x0114 => "Visual Studio 2019",
        _ => "",
    }
}

fn coff_group(header: &header::Header) -> HeaderGroup {
    let coff = &header.coff_header;
    let mut g = HeaderGroup::new(
        "coff header",
        format!(
            "{}, {} sections, {}",
            header::machine_to_str(coff.machine),
            coff.number_of_sections,
            crate::headers::date(coff.time_date_stamp)
        ),
    )
    .at(FileOffset(u64::from(header.dos_header.pe_pointer)));
    g.push("signature", format!("{:#010x}  PE\\0\\0", header.signature));
    g.push(
        "machine",
        format!(
            "{:#06x}  {}",
            coff.machine,
            header::machine_to_str(coff.machine)
        ),
    );
    g.push("sections", coff.number_of_sections.to_string());
    g.push(
        "time date stamp",
        crate::headers::timestamp(coff.time_date_stamp),
    );
    g.push_at(
        "symbol table",
        format!(
            "{:#x}  {} symbols",
            coff.pointer_to_symbol_table, coff.number_of_symbol_table
        ),
        FileOffset(u64::from(coff.pointer_to_symbol_table)),
    );
    g.push(
        "optional header",
        format!("{} bytes", coff.size_of_optional_header),
    );
    g.push(
        "characteristics",
        crate::headers::flags(u64::from(coff.characteristics), COFF_CHARACTERISTICS),
    );
    g
}

const COFF_CHARACTERISTICS: &[(u64, &str)] = &[
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0010, "AGGRESSIVE_WS_TRIM"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0080, "BYTES_REVERSED_LO"),
    (0x0100, "32BIT_MACHINE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x0400, "REMOVABLE_RUN_FROM_SWAP"),
    (0x0800, "NET_RUN_FROM_SWAP"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
    (0x4000, "UP_SYSTEM_ONLY"),
    (0x8000, "BYTES_REVERSED_HI"),
];

const DLL_CHARACTERISTICS: &[(u64, &str)] = &[
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
];

fn optional_group(opt: &optional_header::OptionalHeader) -> HeaderGroup {
    let (std, win) = (&opt.standard_fields, &opt.windows_fields);
    let mut g = HeaderGroup::new(
        "optional header",
        format!(
            "{}, {}, linker {}.{}",
            if std.magic == 0x20b { "PE32+" } else { "PE32" },
            subsystem(win.subsystem),
            std.major_linker_version,
            std.minor_linker_version
        ),
    );
    g.push(
        "magic",
        format!(
            "{:#06x}  {}",
            std.magic,
            if std.magic == 0x20b { "PE32+" } else { "PE32" }
        ),
    );
    g.push(
        "linker version",
        format!("{}.{}", std.major_linker_version, std.minor_linker_version),
    );
    g.push("size of code", format!("{:#x}", std.size_of_code));
    g.push(
        "size of initialised data",
        format!("{:#x}", std.size_of_initialized_data),
    );
    g.push(
        "size of uninitialised data",
        format!("{:#x}", std.size_of_uninitialized_data),
    );
    g.push(
        "entry point",
        format!("{:#x}  (rva)", std.address_of_entry_point),
    );
    g.push("base of code", format!("{:#x}  (rva)", std.base_of_code));
    g.push("image base", format!("{:#x}", win.image_base));
    g.push("section alignment", format!("{:#x}", win.section_alignment));
    g.push("file alignment", format!("{:#x}", win.file_alignment));
    g.push(
        "os version",
        format!(
            "{}.{}",
            win.major_operating_system_version, win.minor_operating_system_version
        ),
    );
    g.push(
        "image version",
        format!("{}.{}", win.major_image_version, win.minor_image_version),
    );
    g.push(
        "subsystem version",
        format!(
            "{}.{}",
            win.major_subsystem_version, win.minor_subsystem_version
        ),
    );
    g.push("size of image", format!("{:#x}", win.size_of_image));
    g.push("size of headers", format!("{:#x}", win.size_of_headers));
    g.push("checksum", format!("{:#x}", win.check_sum));
    g.push(
        "subsystem",
        format!("{:#06x}  {}", win.subsystem, subsystem(win.subsystem)),
    );
    g.push(
        "dll characteristics",
        crate::headers::flags(u64::from(win.dll_characteristics), DLL_CHARACTERISTICS),
    );
    g.push(
        "stack",
        format!(
            "{:#x} reserve, {:#x} commit",
            win.size_of_stack_reserve, win.size_of_stack_commit
        ),
    );
    g.push(
        "heap",
        format!(
            "{:#x} reserve, {:#x} commit",
            win.size_of_heap_reserve, win.size_of_heap_commit
        ),
    );
    g.push("loader flags", format!("{:#x}", win.loader_flags));
    g.push("data directories", win.number_of_rva_and_sizes.to_string());
    g
}

fn subsystem(value: u16) -> &'static str {
    use goblin::pe::subsystem as s;
    match value {
        s::IMAGE_SUBSYSTEM_NATIVE => "native",
        s::IMAGE_SUBSYSTEM_WINDOWS_GUI => "windows gui",
        s::IMAGE_SUBSYSTEM_WINDOWS_CUI => "windows console",
        s::IMAGE_SUBSYSTEM_OS2_CUI => "os/2 console",
        s::IMAGE_SUBSYSTEM_POSIX_CUI => "posix console",
        s::IMAGE_SUBSYSTEM_NATIVE_WINDOWS => "native windows",
        s::IMAGE_SUBSYSTEM_WINDOWS_CE_GUI => "windows ce gui",
        s::IMAGE_SUBSYSTEM_EFI_APPLICATION => "efi application",
        s::IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER => "efi boot driver",
        s::IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER => "efi runtime driver",
        s::IMAGE_SUBSYSTEM_EFI_ROM => "efi rom",
        s::IMAGE_SUBSYSTEM_XBOX => "xbox",
        s::IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION => "windows boot application",
        _ => "unknown",
    }
}

/// The sixteen data directories, with the ones that are present resolved to addresses.
///
/// The certificate table is the exception the list has to note: its `virtual_address` is a
/// file offset, not an RVA, because the signature is not mapped into memory at all.
fn directory_group(opt: &optional_header::OptionalHeader, image_base: Va) -> HeaderGroup {
    let dirs: Vec<_> = opt.data_directories.dirs().collect();
    let mut g = HeaderGroup::new("data directories", format!("{} of 16 present", dirs.len()));
    for (kind, dir) in dirs {
        let name = format!("{kind:?}").to_lowercase();
        if matches!(kind, data_directories::DataDirectoryType::CertificateTable) {
            g.push_at(
                name,
                format!("file {:#x}, {:#x} bytes", dir.virtual_address, dir.size),
                FileOffset(u64::from(dir.virtual_address)),
            );
        } else {
            let va = image_base.offset(u64::from(dir.virtual_address));
            g.push_jump(name, format!("{va}, {:#x} bytes", dir.size), va);
        }
    }
    g
}

/// The Authenticode signature, if the file carries one.
///
/// Only the certificate table's own framing is decoded. What is inside it is a PKCS#7
/// blob, and half-parsing one would say less than saying where it is.
fn certificate_group(pe: &PE) -> HeaderGroup {
    let certs = &pe.certificates;
    let mut g = HeaderGroup::new(
        "code signature",
        if certs.is_empty() {
            "unsigned".to_string()
        } else {
            format!("{} certificate table entries", certs.len())
        },
    );
    if certs.is_empty() {
        g.push("authenticode", "no certificate table");
        return g;
    }
    for (i, cert) in certs.iter().enumerate() {
        g.push(
            format!("certificate {i}"),
            format!(
                "{:?}, {:?}, {} bytes",
                cert.revision,
                cert.certificate_type,
                cert.certificate.len()
            ),
        );
    }
    g
}
