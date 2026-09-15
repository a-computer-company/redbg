//! Loading real binaries, and surviving malformed ones.
//!
//! These run against the fixtures built by `cargo xtask fixtures`. They are skipped with a
//! loud message rather than failing when a fixture is absent, because a developer who has
//! not run `xtask fixtures` yet should get a clear instruction, not a mysterious failure.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use redbg_binfmt::{LoadOptions, LoadedImage, RawOptions};
use redbg_model::{Arch, BinFormat, MemorySource, SectionKind, Va};
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name);
    if p.exists() {
        Some(p)
    } else {
        eprintln!("skipping: fixture {name} missing — run `cargo xtask fixtures`");
        None
    }
}

fn load(name: &str) -> Option<LoadedImage> {
    let path = fixture(name)?;
    Some(
        LoadedImage::open(&path, &LoadOptions::default())
            .unwrap_or_else(|e| panic!("loading {name}: {e}")),
    )
}

/// Every real fixture must parse into something coherent, whatever its format.
#[test]
fn real_binaries_load_coherently() {
    for (name, format, arch) in [
        ("macho-arm64", BinFormat::MachO, Arch::Aarch64),
        ("macho-x86_64", BinFormat::MachO, Arch::X86_64),
        ("elf-x86_64", BinFormat::Elf, Arch::X86_64),
        ("elf-aarch64", BinFormat::Elf, Arch::Aarch64),
        ("pe-x86_64.exe", BinFormat::Pe, Arch::X86_64),
    ] {
        let Some(img) = load(name) else { continue };
        assert_eq!(img.format, format, "{name}");
        assert_eq!(img.arch, arch, "{name}");
        assert_eq!(img.bits, 64, "{name}");

        // Something executable, and somewhere to start.
        assert!(
            !img.executable_ranges().is_empty(),
            "{name}: no executable ranges"
        );
        let start = img
            .start_address()
            .unwrap_or_else(|| panic!("{name}: no start address"));
        assert!(img.is_mapped(start), "{name}: start address is not mapped");
        assert!(
            img.is_executable(start),
            "{name}: start address is not executable"
        );

        // The first bytes at the entry point must be readable.
        let bytes = img
            .read_slice(start, 16)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(bytes.len(), 16, "{name}");

        // Sections, at least one of which holds code.
        assert!(!img.sections.is_empty(), "{name}: no sections");
        assert!(
            img.sections.iter().any(|s| s.kind == SectionKind::Code),
            "{name}: no code section"
        );
    }
}

/// Address translation must round-trip for every mapped, file-backed address.
#[test]
fn address_translation_round_trips() {
    for name in ["macho-arm64", "elf-x86_64", "pe-x86_64.exe"] {
        let Some(img) = load(name) else { continue };
        let start = img.start_address().unwrap();
        let off = img
            .va_to_file(start)
            .unwrap_or_else(|| panic!("{name}: entry has no offset"));
        assert_eq!(img.file_to_va(off), Some(start), "{name}");

        // And the bytes at that file offset are the bytes at that address.
        let via_va = img.read_slice(start, 8).unwrap();
        let via_off = img
            .file_bytes()
            .get(usize::try_from(off.raw()).unwrap()..)
            .and_then(|s| s.get(..8))
            .unwrap();
        assert_eq!(&via_va[..], via_off, "{name}: address and offset disagree");
    }
}

/// A universal binary must select the host slice by default and honour an explicit request.
#[test]
fn fat_binary_slice_selection() {
    let Some(path) = fixture("macho-fat") else {
        return;
    };

    let default = LoadedImage::open(&path, &LoadOptions::default()).unwrap();
    assert_eq!(default.format, BinFormat::FatMachO);
    assert_eq!(default.slices.len(), 2, "fixture has arm64 and x86_64");
    #[cfg(target_arch = "aarch64")]
    assert_eq!(
        default.arch,
        Arch::Aarch64,
        "must default to the host architecture"
    );

    for arch in [Arch::X86_64, Arch::Aarch64] {
        let opts = LoadOptions {
            arch: Some(arch),
            ..LoadOptions::default()
        };
        let img = LoadedImage::open(&path, &opts).unwrap();
        assert_eq!(img.arch, arch);
        // Slice file offsets are relative to the file, not the slice, or every read from a
        // non-first slice would return the wrong bytes.
        let start = img.start_address().unwrap();
        assert!(img.read_slice(start, 4).is_ok());
    }

    // Asking for an architecture that is not present must fail clearly, not fall back.
    let opts = LoadOptions {
        arch: Some(Arch::Mips),
        ..LoadOptions::default()
    };
    let err = LoadedImage::open(&path, &opts).unwrap_err();
    assert!(err.to_string().contains("mips"), "{err}");
    assert!(
        err.hint().unwrap_or_default().contains("available"),
        "must list the slices"
    );
}

/// The symbols we lifted must actually point at mapped addresses.
#[test]
fn symbols_are_plausible() {
    for name in ["macho-arm64", "elf-x86_64"] {
        let Some(img) = load(name) else { continue };
        assert!(
            !img.symbols.is_empty(),
            "{name}: no symbols in an unstripped binary"
        );

        // The fixture's external functions must survive loading. `check_license` is
        // deliberately `static` and so has no symbol at all — that absence is the point of
        // the fixture: it is the case function discovery has to find by analysis in
        // Phase 2, not by reading a symbol table.
        for wanted in ["main", "helper_a", "helper_b"] {
            let found = img
                .symbols
                .iter()
                .any(|s| s.name.trim_start_matches('_') == wanted);
            assert!(found, "{name}: lost `{wanted}`");
        }
        assert!(
            !img.symbols.iter().any(|s| s.name.contains("check_license")),
            "{name}: fixture is supposed to hide check_license from the symbol table"
        );

        // Defined (non-import) symbols must land somewhere real.
        for sym in img
            .symbols
            .iter()
            .filter(|s| !s.is_import && s.va.raw() != 0)
            .take(50)
        {
            assert!(
                img.is_mapped(sym.va),
                "{name}: symbol {} at {} is not mapped",
                sym.name,
                sym.va
            );
        }
    }
}

/// Mach-O imports must come out of the loader with the address of their stub.
///
/// Their `nlist` value is zero, so without the indirect symbol table every import is
/// address-less: the import list has nothing to navigate to, and a call to an imported
/// function shows a bare number instead of a name. The old route to these addresses was
/// goblin's `imports()`, which reads `LC_DYLD_INFO` bind opcodes — absent from anything
/// built for macOS 12 or later, which is why that silently bound nothing.
#[test]
fn macho_imports_are_bound_to_their_stubs() {
    for name in ["macho-arm64", "macho-x86_64"] {
        let Some(img) = load(name) else { continue };
        let imports: Vec<_> = img.symbols.iter().filter(|s| s.is_import).collect();
        assert!(
            !imports.is_empty(),
            "{name}: a dynamic binary with no imports"
        );

        let bound: Vec<_> = imports.iter().filter(|s| s.va.raw() != 0).collect();
        assert!(
            !bound.is_empty(),
            "{name}: not one of {} imports got an address",
            imports.len()
        );
        for sym in &bound {
            assert!(
                img.is_mapped(sym.va),
                "{name}: import {} bound to {}, which is not mapped",
                sym.name,
                sym.va
            );
        }
    }
}

/// Reading outside the image must fail rather than inventing bytes.
#[test]
fn out_of_bounds_reads_fail() {
    let Some(img) = load("macho-arm64") else {
        return;
    };
    assert!(img.read_slice(Va(0), 4).is_err());
    assert!(img.read_slice(Va(u64::MAX - 8), 4).is_err());
    let mut buf = [0u8; 4];
    assert!(img.read(Va(0x10), &mut buf).is_err());
}

/// Raw mode opens anything, at the base the user names.
#[test]
fn raw_mode_opens_headerless_bytes() {
    let Some(path) = fixture("firmware.bin") else {
        return;
    };
    let opts = LoadOptions {
        arch: None,
        raw: Some(RawOptions {
            arch: Arch::Arm,
            base: Va(0x1000_0000),
        }),
    };
    let img = LoadedImage::open(&path, &opts).unwrap();
    assert_eq!(img.format, BinFormat::Raw);
    assert_eq!(img.arch, Arch::Arm);
    assert_eq!(img.start_address(), Some(Va(0x1000_0000)));
    assert!(
        !img.warnings.is_empty(),
        "raw mode must say what it is guessing at"
    );
}

/// Malformed input must produce an error, never a panic, a hang, or a huge allocation.
///
/// This is the single most important test in the crate: every binary redbg opens is
/// potentially hostile, and the one that crashes the tool is the one you most needed to
/// analyse (PLAN.md §3 Law 7).
#[test]
fn hostile_input_is_rejected_without_panicking() {
    let names = [
        "truncated-elf",
        "truncated-macho",
        "truncated-pe",
        "empty",
        "elf-absurd-counts",
        "macho-absurd-sizes",
    ];
    for name in names {
        let Some(path) = fixture(&format!("hostile/{name}")) else {
            continue;
        };
        let start = std::time::Instant::now();
        // Whatever happens, it must be a Result, and it must be quick.
        let result = LoadedImage::open(&path, &LoadOptions::default());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "{name}: took too long, suggesting unbounded work"
        );
        if let Ok(img) = result {
            // Parsing succeeding is fine — the file may be technically valid nonsense.
            // What matters is that nothing it claims is trusted afterwards.
            assert!(
                img.sections.len() < 100_000,
                "{name}: absurd section count accepted"
            );
            let _ = img.start_address();
            let mut buf = [0u8; 32];
            let _ = img.read(Va(0), &mut buf);
        }
    }
}

/// Truncated files must not be reported as fully mapped.
#[test]
fn truncated_segments_are_clamped_and_reported() {
    let Some(path) = fixture("hostile/elf-absurd-counts") else {
        return;
    };
    if let Ok(img) = LoadedImage::open(&path, &LoadOptions::default()) {
        for region in img.regions() {
            let end = region.range.end().raw();
            assert!(end >= region.range.start.raw(), "region wrapped around");
        }
        // Nothing may claim more file-backed bytes than the file has.
        for entry in img.address_map().entries() {
            assert!(
                entry.file_size <= img.file_len(),
                "entry claims {} file bytes from a {}-byte file",
                entry.file_size,
                img.file_len()
            );
        }
    }
}

/// PE imports must land on the import address table, not on the strings that name it.
///
/// goblin's `Import::rva` is the hint/name table entry — the string the loader reads — while
/// `offset` is the IAT slot. Using the wrong one puts every import symbol a few bytes apart
/// in `.idata`'s string area, where no code ever points, so an indirect call through the IAT
/// resolves to nothing and the listing shows a bare address.
#[test]
fn pe_imports_sit_on_their_import_address_table_slots() {
    let Some(img) = load("pe-x86_64.exe") else {
        return;
    };
    let imports: Vec<&redbg_model::Symbol> = img.symbols.iter().filter(|s| s.is_import).collect();
    assert!(imports.len() > 10, "the fixture links against a CRT");

    // Slots are pointer-sized and consecutive within a DLL's table, so the gaps between
    // neighbouring imports are multiples of eight. Hint/name entries are string-length
    // apart, which is almost never.
    let mut addrs: Vec<u64> = imports.iter().map(|s| s.va.raw()).collect();
    addrs.sort_unstable();
    addrs.dedup();
    assert_eq!(addrs.len(), imports.len(), "two imports share a slot");
    let aligned = addrs.iter().filter(|a| *a % 8 == 0).count();
    assert_eq!(
        aligned,
        addrs.len(),
        "an import is not on a pointer boundary"
    );

    // And the slot has to be inside a section that is actually mapped and writable by the
    // loader, rather than in the middle of the header or the strings.
    for sym in &imports {
        assert!(
            img.is_mapped(sym.va),
            "{} at {} is not mapped",
            sym.name,
            sym.va
        );
    }
}

/// `.pdata` is the PE equivalent of `LC_FUNCTION_STARTS`, and a stripped PE is unnavigable
/// without it.
#[test]
fn pe_function_starts_come_from_the_exception_directory() {
    let Some(img) = load("pe-x86_64.exe") else {
        return;
    };
    assert!(
        img.function_starts.len() > 20,
        "expected .pdata entries, got {}",
        img.function_starts.len()
    );
    assert!(
        img.function_starts.is_sorted_by(|a, b| a.raw() < b.raw()),
        "starts must be sorted and free of the duplicates chained unwind info produces"
    );
    let code = img.executable_ranges();
    for va in &img.function_starts {
        assert!(
            code.iter().any(|r| r.contains(*va)),
            "{va} is not in executable memory"
        );
    }
}

#[test]
fn header_offsets_are_resolved_to_addresses() {
    // Half the fields in a file header are file offsets. They are only worth showing if
    // they can be followed, and they can only be followed once the address map exists.
    let Some(img) = load("pe-x86_64.exe") else {
        return;
    };
    let dos = img
        .headers
        .iter()
        .find(|g| g.name == "dos header")
        .expect("a PE has a DOS header");
    assert_eq!(
        dos.va,
        Some(img.image_base),
        "the DOS header is mapped at the image base"
    );

    let lfanew = dos
        .fields
        .iter()
        .find(|f| f.name == "e_lfanew")
        .expect("e_lfanew");
    assert_eq!(
        lfanew.va,
        lfanew.file_off.and_then(|off| img.file_to_va(off)),
        "and the PE header it points at is mapped too"
    );
    assert!(lfanew.va.is_some());

    // A signature found in the middle of the file is a place in the listing, not a number.
    let scan = img
        .headers
        .iter()
        .find(|g| g.name == "file signatures")
        .expect("the scan always runs");
    assert!(
        scan.fields.iter().any(|f| f.va.is_some()),
        "no signature hit resolved to an address"
    );
}
