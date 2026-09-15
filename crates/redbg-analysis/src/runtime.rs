//! Language-runtime metadata: what a binary tells you about itself once you read the
//! sections and symbols the compiler left behind.
//!
//! Stripping removes names; it rarely removes runtime metadata. Objective-C keeps its class
//! and method tables because the runtime needs them at load; Swift keeps reflection records;
//! Go embeds its build info and a full function table; Rust and C++ leave mangled symbols.
//! For research this is disproportionately valuable — a "stripped" modern binary is often
//! stripped of debug info but still rich in runtime structure — so redbg reads it directly.
//!
//! Everything here is static and defensive: a pointer that does not resolve to mapped memory
//! is skipped, not followed into nonsense. On a binary using dyld chained fixups the raw
//! pointers are encoded rather than absolute, so struct-walking degrades to names-from-
//! symbols rather than producing garbage — that case is noted in the report.

use std::collections::BTreeSet;

use redbg_binfmt::LoadedImage;
use redbg_model::{Endian, MemorySource, Section, Symbol, Va};
use serde::Serialize;

pub use crate::golang::{GoBuildInfo, GoFunc, GoItab, GoType, Goroutine};
pub use crate::rustlang::{PanicSite, RustCrate, RustReport, RustVtable};

/// A language or runtime redbg can recognise.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    C,
    Cpp,
    ObjectiveC,
    Swift,
    Go,
    Rust,
}

impl Language {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cpp => "c++",
            Self::ObjectiveC => "objective-c",
            Self::Swift => "swift",
            Self::Go => "go",
            Self::Rust => "rust",
        }
    }
}

/// A detected language, with the signals that gave it away. The evidence is the point: a
/// research tool that says "Rust" without saying why is asking to be trusted blindly.
#[derive(Clone, Debug, Serialize)]
pub struct Evidence {
    pub language: Language,
    pub signals: Vec<String>,
}

/// One Objective-C class and the methods the runtime table lists for it.
#[derive(Clone, Debug, Serialize)]
pub struct ObjcClass {
    pub name: String,
    pub va: String,
    pub superclass: Option<String>,
    pub methods: Vec<String>,
}

/// Swift's presence, the type names in its symbols, and its reflection metadata.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SwiftInfo {
    pub present: bool,
    pub sections: Vec<String>,
    /// Nominal type names (`Module.Type`), recovered from `_$s` symbols without a full
    /// demangler — enough to see the shape of the program.
    pub types: Vec<String>,
    /// Field metadata from `__swift5_fieldmd`: the actual stored properties of each type,
    /// which is what stripping cannot remove and a struct reconstruction wants.
    pub reflection: Vec<SwiftType>,
}

/// One type's reflection record: what it is, and what it stores.
#[derive(Clone, Debug, Serialize)]
pub struct SwiftType {
    pub name: String,
    pub kind: &'static str,
    pub fields: Vec<SwiftField>,
}

/// One stored property.
#[derive(Clone, Debug, Serialize)]
pub struct SwiftField {
    pub name: String,
    /// The field's type, demangled where the short standard-library spellings allow and left
    /// mangled where they do not — an honest partial answer beats a confident wrong one.
    pub ty: String,
}

/// Everything the runtime pass found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RuntimeReport {
    pub languages: Vec<Evidence>,
    pub objc_classes: Vec<ObjcClass>,
    /// Selectors the binary references, from `__objc_methname`. Counted rather than listed in
    /// full because a Cocoa app has thousands; the first few are a sample.
    pub objc_selectors: usize,
    pub objc_selector_sample: Vec<String>,
    /// Set when a class table was present but its pointers did not resolve — the sign of
    /// chained fixups, which this pass does not yet decode.
    pub objc_note: Option<String>,
    pub swift: SwiftInfo,
    pub go: Option<GoBuildInfo>,
    /// Functions recovered from Go's `pclntab`. Go keeps this table for its own runtime
    /// (panics need names), so it survives stripping — on a stripped Go binary it is often
    /// the only source of function names there is.
    pub go_functions: Vec<GoFunc>,
    /// Types the module's `typelinks` table names.
    pub go_types: Vec<GoType>,
    /// Interface-to-concrete-type bindings, and the methods that implement each.
    pub go_itabs: Vec<GoItab>,
    pub go_note: Option<String>,
    /// Goroutine bodies, from the `go` statements that start them. Left empty by
    /// [`analyze`]: finding them needs the reference graph, which lives a layer up.
    pub go_goroutines: Vec<Goroutine>,
    /// What a Rust binary gives up: panic locations, the crates they name, and vtables.
    pub rust: RustReport,
}

/// Read the runtime metadata out of a loaded image.
///
/// Takes the image rather than the pieces because following an Objective-C class table means
/// resolving pointers, and on a modern Mach-O those are chained-fixup entries only the image
/// knows how to decode.
#[must_use]
pub fn analyze(image: &LoadedImage) -> RuntimeReport {
    let mem: &dyn MemorySource = image;
    let sections = &image.sections;
    let symbols = &image.symbols;
    let endian = image.endian;
    let mut report = RuntimeReport {
        languages: detect_languages(sections, symbols, mem),
        swift: swift_info(image, sections, symbols),
        ..RuntimeReport::default()
    };

    if let Some(sel) = section_named(sections, "__objc_methname") {
        let selectors = read_cstring_pool(mem, sel);
        report.objc_selectors = selectors.len();
        report.objc_selector_sample = selectors.into_iter().take(12).collect();
    }

    if let Some(list) = section_named(sections, "__objc_classlist") {
        let (classes, note) = read_objc_classes(image, list, endian);
        report.objc_classes = classes;
        report.objc_note = note;
    }

    let go = crate::golang::analyze(image);
    report.go = go.build;
    report.go_functions = go.functions;
    report.go_types = go.types;
    report.go_itabs = go.itabs;
    report.go_note = go.note;
    if report
        .languages
        .iter()
        .any(|e| e.language == Language::Rust)
    {
        report.rust = crate::rustlang::analyze(image);
    }
    report
}

// --- language detection ---------------------------------------------------------------

fn detect_languages(
    sections: &[Section],
    symbols: &[Symbol],
    mem: &dyn MemorySource,
) -> Vec<Evidence> {
    let mut out: Vec<Evidence> = Vec::new();
    let mut push = |language: Language, signal: String| {
        if let Some(e) = out.iter_mut().find(|e| e.language == language) {
            if !e.signals.contains(&signal) {
                e.signals.push(signal);
            }
        } else {
            out.push(Evidence {
                language,
                signals: vec![signal],
            });
        }
    };

    for s in sections {
        let n = s.name.to_lowercase();
        if n.contains("__objc_") {
            push(Language::ObjectiveC, format!("section {}", s.name));
        }
        if n.contains("__swift5") || n.contains("__swift") {
            push(Language::Swift, format!("section {}", s.name));
        }
        if n.contains("gopclntab") || n.contains("go_buildinfo") {
            push(Language::Go, format!("section {}", s.name));
        }
    }

    for sym in symbols {
        let name = sym.name.as_str();
        if name.contains("_OBJC_CLASS_$_") || name.contains("_OBJC_METACLASS_$_") {
            push(Language::ObjectiveC, "_OBJC_CLASS_$ symbols".to_string());
        }
        if name.starts_with("_$s") || name.starts_with("_$S") || name.starts_with("$s") {
            push(Language::Swift, "mangled Swift symbols (_$s)".to_string());
        }
        // Rust's v0 (`_R`) and legacy (`_ZN…17h<hash>E`) manglings.
        if name.starts_with("_R") || name.starts_with("__R") {
            push(Language::Rust, "v0-mangled symbols (_R)".to_string());
        } else if is_legacy_rust(name) {
            push(
                Language::Rust,
                "legacy Rust symbols (…17h<hash>)".to_string(),
            );
        } else if name.starts_with("_ZN") || name.starts_with("__ZN") || name.starts_with("_ZT") {
            push(Language::Cpp, "Itanium-mangled symbols (_ZN)".to_string());
        }
        if name.starts_with("runtime.") || name == "go.buildid" || name.starts_with("go.") {
            push(Language::Go, "Go runtime symbols".to_string());
        }
        if name.contains("__cxa_") || name.contains("__gxx_personality") {
            push(Language::Cpp, "C++ runtime symbols".to_string());
        }
    }

    // The Go build-info blob is the surest sign of Go, and survives symbol stripping.
    if crate::golang::has_build_info(mem, sections) {
        if let Some(e) = out.iter_mut().find(|e| e.language == Language::Go) {
            if !e.signals.iter().any(|s| s.contains("build info")) {
                e.signals.push("go:buildinfo blob".to_string());
            }
        } else {
            out.push(Evidence {
                language: Language::Go,
                signals: vec!["go:buildinfo blob".to_string()],
            });
        }
    }

    // C is the honest answer when nothing else declared itself: a plain C binary leaves no
    // runtime fingerprint, so its absence of evidence is itself the finding.
    if out.is_empty() {
        out.push(Evidence {
            language: Language::C,
            signals: vec!["no runtime metadata from another language".to_string()],
        });
    }
    out.sort_by_key(|e| e.language);
    out
}

/// A legacy Rust symbol ends `…17h<16 hex>E`: the `17` length prefix of the hash component.
fn is_legacy_rust(name: &str) -> bool {
    let Some(rest) = name.strip_suffix('E') else {
        return false;
    };
    let Some(hash) = rest.rsplit("17h").next() else {
        return false;
    };
    name.contains("17h") && hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

// --- Swift ----------------------------------------------------------------------------

fn swift_info(image: &LoadedImage, sections: &[Section], symbols: &[Symbol]) -> SwiftInfo {
    let sections: Vec<String> = sections
        .iter()
        .filter(|s| s.name.to_lowercase().contains("__swift"))
        .map(|s| s.name.clone())
        .collect();

    let mut types: BTreeSet<String> = BTreeSet::new();
    for sym in symbols {
        if let Some(name) = swift_nominal_type(&sym.name) {
            types.insert(name);
        }
    }

    let reflection = section_named(image.sections.as_slice(), "__swift5_fieldmd")
        .map(|fieldmd| read_swift_fields(image, fieldmd))
        .unwrap_or_default();

    SwiftInfo {
        present: !sections.is_empty() || !types.is_empty(),
        sections,
        types: types.into_iter().take(200).collect(),
        reflection,
    }
}

/// Walk `__swift5_fieldmd`: a packed run of field descriptors, each naming a type and listing
/// its stored properties.
///
/// Every pointer in Swift reflection is a 32-bit *self-relative* offset — the value is added
/// to the address of the field holding it — which is what lets the metadata be read-only and
/// position independent. Get that wrong and every name lands in the wrong place, so it is the
/// one piece of arithmetic here worth stating plainly.
fn read_swift_fields(image: &LoadedImage, fieldmd: &Section) -> Vec<SwiftType> {
    const HEADER: u64 = 16;
    let mem: &dyn MemorySource = image;
    let end = fieldmd.va.raw().saturating_add(fieldmd.size);
    let mut at = fieldmd.va.raw();
    let mut out = Vec::new();

    while at + HEADER <= end {
        let type_name = relative_cstr(mem, at);
        let kind = field_kind(read_u16(mem, at + 8, Endian::Little).unwrap_or(0));
        let record_size = u64::from(read_u16(mem, at + 10, Endian::Little).unwrap_or(12)).max(4);
        let count = u64::from(read_u32(mem, at + 12, Endian::Little).unwrap_or(0));
        // A corrupt count must not walk off the section; the remaining bytes bound it.
        let max = (end - at - HEADER) / record_size;
        let count = count.min(max);

        let mut fields = Vec::new();
        for i in 0..count {
            let rec = at + HEADER + i * record_size;
            // FieldRecord: flags, mangled type name (relative), field name (relative).
            let ty = relative_cstr(mem, rec + 4).unwrap_or_default();
            let Some(name) = relative_cstr(mem, rec + 8) else {
                continue;
            };
            fields.push(SwiftField {
                name,
                ty: swift_type_name(&ty),
            });
        }

        let named = type_name.is_some();
        if let Some(name) = type_name {
            out.push(SwiftType {
                name: swift_type_name(&name),
                kind,
                fields,
            });
        }
        at += HEADER + count * record_size;
        // A descriptor with neither a name nor fields means the walk has left the records;
        // stopping beats spinning on zeroes to the end of the section.
        if count == 0 && !named {
            break;
        }
    }
    out
}

const fn field_kind(kind: u16) -> &'static str {
    match kind {
        0 => "struct",
        1 => "class",
        2 => "enum",
        3 => "multi-payload enum",
        4 => "protocol",
        5 => "class protocol",
        6 => "objc protocol",
        7 => "objc class",
        _ => "type",
    }
}

/// Follow a 32-bit self-relative pointer at `at` and read the mangled name it points to.
fn relative_cstr(mem: &dyn MemorySource, at: u64) -> Option<String> {
    let rel = read_relative(mem, at)?;
    read_mangled_name(mem, rel)
}

/// The address a 32-bit self-relative pointer at `at` refers to.
fn read_relative(mem: &dyn MemorySource, at: u64) -> Option<u64> {
    let rel = read_u32(mem, at, Endian::Little)?.cast_signed();
    (rel != 0).then(|| at.wrapping_add_signed(i64::from(rel)))
}

/// A Swift mangled name, which is usually text but may be a *symbolic reference*.
///
/// Swift replaces a name it can point at directly with a control byte and a relative offset
/// to the type's context descriptor — so the bytes are not a string at all, and are not even
/// valid UTF-8. Following the reference to the descriptor's own name is what turns
/// `\x01\x75\xef\xff\xff` back into `AppDelegate`.
fn read_mangled_name(mem: &dyn MemorySource, va: u64) -> Option<String> {
    let lead = *mem.read_slice(Va::new(va), 1).ok()?.first()?;
    match lead {
        // 0x01 points at the descriptor; 0x02 points at a pointer to it.
        0x01 | 0x02 => {
            let descriptor = read_relative(mem, va + 1)?;
            let descriptor = if lead == 0x02 {
                read_u64(mem, descriptor, Endian::Little)?
            } else {
                descriptor
            };
            // A nominal type descriptor is flags, parent, then its own name — all relative.
            relative_cstr(mem, descriptor + 8)
        }
        // Other control bytes are symbolic forms this does not resolve; say so rather than
        // rendering the raw bytes as if they were a name.
        0x00..=0x17 => Some("<symbolic>".to_string()),
        _ => read_cstr(mem, va).filter(|s| !s.is_empty()),
    }
}

/// Render a mangled Swift type as readably as a small table allows.
///
/// The standard library's common types have one- and two-letter manglings; anything else is
/// either a `Module.Type` run this can extract or a symbolic reference to a context
/// descriptor, which needs the full demangler and is left as it is rather than guessed at.
fn swift_type_name(mangled: &str) -> String {
    let trimmed = mangled.trim_start_matches('_').trim_start_matches("$s");
    // `Sg` is Optional; strip it first so the inner type can be named, then put the `?` back.
    let (core, optional) = trimmed
        .strip_suffix("Sg")
        .map_or((trimmed, false), |c| (c, true));
    let base = match core {
        "Si" => "Int",
        "Su" => "UInt",
        "SS" => "String",
        "Sb" => "Bool",
        "Sd" => "Double",
        "Sf" => "Float",
        "SV" | "yt" => "Void",
        _ => "",
    };
    if !base.is_empty() {
        return if optional {
            format!("{base}?")
        } else {
            base.to_string()
        };
    }
    // A symbolic reference that was never resolved: say so rather than printing raw bytes.
    if mangled.starts_with(|c: char| (c as u32) < 0x20) || mangled == "<symbolic>" {
        return "<symbolic>".to_string();
    }
    // Otherwise pull the length-prefixed identifier runs out of the mangling. `So8NSWindowC`
    // yields `NSWindow`; `8KeygenMe11AppDelegateC` yields `KeygenMe.AppDelegate`. The
    // namespace markers between the runs (`So`, `s`, `C`, `V`) are skipped by construction.
    let idents = mangled_idents(core);
    if idents.is_empty() {
        return mangled.to_string();
    }
    let name = idents.join(".");
    if optional { format!("{name}?") } else { name }
}

/// Every `<length><chars>` run in a mangled string, wherever it sits.
fn mangled_idents(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
            continue;
        }
        let start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        let Some(len) = text
            .get(start..i)
            .and_then(|d| d.parse::<usize>().ok())
            .filter(|n| *n > 0)
        else {
            continue;
        };
        let Some(end) = i.checked_add(len).filter(|e| *e <= bytes.len()) else {
            break;
        };
        if let Some(ident) = text.get(i..end) {
            out.push(ident.to_string());
        }
        i = end;
    }
    out
}

/// Recover a `Module.Type` name from a mangled Swift symbol, without a full demangler.
///
/// Swift mangles identifiers as `<length><chars>` runs after the `_$s` prefix. The first two
/// runs are the module and the top-level type, which is all the shape a reader needs; a real
/// demangler would resolve generics and nesting, and is a much larger dependency than this
/// pays for.
fn swift_nominal_type(sym: &str) -> Option<String> {
    let body = sym
        .strip_prefix("_$s")
        .or_else(|| sym.strip_prefix("_$S"))
        .or_else(|| sym.strip_prefix("$s"))?;
    match length_prefixed_idents(body.as_bytes(), 2).as_slice() {
        [module, ty] if !module.is_empty() && !ty.is_empty() => Some(format!("{module}.{ty}")),
        _ => None,
    }
}

/// Read up to `max` `<length><chars>` identifier runs — the shape both Swift and the
/// `_TtC…` Objective-C bridging names share. Bounds-checked throughout: a length that runs
/// past the end simply ends the parse rather than panicking on a malformed symbol.
fn length_prefixed_idents(mut bytes: &[u8], max: usize) -> Vec<String> {
    let mut idents = Vec::new();
    while idents.len() < max {
        let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
        let Some(len) = std::str::from_utf8(bytes.get(..digits).unwrap_or_default())
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|_| digits > 0)
        else {
            break;
        };
        let Some(end) = digits.checked_add(len) else {
            break;
        };
        let Some(ident) = bytes
            .get(digits..end)
            .and_then(|b| std::str::from_utf8(b).ok())
        else {
            break;
        };
        idents.push(ident.to_string());
        bytes = bytes.get(end..).unwrap_or_default();
    }
    idents
}

// --- Objective-C ----------------------------------------------------------------------

const PTR: u64 = 8;

fn read_objc_classes(
    image: &LoadedImage,
    list: &Section,
    endian: Endian,
) -> (Vec<ObjcClass>, Option<String>) {
    let count = list.size / PTR;
    let mut classes = Vec::new();
    let mut unresolved = 0u64;

    for i in 0..count {
        let Some(class_ptr) = image.resolve_pointer(Va::new(list.va.raw() + i * PTR)) else {
            continue;
        };
        match read_one_class(image, class_ptr, endian) {
            Some(class) => classes.push(class),
            None => unresolved += 1,
        }
    }

    // If most pointers went nowhere, the binary almost certainly uses chained fixups, whose
    // encoded pointers this pass does not decode. Say so rather than present a short list as
    // if it were complete.
    let note = (unresolved > 0 && classes.len() as u64 <= unresolved).then(|| {
        format!("{unresolved} class pointer(s) did not resolve; the list may be incomplete")
    });
    (classes, note)
}

/// One `objc_class` → `class_ro_t` → name and method list.
fn read_one_class(image: &LoadedImage, class_va: u64, endian: Endian) -> Option<ObjcClass> {
    let mem: &dyn MemorySource = image;
    // objc_class (64-bit): isa, superclass, cache, vtable, data — five pointers. `data`'s
    // low bits are runtime flags and are masked off.
    let superclass_slot = Va::new(class_va + PTR);
    let data_ptr = image.resolve_pointer(Va::new(class_va + 4 * PTR))? & !7;
    // class_ro_t: flags,instanceStart,instanceSize,reserved (4×u32 = 16 bytes on 64-bit,
    // reserved present only on 64-bit), then ivarLayout, name, baseMethods, …
    let ro_name_ptr = image.resolve_pointer(Va::new(data_ptr + 16 + PTR))?;
    let name = read_cstr(mem, ro_name_ptr)?;
    let methods_ptr = image
        .resolve_pointer(Va::new(data_ptr + 16 + 2 * PTR))
        .unwrap_or(0);

    // A superclass in this image is another `objc_class` to read the name out of; one that
    // is bound to another library is named by the import itself.
    let superclass = image
        .resolve_pointer(superclass_slot)
        .filter(|p| *p != 0)
        .and_then(|p| image.resolve_pointer(Va::new(p.wrapping_add(4 * PTR))))
        .map(|d| d & !7)
        .and_then(|ro| image.resolve_pointer(Va::new(ro + 16 + PTR)))
        .and_then(|p| read_cstr(mem, p))
        .or_else(|| image.pointer_import(superclass_slot))
        .filter(|s| !s.is_empty());

    let methods = if methods_ptr == 0 {
        Vec::new()
    } else {
        read_method_list(image, methods_ptr, endian)
    };

    Some(ObjcClass {
        name: clean_objc_name(&name),
        va: format!("{class_va:#x}"),
        superclass: superclass.map(|s| clean_objc_name(&s)),
        methods,
    })
}

/// Swift classes exposed to Objective-C are named `_TtC<len><module><len><class>`; render it
/// `Module.Class` so it matches the Swift view.
fn clean_objc_name(name: &str) -> String {
    // A superclass resolved through an import arrives as the linker symbol; the class name
    // is what a reader wants, not the mangling around it.
    let name = name
        .strip_prefix("_OBJC_CLASS_$_")
        .or_else(|| name.strip_prefix("_OBJC_METACLASS_$_"))
        .unwrap_or(name);
    if let Some(rest) = name.strip_prefix("_TtC") {
        // `_TtC` is followed by the module and class as length-prefixed runs; two or more of
        // them render as `Module.Class`.
        let parts = length_prefixed_idents(rest.as_bytes(), 8);
        if parts.len() >= 2 {
            return parts.join(".");
        }
    }
    name.to_string()
}

fn read_method_list(image: &LoadedImage, list_va: u64, endian: Endian) -> Vec<String> {
    let mem: &dyn MemorySource = image;
    let Some(entsize) = read_u32(mem, list_va, endian) else {
        return Vec::new();
    };
    let Some(count) = read_u32(mem, list_va + 4, endian) else {
        return Vec::new();
    };
    let count = u64::from(count).min(4096); // a sane ceiling against a corrupt header
    let relative = entsize & 0x8000_0000 != 0;
    let mut names = Vec::new();

    for i in 0..count {
        if relative {
            // Relative method_t: three int32 offsets from the field's own address; the first
            // points to a selref, which points to the selector string.
            let field_va = list_va + 8 + i * 12;
            let Some(rel) = read_i32(mem, field_va, endian) else {
                break;
            };
            let selref = field_va.wrapping_add_signed(i64::from(rel));
            if let Some(sel_ptr) = image.resolve_pointer(Va::new(selref))
                && let Some(name) = read_cstr(mem, sel_ptr)
            {
                names.push(name);
            }
        } else {
            // Absolute method_t: name, types, imp — three pointers; name is the selector.
            let entry_va = list_va + 8 + i * 3 * PTR;
            if let Some(name_ptr) = image.resolve_pointer(Va::new(entry_va))
                && let Some(name) = read_cstr(mem, name_ptr)
            {
                names.push(name);
            }
        }
    }
    names
}

/// A pointer-width unsigned value.
pub(crate) fn read_uint(
    mem: &dyn MemorySource,
    va: u64,
    ptr_size: u8,
    endian: Endian,
) -> Option<u64> {
    match ptr_size {
        4 => read_u32(mem, va, endian).map(u64::from),
        _ => read_u64(mem, va, endian),
    }
}

// --- low-level reads ------------------------------------------------------------------

pub(crate) fn section_named<'a>(sections: &'a [Section], suffix: &str) -> Option<&'a Section> {
    sections.iter().find(|s| s.name.ends_with(suffix))
}

fn read_u16(mem: &dyn MemorySource, va: u64, endian: Endian) -> Option<u16> {
    let b = mem.read_slice(Va::new(va), 2).ok()?;
    let a: [u8; 2] = b.get(..2)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(a),
        Endian::Big => u16::from_be_bytes(a),
    })
}

pub(crate) fn read_u32(mem: &dyn MemorySource, va: u64, endian: Endian) -> Option<u32> {
    let b = mem.read_slice(Va::new(va), 4).ok()?;
    let a: [u8; 4] = b.get(..4)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(a),
        Endian::Big => u32::from_be_bytes(a),
    })
}

fn read_i32(mem: &dyn MemorySource, va: u64, endian: Endian) -> Option<i32> {
    read_u32(mem, va, endian).map(u32::cast_signed)
}

pub(crate) fn read_u64(mem: &dyn MemorySource, va: u64, endian: Endian) -> Option<u64> {
    let b = mem.read_slice(Va::new(va), 8).ok()?;
    let a: [u8; 8] = b.get(..8)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u64::from_le_bytes(a),
        Endian::Big => u64::from_be_bytes(a),
    })
}

pub(crate) fn read_ptr(
    mem: &dyn MemorySource,
    va: u64,
    ptr_size: usize,
    endian: Endian,
) -> Option<u64> {
    match ptr_size {
        4 => read_u32(mem, va, endian).map(u64::from),
        _ => read_u64(mem, va, endian),
    }
}

/// A NUL-terminated C string at `va`, bounded so a missing terminator cannot run away.
pub(crate) fn read_cstr(mem: &dyn MemorySource, va: u64) -> Option<String> {
    if va == 0 {
        return None;
    }
    let bytes = mem.read_slice(Va::new(va), 256).ok()?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = std::str::from_utf8(bytes.get(..end)?).ok()?;
    Some(s.to_string())
}

/// Every C string packed into a string-pool section (`__objc_methname` and its kin).
fn read_cstring_pool(mem: &dyn MemorySource, section: &Section) -> Vec<String> {
    let len = usize::try_from(section.size).unwrap_or(0).min(4 << 20);
    let Ok(bytes) = mem.read_slice(section.va, len) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation
    )]
    use super::*;

    #[test]
    fn swift_symbols_give_up_module_and_type() {
        assert_eq!(
            swift_nominal_type("_$s8KeygenMe11AppDelegateC11statusLabelSo11NSTextFieldCSgvg"),
            Some("KeygenMe.AppDelegate".to_string())
        );
        assert_eq!(
            swift_nominal_type("_$s10Foundation12CharacterSetV8invertedACvg"),
            Some("Foundation.CharacterSet".to_string())
        );
        assert_eq!(swift_nominal_type("_main"), None);
        assert_eq!(swift_nominal_type("_$s"), None);
    }

    #[test]
    fn objc_swift_class_names_are_rendered_dotted() {
        assert_eq!(
            clean_objc_name("_TtC8KeygenMe11AppDelegate"),
            "KeygenMe.AppDelegate"
        );
        // A plain ObjC class name is left as-is.
        assert_eq!(clean_objc_name("NSObject"), "NSObject");
    }

    #[test]
    fn swift_field_types_render_readably() {
        // The forms that actually appear in `__swift5_fieldmd` on a Cocoa app.
        assert_eq!(swift_type_name("So8NSWindowCSg"), "NSWindow?");
        assert_eq!(swift_type_name("So11NSTextFieldCSg"), "NSTextField?");
        assert_eq!(swift_type_name("Si"), "Int");
        assert_eq!(swift_type_name("SSSg"), "String?");
        assert_eq!(swift_type_name("Sb"), "Bool");
        assert_eq!(
            swift_type_name("8KeygenMe11AppDelegateC"),
            "KeygenMe.AppDelegate"
        );
        // An unresolved symbolic reference is named as such, never printed as raw bytes.
        assert_eq!(swift_type_name("<symbolic>"), "<symbolic>");
    }

    #[test]
    fn mangled_identifier_runs_are_found_anywhere_in_the_string() {
        assert_eq!(mangled_idents("So8NSWindowC"), vec!["NSWindow"]);
        assert_eq!(
            mangled_idents("8KeygenMe11AppDelegateC"),
            vec!["KeygenMe", "AppDelegate"]
        );
        assert!(mangled_idents("Si").is_empty());
        // A length that runs past the end ends the scan rather than panicking.
        assert!(mangled_idents("99short").is_empty());
    }

    #[test]
    fn legacy_rust_symbols_are_recognised() {
        assert!(is_legacy_rust(
            "_ZN4core3fmt9Formatter3pad17h1a2b3c4d5e6f7890E"
        ));
        assert!(!is_legacy_rust("_ZN4core3fmt9Formatter3padE"));
        assert!(!is_legacy_rust("_main"));
    }

    /// A flat block of bytes at a base address, so the readers can be exercised without a
    /// real binary.
    pub(crate) struct Fake {
        base: u64,
        data: Vec<u8>,
        regions: Vec<redbg_model::Region>,
    }

    impl Fake {
        pub(crate) fn new(base: u64, data: Vec<u8>) -> Self {
            let regions = vec![redbg_model::Region {
                range: redbg_model::AddrRange {
                    start: Va::new(base),
                    len: data.len() as u64,
                },
                perms: redbg_model::Perms {
                    read: true,
                    write: false,
                    execute: false,
                },
                name: "fake".into(),
                has_bytes: true,
            }];
            Self {
                base,
                data,
                regions,
            }
        }
    }

    impl MemorySource for Fake {
        fn regions(&self) -> &[redbg_model::Region] {
            &self.regions
        }
        fn read(&self, va: Va, buf: &mut [u8]) -> redbg_model::Result<usize> {
            let slice = self.read_slice(va, buf.len())?;
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            Ok(n)
        }
        fn read_slice(
            &self,
            va: Va,
            len: usize,
        ) -> redbg_model::Result<std::borrow::Cow<'_, [u8]>> {
            let off = usize::try_from(va.raw().saturating_sub(self.base)).unwrap_or(usize::MAX);
            let end = off.saturating_add(len).min(self.data.len());
            Ok(std::borrow::Cow::Borrowed(
                self.data.get(off..end).unwrap_or_default(),
            ))
        }
    }
}
