//! Rust binaries: panic locations, the crate inventory they imply, and trait vtables.
//!
//! Rust embeds no manifest — there is no equivalent of Go's build-info blob — so a stripped
//! Rust binary looks like a C binary with strange symbol names. What it does carry is a
//! `core::panic::Location` for every panic, unwrap and index check the compiler could not
//! prove away: a static `{&str, line, column}` naming the source file. Those records survive
//! stripping because the panic handler reads them at runtime, and they are worth a great
//! deal — they give source paths and line numbers across the whole binary, and the paths
//! name every dependency crate and its exact version.

use redbg_binfmt::LoadedImage;
use redbg_model::{MemorySource, SectionKind, Va};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Caps, so a binary full of coincidental byte patterns cannot exhaust memory (Law 7).
const MAX_PANICS: usize = 200_000;
const MAX_VTABLES: usize = 50_000;
/// Longer than any real source path the compiler records.
const MAX_PATH: u64 = 512;

/// One `core::panic::Location`: where the compiler says a panic would come from.
#[derive(Clone, Debug, Serialize)]
pub struct PanicSite {
    /// The `Location` record itself, which is what code takes the address of.
    #[serde(serialize_with = "hex")]
    pub va: Va,
    pub file: String,
    pub line: u32,
    pub column: u32,
    /// The function that reaches this location, once a reference graph has been consulted.
    /// Left unset by [`analyze`], which has no graph of its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
}

/// A dependency, as its source paths name it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RustCrate {
    pub name: String,
    pub version: String,
    /// Where it came from: crates.io, a git checkout, or the toolchain itself.
    pub origin: &'static str,
}

/// A trait object's vtable: the layout Rust emits for `dyn Trait`.
#[derive(Clone, Debug, Serialize)]
pub struct RustVtable {
    #[serde(serialize_with = "hex")]
    pub va: Va,
    pub size: u64,
    pub align: u64,
    pub methods: usize,
    #[serde(serialize_with = "hex_opt")]
    pub drop_in_place: Option<Va>,
}

/// Everything the Rust pass found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RustReport {
    /// The compiler that built this, when it says so: a `rustc version` string, or the
    /// commit hash the standard library's own source paths are stamped with.
    pub toolchain: Option<String>,
    pub crates: Vec<RustCrate>,
    pub panics: Vec<PanicSite>,
    pub vtables: Vec<RustVtable>,
}

// Taken by reference because that is the signature serde's `serialize_with` calls with.
#[allow(clippy::trivially_copy_pass_by_ref, clippy::ref_option)]
fn hex<S: serde::Serializer>(va: &Va, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{:#x}", va.raw()))
}

#[allow(clippy::ref_option)]
fn hex_opt<S: serde::Serializer>(va: &Option<Va>, s: S) -> Result<S::Ok, S::Error> {
    match va {
        Some(va) => s.serialize_str(&format!("{:#x}", va.raw())),
        None => s.serialize_none(),
    }
}

/// Read what a Rust binary says about itself.
#[must_use]
pub fn analyze(image: &LoadedImage) -> RustReport {
    let panics = panic_sites(image);
    let mut report = RustReport {
        toolchain: toolchain(image, &panics),
        crates: inventory(&panics),
        vtables: vtables(image),
        panics,
    };
    report.panics.sort_by_key(|p| p.va.raw());
    report
}

// --- panic locations ----------------------------------------------------------------------

/// Scan the read-only data for `Location` records.
///
/// The shape is `{ file: &str, line: u32, column: u32 }`, and a `&str` is a pointer and a
/// length — so the record is self-checking: the pointer has to land on text of exactly the
/// declared length that reads as a source path. Very little else in a binary does that.
fn panic_sites(image: &LoadedImage) -> Vec<PanicSite> {
    let ptr_size = u64::from(image.bits / 8);
    let mut out = Vec::new();
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    for section in &image.sections {
        if !section.is_materialised() || section.kind == SectionKind::Code {
            continue;
        }
        let limit = section.size.min(16 << 20);
        let mut off = 0;
        while off + 2 * ptr_size + 8 <= limit && out.len() < MAX_PANICS {
            let at = section.va.raw() + off;
            off += ptr_size;
            let Some(site) = read_location(image, at, ptr_size) else {
                continue;
            };
            if seen.insert(at) {
                out.push(site);
            }
        }
    }
    out
}

fn read_location(image: &LoadedImage, at: u64, ptr_size: u64) -> Option<PanicSite> {
    let endian = image.endian;
    let file_ptr = image.resolve_pointer(Va::new(at))?;
    let file_len = crate::runtime::read_ptr(
        image,
        at + ptr_size,
        usize::try_from(ptr_size).ok()?,
        endian,
    )?;
    if file_ptr == 0 || !(4..=MAX_PATH).contains(&file_len) {
        return None;
    }
    let line = crate::runtime::read_u32(image, at + 2 * ptr_size, endian)?;
    let column = crate::runtime::read_u32(image, at + 2 * ptr_size + 4, endian)?;
    // A column of zero is not something the compiler emits, and both are bounded by what a
    // real source file can hold.
    if !(1..=1_000_000).contains(&line) || !(1..=10_000).contains(&column) {
        return None;
    }
    let bytes = image
        .read_slice(Va::new(file_ptr), usize::try_from(file_len).ok()?)
        .ok()?;
    let file = std::str::from_utf8(&bytes).ok()?;
    is_source_path(file).then(|| PanicSite {
        va: Va::new(at),
        file: file.to_string(),
        line,
        column,
        function: None,
    })
}

/// Is this the sort of path `file!()` produces? The `.rs` suffix does most of the work; the
/// rest rejects text that merely happens to end in those two letters.
fn is_source_path(text: &str) -> bool {
    std::path::Path::new(text)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
        && text.len() > 3
        && !text.starts_with(' ')
        && text
            .chars()
            .all(|c| !c.is_ascii_control() && c.is_ascii() && c != '"')
}

// --- what the paths imply -------------------------------------------------------------------

/// The dependencies a binary's source paths name.
///
/// Cargo lays vendored sources out as `registry/src/<index>/<crate>-<version>/…`, and the
/// standard library as `/rustc/<commit>/library/<crate>/…`, so the build's dependency list
/// falls straight out of the panic table — an inventory of a stripped binary, with versions.
fn inventory(panics: &[PanicSite]) -> Vec<RustCrate> {
    let mut found: BTreeSet<RustCrate> = BTreeSet::new();
    for site in panics {
        if let Some(krate) = crate_of(&site.file) {
            found.insert(krate);
        }
    }
    found.into_iter().collect()
}

fn crate_of(path: &str) -> Option<RustCrate> {
    if let Some(rest) = after(path, "/registry/src/") {
        // Skip the registry index directory; the crate directory is the next one along.
        let (_, rest) = rest.split_once('/')?;
        let (dir, _) = rest.split_once('/')?;
        let (name, version) = split_version(dir)?;
        return Some(RustCrate {
            name,
            version,
            origin: "crates.io",
        });
    }
    if let Some(rest) = after(path, "/git/checkouts/") {
        let (dir, _) = rest.split_once('/')?;
        let (name, _) = dir.rsplit_once('-')?;
        return Some(RustCrate {
            name: name.to_string(),
            version: "git".to_string(),
            origin: "git",
        });
    }
    if let Some(rest) = after(path, "/library/") {
        let (name, _) = rest.split_once('/')?;
        return Some(RustCrate {
            name: name.to_string(),
            version: String::new(),
            origin: "toolchain",
        });
    }
    None
}

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.find(marker).map(|i| &text[i + marker.len()..])
}

/// `serde_json-1.0.140` into its two halves. The separator is the last `-` before something
/// that starts with a digit, because crate names contain hyphens too.
fn split_version(dir: &str) -> Option<(String, String)> {
    let at = dir
        .match_indices('-')
        .rev()
        .find(|(i, _)| {
            dir.get(i + 1..)
                .is_some_and(|t| t.starts_with(|c: char| c.is_ascii_digit()))
        })
        .map(|(i, _)| i)?;
    Some((dir.get(..at)?.to_string(), dir.get(at + 1..)?.to_string()))
}

/// The compiler that built this.
///
/// ELF records it outright in `.comment`. Everywhere else the standard library's own source
/// paths carry the toolchain commit, which identifies the build just as precisely.
fn toolchain(image: &LoadedImage, panics: &[PanicSite]) -> Option<String> {
    if let Some(version) = comment_version(image) {
        return Some(version);
    }
    let commit = panics.iter().find_map(|p| {
        let rest = after(&p.file, "/rustc/")?;
        let (hash, _) = rest.split_once('/')?;
        (hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hash.to_string())
    })?;
    Some(format!("rustc commit {commit}"))
}

fn comment_version(image: &LoadedImage) -> Option<String> {
    const MARKER: &[u8] = b"rustc version ";
    for section in &image.sections {
        if !section.is_materialised() {
            continue;
        }
        let len = usize::try_from(section.size).unwrap_or(0).min(1 << 20);
        let Ok(bytes) = image.read_slice(section.va, len) else {
            continue;
        };
        let Some(at) = bytes.windows(MARKER.len()).position(|w| w == MARKER) else {
            continue;
        };
        let tail = bytes.get(at..)?;
        let end = tail
            .iter()
            .position(|b| *b == 0 || *b == b'\n')
            .unwrap_or(tail.len())
            .min(128);
        return std::str::from_utf8(tail.get(..end)?)
            .ok()
            .map(str::to_string);
    }
    None
}

// --- trait vtables ---------------------------------------------------------------------------

/// Vtables for `dyn Trait`, found by their fixed header.
///
/// Rust lays every vtable out as `{ drop_in_place, size, align, methods… }`. Nothing here is
/// a name, so these are reported as candidates: the header is distinctive — an alignment is
/// a small power of two and a size is a multiple of it — but only the run of code pointers
/// after it makes a match convincing, so at least two are required.
fn vtables(image: &LoadedImage) -> Vec<RustVtable> {
    let ptr_size = u64::from(image.bits / 8);
    let mut out = Vec::new();
    for section in &image.sections {
        if !section.is_materialised() || section.kind == SectionKind::Code {
            continue;
        }
        let limit = section.size.min(16 << 20);
        let mut off = 0;
        while off + 5 * ptr_size <= limit && out.len() < MAX_VTABLES {
            let at = section.va.raw() + off;
            off += ptr_size;
            if let Some(found) = read_vtable(image, at, ptr_size) {
                out.push(found);
            }
        }
    }
    out
}

fn read_vtable(image: &LoadedImage, at: u64, ptr_size: u64) -> Option<RustVtable> {
    let drop_fn = image.resolve_pointer(Va::new(at))?;
    let size = read_word(image, at + ptr_size, ptr_size)?;
    let align = read_word(image, at + 2 * ptr_size, ptr_size)?;
    if !align.is_power_of_two() || align > 4096 || size > (1 << 32) {
        return None;
    }
    if !size.is_multiple_of(align) {
        return None;
    }
    if drop_fn != 0 && !image.is_executable(Va::new(drop_fn)) {
        return None;
    }
    let methods = (0u64..256)
        .map_while(|i| image.resolve_pointer(Va::new(at + 3 * ptr_size + i * ptr_size)))
        .take_while(|va| image.is_executable(Va::new(*va)))
        .count();
    (methods >= 2).then(|| RustVtable {
        va: Va::new(at),
        size,
        align,
        methods,
        drop_in_place: (drop_fn != 0).then(|| Va::new(drop_fn)),
    })
}

fn read_word(image: &LoadedImage, at: u64, ptr_size: u64) -> Option<u64> {
    crate::runtime::read_ptr(image, at, usize::try_from(ptr_size).ok()?, image.endian)
}

/// Attach each panic site to the function that reaches it.
///
/// Takes the references rather than computing them: the reference graph lives a layer up,
/// and a `Location` is reached by taking its address, which is exactly the edge kind descent
/// already records.
pub fn attribute(panics: &mut [PanicSite], owner: impl Fn(Va) -> Option<String>) {
    let mut cache: BTreeMap<u64, Option<String>> = BTreeMap::new();
    for site in panics {
        site.function = cache
            .entry(site.va.raw())
            .or_insert_with(|| owner(site.va))
            .clone();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn registry_paths_name_the_crate_and_version() {
        let krate = crate_of(
            "/Users/x/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde_json-1.0.140/src/lib.rs",
        )
        .unwrap();
        assert_eq!(krate.name, "serde_json");
        assert_eq!(krate.version, "1.0.140");
        assert_eq!(krate.origin, "crates.io");
    }

    #[test]
    fn hyphenated_crate_names_split_at_the_version() {
        let krate = crate_of(
            "/home/u/.cargo/registry/src/index.crates.io-1234/cpp-demangle-0.4.4/src/lib.rs",
        )
        .unwrap();
        assert_eq!(krate.name, "cpp-demangle");
        assert_eq!(krate.version, "0.4.4");
    }

    #[test]
    fn standard_library_paths_are_recognised_as_the_toolchain() {
        let krate =
            crate_of("/rustc/07dca489ac2d933c78d3c5158e3f43beefeb02ce/library/core/src/option.rs")
                .unwrap();
        assert_eq!(krate.name, "core");
        assert_eq!(krate.origin, "toolchain");
    }

    #[test]
    fn a_relative_path_names_no_crate() {
        assert!(crate_of("src/main.rs").is_none());
    }

    #[test]
    fn only_source_paths_count_as_panic_locations() {
        assert!(is_source_path("src/main.rs"));
        assert!(!is_source_path(".rs"));
        assert!(!is_source_path("a binary\u{1}blob.rs"));
        assert!(!is_source_path("plain text"));
    }
}
