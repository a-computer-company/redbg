//! The analysis manifest: a reproducible record of what produced a result.
//!
//! Reverse-engineering research has a reproducibility problem — "I got this pseudocode" is
//! not a claim anyone else can check without knowing which binary, which decompiler, and
//! which version of each. The manifest is that provenance in one document: the binary's
//! content hash, redbg's version, the analysis parameters that change the output, and the
//! external tools and versions in play. Two people whose manifests match will see the same
//! analysis; two whose manifests differ know exactly where to look.
//!
//! It is a *description*, not a cache: assembling it reads state redbg already has and holds
//! nothing back to disk. The caches keyed by tool version (§7) are what make the result it
//! describes deterministic; this says which of those keys were in force.

use serde::Serialize;

use crate::document::{Document, hash_scheme};

/// The whole manifest. `schema` is versioned independently of `redbg.v1` because it may grow
/// fields as new analyses learn to stamp themselves, and a reader keys on it.
#[derive(Clone, Debug, Serialize)]
pub struct Manifest {
    pub schema: &'static str,
    pub redbg_version: &'static str,
    pub generated_utc: String,
    pub binary: BinaryFacts,
    pub analysis: AnalysisFacts,
    pub decompiler: DecompilerFact,
    pub tools: Vec<ToolFact>,
}

/// The binary's identity, spelled out enough to be re-derived by hand.
#[derive(Clone, Debug, Serialize)]
pub struct BinaryFacts {
    pub path: String,
    pub size: u64,
    pub hash: String,
    /// How `hash` was computed. A head/tail hash of a huge file and a full hash are
    /// different strings; a reader has to know which they hold.
    pub hash_scheme: &'static str,
    pub format: String,
    pub arch: String,
    pub bits: u8,
    pub entry: Option<String>,
}

/// What redbg's own analysis found, and the settings that steer it.
///
/// The parameters are here, not only the counts, because the same binary analysed with a
/// different `min_string_len` yields a different string table — a difference that would
/// otherwise look like a bug when two manifests disagree.
#[derive(Clone, Debug, Serialize)]
pub struct AnalysisFacts {
    pub functions: usize,
    pub strings: usize,
    pub sections: usize,
    pub symbols: usize,
    pub min_string_len: u32,
    pub entropy_window: u32,
}

/// The decompiler in force, and what it has produced for this binary.
///
/// `configured` is the raw setting (which may be empty, meaning the setup wizard has not
/// run); `resolved` is the provider it names, absent when nothing is chosen or the name is
/// not one redbg drives. Law 9 lives here too: the manifest reports the tool that *was*
/// selected, never one substituted for it.
#[derive(Clone, Debug, Serialize)]
pub struct DecompilerFact {
    pub configured: String,
    pub resolved: Option<String>,
    pub version: Option<String>,
    /// Functions already decompiled and cached under this provider and version.
    pub cached_functions: usize,
    /// Why no provider resolved, if none did.
    pub error: Option<String>,
}

/// One external tool redbg can drive, and whether it is present.
#[derive(Clone, Debug, Serialize)]
pub struct ToolFact {
    pub name: String,
    pub available: bool,
    pub version: Option<String>,
}

impl Manifest {
    /// Assemble the manifest for a loaded document under a given configuration.
    #[must_use]
    pub fn of(doc: &Document, config: &redbg_session::Config) -> Self {
        let img = doc.image();
        let binary = BinaryFacts {
            path: img.path().display().to_string(),
            size: img.file_len(),
            hash: doc.identity(),
            hash_scheme: hash_scheme(usize::try_from(img.file_len()).unwrap_or(usize::MAX)),
            format: img.format.as_str().to_string(),
            arch: img.arch.as_str().to_string(),
            bits: img.bits,
            entry: img.entry.map(|v| format!("{:#x}", v.raw())),
        };

        let analysis = AnalysisFacts {
            functions: doc.functions().len(),
            strings: doc.strings().len(),
            sections: doc.sections().len(),
            symbols: doc.symbols().len(),
            min_string_len: config.analysis.min_string_len,
            entropy_window: config.analysis.entropy_window,
        };

        let decompiler = decompiler_fact(doc, &config.external.decompiler);

        let tools = crate::survey_tools()
            .into_iter()
            .map(|t| ToolFact {
                name: t.name,
                available: t.available,
                version: (!t.version.is_empty()).then_some(t.version),
            })
            .collect();

        Self {
            schema: "redbg.manifest.v1",
            redbg_version: env!("CARGO_PKG_VERSION"),
            generated_utc: redbg_session::stamp::now_utc(),
            binary,
            analysis,
            decompiler,
            tools,
        }
    }
}

fn decompiler_fact(doc: &Document, configured: &str) -> DecompilerFact {
    match crate::resolve_decompiler(configured) {
        Ok(name) => {
            let version = crate::provider_version(name);
            let cached_functions = doc.cached_pseudocode(name, &version).len();
            DecompilerFact {
                configured: configured.to_string(),
                resolved: Some(name.to_string()),
                version: Some(version),
                cached_functions,
                error: None,
            }
        }
        Err(e) => DecompilerFact {
            configured: configured.to_string(),
            resolved: None,
            version: None,
            cached_functions: 0,
            error: Some(e.message().to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn fixture() -> Option<std::path::PathBuf> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/macho-x86_64");
        p.exists().then_some(p)
    }

    #[test]
    fn a_manifest_pins_the_binary_identity_and_the_settings() {
        let Some(path) = fixture() else { return };
        let doc = Document::open(&path, &redbg_engine_load_opts()).unwrap();
        let config = redbg_session::Config::default();
        let m = Manifest::of(&doc, &config);

        assert_eq!(m.schema, "redbg.manifest.v1");
        assert_eq!(m.binary.hash.len(), 64, "blake3 hex is 64 chars");
        assert_eq!(m.binary.hash_scheme, "blake3-full");
        assert_eq!(m.analysis.min_string_len, config.analysis.min_string_len);
        // Serialises without error, which is the whole contract for a document meant to be
        // handed to another tool.
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains("redbg.manifest.v1"));
    }

    #[test]
    fn the_same_binary_hashes_the_same_way_twice() {
        let Some(path) = fixture() else { return };
        let a = Document::open(&path, &redbg_engine_load_opts()).unwrap();
        let b = Document::open(&path, &redbg_engine_load_opts()).unwrap();
        assert_eq!(a.identity(), b.identity(), "identity must be deterministic");
    }

    #[test]
    fn an_unconfigured_decompiler_is_reported_as_such_not_guessed() {
        let Some(path) = fixture() else { return };
        let doc = Document::open(&path, &redbg_engine_load_opts()).unwrap();
        let config = redbg_session::Config::default(); // decompiler unset
        let m = Manifest::of(&doc, &config);
        assert!(m.decompiler.resolved.is_none());
        assert!(
            m.decompiler.error.is_some(),
            "it says why, rather than naming a tool"
        );
    }

    #[test]
    fn runtime_metadata_reads_without_panicking_on_a_real_binary() {
        let Some(path) = fixture() else { return };
        let doc = Document::open(&path, &redbg_engine_load_opts()).unwrap();
        let report = doc.runtime();
        // Every binary resolves to at least one language claim, even if only "c".
        assert!(!report.languages.is_empty());
    }

    #[test]
    fn a_defined_type_applies_and_overlays() {
        let Some(path) = fixture() else { return };
        let mut doc = Document::open(&path, &redbg_engine_load_opts()).unwrap();
        let def = crate::types::parse_def(
            "struct Hdr { u32 magic; u32 flags; ptr data; }",
            doc.types(),
        )
        .unwrap();
        doc.define_type(def).unwrap();
        assert!(doc.types().get("Hdr").is_some());

        let entry = doc.start_address().unwrap();
        doc.apply_type(entry, "Hdr").unwrap();
        let layout = doc.layout_at(entry, "Hdr").unwrap();
        assert_eq!(layout.len(), 3);
        // magic@0, flags@4, data@8 (pointer aligned) — the C layout laid over the entry.
        assert_eq!(layout[0].0.offset, 0);
        assert_eq!(layout[1].0.offset, 4);
        assert_eq!(layout[2].0.offset, 8);
        // The entry is mapped, so the first field reads a real value.
        assert!(layout[0].1.is_some());

        // Applying a prototype as a value type is refused (Law: a setting must mean what it
        // says, and a prototype is not a value).
        let proto = crate::types::parse_def("fn f(u32 x) -> void;", doc.types()).unwrap();
        doc.define_type(proto).unwrap();
        assert!(doc.apply_type(entry, "f").is_err());
    }

    #[test]
    fn tracing_a_struct_through_a_register_names_the_fields_it_touches() {
        let Some(path) = fixture() else { return };
        let mut doc = Document::open(&path, &redbg_engine_load_opts()).unwrap();
        let def = crate::types::parse_def(
            "struct Entry { u8 pad[96]; ptr key; char name[16]; }",
            doc.types(),
        )
        .unwrap();
        doc.define_type(def).unwrap();

        let entry = doc.start_address().unwrap();
        // Whatever the fixture's entry does, the contract holds: every reported access names
        // a real offset, and tracing stops rather than running past a write to the register.
        let accesses = doc.trace_type(entry, "rdi", "Entry", 60).unwrap();
        for a in &accesses {
            assert!(a.offset >= 0, "a negative offset is outside the struct");
            if let Some(ty) = &a.ty {
                assert!(!ty.is_empty());
            }
        }

        // A type that is not a struct cannot be traced, and says so.
        let proto = crate::types::parse_def("fn f(u32 x) -> void;", doc.types()).unwrap();
        doc.define_type(proto).unwrap();
        assert!(doc.trace_type(entry, "rdi", "f", 10).is_err());
    }

    fn redbg_engine_load_opts() -> redbg_binfmt::LoadOptions {
        redbg_binfmt::LoadOptions {
            arch: None,
            raw: None,
        }
    }
}
