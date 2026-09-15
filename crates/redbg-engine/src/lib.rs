//! The engine: workspace, job scheduler, event bus, and the command registry.
//!
//! The single API both frontends use. A third frontend must be writable against this crate
//! without reimplementing anything (PLAN.md §3 Law 1).

pub mod carvejob;
pub mod decomp;
pub mod diff;
pub mod document;
pub mod execute;
pub mod manifest;
pub mod registry;
pub mod search;
pub mod snapshot;
pub mod typeflow;
pub mod workspace;

pub use carvejob::{CarveState, Carving};
pub use decomp::{
    DECOMPILERS, DecompState, Decompilations, DecompilerStatus, Polled, decompiler_survey,
    provider_by_name, provider_for, resolve_decompiler, rewrite_names,
};
pub use diff::{BinaryFingerprint, DiffReport, diff, fingerprint};
pub use document::{Direction, Document, Reference};
pub use execute::{Args, execute};
pub use manifest::Manifest;
pub use redbg_analysis::runtime::{RuntimeReport, RustReport, SwiftInfo};
pub use redbg_analysis::{EntropyMap, Function, Monitor, Tier, TierState};
pub use redbg_binfmt::{LoadOptions, LoadedImage, RawOptions};
pub use redbg_extern::{Assembler, Decompilation, Finding, parse_hex};
pub use redbg_index::{Xref, XrefCounts};
pub use redbg_model::types::{self, FieldInstance, Prototype, Type, TypeDef, TypeStore};
pub use redbg_session::{Config, External, SessionId, SessionPaths, Store, isolate_for_tests};
pub use registry::{ArgKind, ArgSpec, Category, CommandSpec};
pub use search::{Hit, Matcher, Query, Scope, SearchResults};
pub use typeflow::FieldAccess;
pub use workspace::{Origin, Workspace};

/// One external tool and whether redbg found it.
///
/// The engine owns this rather than the frontend, so `redbg doctor` and the settings
/// dialog's dependencies tab are the same survey and cannot disagree (Law 1).
#[derive(Clone, Debug)]
pub struct ToolStatus {
    pub name: String,
    pub available: bool,
    pub version: String,
    pub path: String,
    /// What to do about it when it is missing.
    pub hint: String,
}

/// Survey the external tools redbg can drive.
pub fn survey_tools() -> Vec<ToolStatus> {
    redbg_extern::survey()
        .into_iter()
        .map(|s| ToolStatus {
            name: s.tool.name().to_string(),
            available: s.is_available(),
            version: s.version.clone().unwrap_or_default(),
            path: s
                .path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            hint: s.tool.install_hint().to_string(),
        })
        .collect()
}

/// The version string a provider reports, for cache keys.
///
/// A tool upgrade must invalidate what the old one produced, so the version is part of the
/// key rather than something checked separately and forgotten.
pub fn provider_version(name: &str) -> String {
    match name {
        "ghidra" => redbg_extern::find_ghidra().map_or_else(|| "unknown".into(), |(_, v)| v),
        "ida" => redbg_extern::find_ida().map_or_else(|| "unknown".into(), |(_, v)| v),
        other => redbg_extern::survey()
            .into_iter()
            .find(|s| s.tool.name() == other)
            .and_then(|s| s.version)
            .unwrap_or_else(|| "unknown".into()),
    }
}
