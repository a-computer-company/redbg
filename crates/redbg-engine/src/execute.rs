//! Running a registered command against a document.
//!
//! The registry says what commands exist; this runs them. One entry point keyed by the same
//! id, taking the arguments the spec declares, returning structured data — which is what lets
//! the TUI's command palette offer every command without a bespoke keybinding for each, and
//! what a future CLI unification would call into.
//!
//! The result is data, not formatted text, for the same reason the JSON output exists: a
//! surface should decide how to present it. The palette pretty-prints it; a richer pane could
//! render it as a table; the CLI keeps its own human formatting.
//!
//! Not every command lives here. Those that act on the environment rather than a binary
//! (`doctor`, `config`, `session`, `setup`) or that need a second binary (`diff`) have
//! no meaning against one open document, and say so rather than half-working.

use std::collections::BTreeMap;

use redbg_model::{ErrorCode, RedbgError, Result, Va};
use serde_json::{Value, json};

use crate::document::Document;

/// Arguments collected for a command, keyed by the names its [`crate::registry::ArgSpec`]s
/// declare.
pub type Args = BTreeMap<String, String>;

/// Run a registered command against `doc`.
///
/// # Errors
/// When the command is unknown, is not one that runs against a document, or a required
/// argument is missing or does not resolve.
/// The arguments a command was given, with the lookups every part of the executor needs.
struct Ask<'a> {
    id: &'a str,
    args: &'a Args,
}

impl Ask<'_> {
    fn text(&self, key: &str) -> Result<String> {
        self.args.get(key).cloned().ok_or_else(|| {
            RedbgError::new(
                ErrorCode::InvalidArgument,
                format!("{} needs an argument: {key}", self.id),
            )
        })
    }

    fn address(&self, doc: &Document, key: &str) -> Result<Va> {
        let raw = self.args.get(key).ok_or_else(|| {
            RedbgError::new(
                ErrorCode::InvalidArgument,
                format!("{} needs an address: {key}", self.id),
            )
        })?;
        doc.resolve(raw)
    }

    fn number(&self, key: &str, fallback: usize) -> usize {
        self.args
            .get(key)
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(fallback)
    }

    fn get(&self, key: &str) -> Option<&String> {
        self.args.get(key)
    }

    /// A case-insensitive `filter` predicate, which several listings share.
    fn matcher(&self) -> impl Fn(&str) -> bool + use<'_> {
        let needle = self.args.get("filter").map(|f| f.to_lowercase());
        move |name: &str| {
            needle
                .as_ref()
                .is_none_or(|f| name.to_lowercase().contains(f))
        }
    }
}

/// Run a registered command against `doc`.
///
/// # Errors
/// When the command is unknown, is not one that runs against a document, or a required
/// argument is missing or does not resolve.
pub fn execute(doc: &mut Document, id: &str, args: &Args) -> Result<Value> {
    let ask = Ask { id, args };
    match id {
        "info" | "functions" | "strings" | "symbols" | "bytes" | "disasm" | "xrefs" => {
            execute_read(doc, id, &ask)
        }
        "decompile" | "runtime" | "manifest" => execute_analysis(doc, id, &ask),
        id if id.starts_with("type_") => execute_type(doc, id, &ask),
        "bookmark_set" | "comment_set" | "name_set" | "bookmark_rm" | "comment_rm" | "name_rm"
        | "bookmark_list" | "comment_list" | "name_list" => execute_mark(doc, id, &ask),
        // Commands that are about the environment, or need a second binary, are not
        // meaningful against one open document.
        "doctor" | "config_print" | "config_path" | "session_ls" | "session_path" | "setup"
        | "commands" | "diff" | "carve" | "extract" | "search" => Err(RedbgError::new(
            ErrorCode::Unsupported,
            format!("{id} does not run against a single open document here"),
        )
        .with_hint("run it from a shell: `redbg <command>`")),
        other => Err(RedbgError::new(
            ErrorCode::Unsupported,
            format!("no command named {other:?}"),
        )),
    }
}

/// Reading the binary: format, code, data, symbols.
fn execute_read(doc: &mut Document, id: &str, ask: &Ask<'_>) -> Result<Value> {
    let matches = ask.matcher();
    match id {
        "info" => Ok(json!({
            "path": doc.image().path().display().to_string(),
            "format": doc.image().format.as_str(),
            "arch": doc.arch().as_str(),
            "bits": doc.image().bits,
            "entry": doc.image().entry.map(|v| format!("{v}")),
            "sections": doc.sections().len(),
            "symbols": doc.symbols().len(),
            "functions": doc.functions().len(),
        })),

        "functions" => Ok(json!({
            "functions": doc
                .functions()
                .iter()
                .filter(|f| matches(&f.name))
                .map(|f| json!({
                    "va": format!("{:#x}", f.va.raw()),
                    "name": f.name,
                    "size": f.size,
                    "calls_out": f.calls_out,
                }))
                .collect::<Vec<_>>(),
        })),

        "strings" => {
            let min = ask.number("min", 4);
            Ok(json!({
                "strings": doc
                    .strings()
                    .iter()
                    .filter(|(_, text)| text.chars().count() >= min && matches(text))
                    .map(|(rec, text)| json!({
                        "va": format!("{:#x}", rec.va.raw()),
                        "text": text,
                    }))
                    .collect::<Vec<_>>(),
            }))
        }

        "symbols" => Ok(json!({
            "symbols": doc
                .symbols()
                .iter()
                .filter(|s| matches(&s.name))
                .map(|s| json!({
                    "va": format!("{:#x}", s.va.raw()),
                    "name": s.name,
                    "import": s.is_import,
                    "export": s.is_export,
                }))
                .collect::<Vec<_>>(),
        })),

        "bytes" => {
            let at = ask.address(doc, "at")?;
            let len = ask.number("len", 64).min(4096);
            let bytes = redbg_model::MemorySource::read_slice(doc.image(), at, len)?;
            Ok(json!({
                "at": format!("{at}"),
                "hex": bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "),
            }))
        }

        "disasm" => {
            let at = match ask.get("at") {
                Some(_) => ask.address(doc, "at")?,
                None => doc.start_address().unwrap_or(Va::ZERO),
            };
            let count = ask.number("count", 20).min(2000);
            Ok(json!({
                "instructions": doc
                    .disassemble(at, count)?
                    .iter()
                    .map(|i| json!({
                        "va": format!("{:#x}", i.va.raw()),
                        "text": format!("{} {}", i.mnemonic, i.operands).trim().to_string(),
                    }))
                    .collect::<Vec<_>>(),
            }))
        }

        "xrefs" => {
            let to = ask.address(doc, "to")?;
            Ok(json!({
                "to": format!("{to}"),
                "from": doc
                    .xrefs()
                    .to(to)
                    .map(|x| format!("{:#x}", x.addr.raw()))
                    .collect::<Vec<_>>(),
            }))
        }

        other => Err(RedbgError::new(
            ErrorCode::Unsupported,
            format!("no command named {other:?}"),
        )),
    }
}

/// The heavier analyses: pseudocode, runtime metadata, the manifest.
fn execute_analysis(doc: &mut Document, id: &str, ask: &Ask<'_>) -> Result<Value> {
    match id {
        "decompile" => {
            let at = ask.address(doc, "func")?;
            let config = redbg_session::Config::load().unwrap_or_default();
            let provider = crate::resolve_decompiler(&config.external.decompiler)?;
            let version = crate::provider_version(provider);
            let mut decomp = crate::Decompilations::default();
            let cached = doc.cached_pseudocode(provider, &version);
            if cached.is_empty() {
                let built = crate::provider_for(provider, &config.external)?;
                if let Some(why) = built.unavailable() {
                    return Err(RedbgError::new(ErrorCode::ExternalUnavailable, why));
                }
                let work = doc.work_dir().join("decompiler");
                let binary = doc.decompiler_input(&work)?;
                let produced = built.decompile_all(&binary, &work)?;
                decomp.adopt(produced, provider);
                let entries = decomp.entries();
                doc.cache_pseudocode(provider, &version, &entries)?;
            } else {
                decomp.load_cached(cached, provider);
            }
            let found = decomp.covering(at.raw()).ok_or_else(|| {
                RedbgError::new(
                    ErrorCode::NotFound,
                    format!("{provider} decompiled nothing covering {at}"),
                )
            })?;
            Ok(json!({
                "provider": provider,
                "version": version,
                "va": format!("{:#x}", found.va),
                "name": found.name,
                "code": crate::rewrite_names(&found.code, &|a| doc.label_at(Va(a))),
            }))
        }

        "runtime" => serde_json::to_value(doc.runtime())
            .map_err(|e| RedbgError::new(ErrorCode::Session, e.to_string())),

        "manifest" => {
            let config = redbg_session::Config::load().unwrap_or_default();
            serde_json::to_value(crate::Manifest::of(doc, &config))
                .map_err(|e| RedbgError::new(ErrorCode::Session, e.to_string()))
        }

        other => Err(RedbgError::new(
            ErrorCode::Unsupported,
            format!("no command named {other:?}"),
        )),
    }
}

/// Annotations: bookmarks, comments, names.
fn execute_mark(doc: &mut Document, id: &str, ask: &Ask<'_>) -> Result<Value> {
    match id {
        "bookmark_set" => Ok(set_mark(
            doc,
            redbg_model::MarkKind::Bookmark,
            ask.address(doc, "at")?,
            &ask.text("text")?,
        )),
        "comment_set" => Ok(set_mark(
            doc,
            redbg_model::MarkKind::Comment,
            ask.address(doc, "at")?,
            &ask.text("text")?,
        )),
        "name_set" => Ok(set_mark(
            doc,
            redbg_model::MarkKind::Name,
            ask.address(doc, "at")?,
            &ask.text("text")?,
        )),
        "bookmark_rm" => Ok(rm_mark(
            doc,
            redbg_model::MarkKind::Bookmark,
            ask.address(doc, "at")?,
        )),
        "comment_rm" => Ok(rm_mark(
            doc,
            redbg_model::MarkKind::Comment,
            ask.address(doc, "at")?,
        )),
        "name_rm" => Ok(rm_mark(
            doc,
            redbg_model::MarkKind::Name,
            ask.address(doc, "at")?,
        )),

        "bookmark_list" | "comment_list" | "name_list" => {
            let kind = match id {
                "bookmark_list" => redbg_model::MarkKind::Bookmark,
                "comment_list" => redbg_model::MarkKind::Comment,
                _ => redbg_model::MarkKind::Name,
            };
            Ok(json!({
                "marks": doc
                    .marks()
                    .all()
                    .iter()
                    .filter(|m| m.kind == kind)
                    .map(|m| json!({"va": format!("{:#x}", m.va.raw()), "text": m.text}))
                    .collect::<Vec<_>>(),
            }))
        }

        other => Err(RedbgError::new(
            ErrorCode::Unsupported,
            format!("no command named {other:?}"),
        )),
    }
}

/// The `type_*` half of the executor, split out so neither function is an unreadable wall.
fn execute_type(doc: &mut Document, id: &str, ask: &Ask<'_>) -> Result<Value> {
    match id {
        "type_list" => Ok(json!({
            "types": doc
                .types()
                .iter()
                .map(|d| json!({"name": d.name(), "size": d.size(doc.types())}))
                .collect::<Vec<_>>(),
            "applied": doc
                .type_bindings()
                .iter()
                .map(|(va, ty)| json!({"va": format!("{:#x}", va.raw()), "type": ty}))
                .collect::<Vec<_>>(),
        })),

        "type_add" => {
            let def = crate::types::parse_def(&ask.text("def")?, doc.types())
                .map_err(|e| RedbgError::new(ErrorCode::InvalidArgument, e))?;
            let name = def.name().to_string();
            doc.define_type(def)?;
            Ok(json!({"defined": name}))
        }

        "type_show" => {
            let name = ask.text("name")?;
            let def = doc.types().get(&name).ok_or_else(|| {
                RedbgError::new(ErrorCode::NotFound, format!("no type named {name:?}"))
            })?;
            serde_json::to_value(def)
                .map_err(|e| RedbgError::new(ErrorCode::Session, e.to_string()))
        }

        "type_rm" => {
            let name = ask.text("name")?;
            Ok(json!({"removed": doc.remove_type(&name)?}))
        }

        "type_apply" => {
            let (name, at) = (ask.text("name")?, ask.address(doc, "at")?);
            doc.apply_type(at, &name)?;
            Ok(json!({"applied": name, "at": format!("{at}")}))
        }

        "type_sig" => {
            let (name, at) = (ask.text("name")?, ask.address(doc, "at")?);
            doc.apply_signature(at, &name)?;
            Ok(json!({"signature": name, "at": format!("{at}")}))
        }

        "type_at" => {
            let at = ask.address(doc, "at")?;
            let name = match ask.get("as") {
                Some(n) => n.clone(),
                None => doc
                    .type_bindings()
                    .into_iter()
                    .find(|(bound, _)| *bound == at)
                    .map(|(_, ty)| ty)
                    .ok_or_else(|| {
                        RedbgError::new(ErrorCode::NotFound, format!("no type applied at {at}"))
                            .with_hint("pass `as`, or apply one first")
                    })?,
            };
            let fields = doc.layout_at(at, &name).ok_or_else(|| {
                RedbgError::new(
                    ErrorCode::InvalidArgument,
                    format!("{name:?} is not a struct that can be overlaid"),
                )
            })?;
            Ok(json!({
                "type": name,
                "fields": fields
                    .iter()
                    .map(|(f, v)| json!({
                        "name": f.name, "type": f.ty,
                        "va": format!("{:#x}", f.va),
                        "value": v.map(|x| format!("{x:#x}")),
                    }))
                    .collect::<Vec<_>>(),
            }))
        }

        "type_trace" => {
            let (name, at) = (ask.text("name")?, ask.address(doc, "at")?);
            let reg = ask.text("reg")?;
            let accesses = doc.trace_type(at, &reg, &name, 200)?;
            serde_json::to_value(json!({"type": name, "register": reg, "accesses": accesses}))
                .map_err(|e| RedbgError::new(ErrorCode::Session, e.to_string()))
        }

        other => Err(RedbgError::new(
            ErrorCode::Unsupported,
            format!("no command named {other:?}"),
        )),
    }
}

fn set_mark(doc: &mut Document, kind: redbg_model::MarkKind, at: Va, text: &str) -> Value {
    doc.set_mark(at, kind, text);
    json!({"set": kind.as_str(), "at": format!("{at}"), "text": text})
}

fn rm_mark(doc: &mut Document, kind: redbg_model::MarkKind, at: Va) -> Value {
    let removed = doc.remove_mark(at, kind);
    json!({"removed": removed, "at": format!("{at}")})
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn open() -> Option<Document> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/macho-x86_64");
        p.exists().then(|| {
            Document::open(
                &p,
                &redbg_binfmt::LoadOptions {
                    arch: None,
                    raw: None,
                },
            )
            .unwrap()
        })
    }

    #[test]
    fn every_document_command_in_the_registry_is_executable() {
        let Some(mut doc) = open() else { return };
        // Any command the registry lists must either run or refuse for a stated reason —
        // never fall through to "no command named", which would mean the registry and the
        // executor had drifted apart.
        for spec in crate::registry::commands() {
            let err = execute(&mut doc, spec.id, &Args::new()).err();
            if let Some(e) = err {
                assert!(
                    !e.message().starts_with("no command named"),
                    "{} is registered but the executor does not know it",
                    spec.id
                );
            }
        }
    }

    #[test]
    fn a_read_command_returns_data() {
        let Some(mut doc) = open() else { return };
        let out = execute(&mut doc, "info", &Args::new()).unwrap();
        assert!(out.get("format").is_some());
        assert!(out.get("functions").is_some());
    }

    #[test]
    fn a_missing_required_argument_is_named() {
        let Some(mut doc) = open() else { return };
        let err = execute(&mut doc, "type_show", &Args::new()).unwrap_err();
        assert!(err.message().contains("name"), "{}", err.message());
    }

    #[test]
    fn annotations_written_through_the_executor_are_visible_to_the_document() {
        let Some(mut doc) = open() else { return };
        let entry = doc.start_address().unwrap();
        let mut args = Args::new();
        args.insert("at".into(), format!("{entry}"));
        args.insert("text".into(), "from the palette".into());
        execute(&mut doc, "comment_set", &args).unwrap();
        assert_eq!(
            doc.marks()
                .get(entry, redbg_model::MarkKind::Comment)
                .map(|m| m.text.clone()),
            Some("from the palette".to_string())
        );
    }
}
