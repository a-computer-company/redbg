//! `redbg type` — define reconstructed types, apply them, and overlay them on memory.
//!
//! The definitions and their applications live in the session, so they persist and are
//! shared with the TUI, exactly like bookmarks and comments. Overlaying a struct on an
//! address is where the shape "propagates": once redbg knows the layout, every offset the
//! code touches has a name, a type, and the value currently sitting there.

use anyhow::Result;
use redbg_engine::{Document, LoadOptions};
use redbg_model::TypeDef;

use crate::{Cli, TypeAction};

pub(crate) fn run(action: &TypeAction, cli: &Cli) -> Result<()> {
    match action {
        TypeAction::Add { binary, def } => add(&mut open(binary, cli)?, def, cli.json),
        TypeAction::List { binary } => list(&open(binary, cli)?, cli.json),
        TypeAction::Show { binary, name } => show(&open(binary, cli)?, name, cli.json),
        TypeAction::Rm { binary, name } => remove(&mut open(binary, cli)?, name),
        TypeAction::Apply { binary, name, at } => {
            apply(&mut open(binary, cli)?, name, at, cli.json)
        }
        TypeAction::Sig { binary, name, at } => {
            signature(&mut open(binary, cli)?, name, at, cli.json)
        }
        TypeAction::At {
            binary,
            at,
            as_type,
        } => overlay(&open(binary, cli)?, at, as_type.as_deref(), cli.json),
        TypeAction::Trace {
            binary,
            name,
            at,
            reg,
            limit,
        } => trace(&mut open(binary, cli)?, name, at, reg, *limit, cli.json),
    }
}

fn open(binary: &std::path::Path, cli: &Cli) -> Result<Document> {
    let arch = match cli.arch.as_deref() {
        Some(text) => Some(
            crate::inspect::parse_arch(text)
                .ok_or_else(|| anyhow::anyhow!("unknown architecture {text:?}"))?,
        ),
        None => None,
    };
    Ok(Document::open(binary, &LoadOptions { arch, raw: None })?)
}

fn add(doc: &mut Document, def: &str, json: bool) -> Result<()> {
    let parsed = redbg_model::types::parse_def(def, doc.types())
        .map_err(|e| anyhow::anyhow!("could not parse the type: {e}"))?;
    let name = parsed.name().to_string();
    doc.define_type(parsed)?;
    if json {
        println!(
            "{}",
            serde_json::json!({"schema": "redbg.v1", "defined": name})
        );
    } else {
        println!("defined {name}");
    }
    Ok(())
}

fn list(doc: &Document, json: bool) -> Result<()> {
    let store = doc.types();
    let bindings = doc.type_bindings();

    if json {
        let types: Vec<_> = store
            .iter()
            .map(|d| {
                serde_json::json!({
                    "name": d.name(),
                    "kind": kind_of(d),
                    "size": d.size(store),
                })
            })
            .collect();
        let applied: Vec<_> = bindings
            .iter()
            .map(|(va, ty)| serde_json::json!({"va": format!("{:#x}", va.raw()), "type": ty}))
            .collect();
        let body = serde_json::json!({"schema": "redbg.v1", "types": types, "applied": applied});
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    if store.is_empty() {
        println!("{dim}no types defined — add one with `redbg type add`{off}");
    } else {
        for d in store.iter() {
            if let TypeDef::Prototype(p) = d {
                println!("  {dim}fn{off}      {}", p.render());
            } else {
                let size = d.size(store).map_or_else(|| "?".into(), |s| s.to_string());
                println!(
                    "  {dim}{:<7}{off} {:<20} {dim}{size} bytes{off}",
                    kind_of(d),
                    d.name()
                );
            }
        }
    }
    if !bindings.is_empty() {
        println!("\n{dim}applied{off}");
        for (va, ty) in &bindings {
            println!("  {:#x}  {ty}", va.raw());
        }
    }
    Ok(())
}

fn show(doc: &Document, name: &str, json: bool) -> Result<()> {
    let store = doc.types();
    let def = store
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("no type named {name:?}; `redbg type list` shows them"))?;

    match def {
        TypeDef::Struct(s) => {
            if json {
                let fields: Vec<_> = s
                    .fields
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "name": f.name, "type": f.ty.render(), "offset": f.offset,
                            "size": f.ty.size(store),
                        })
                    })
                    .collect();
                let body = serde_json::json!({
                    "schema": "redbg.v1", "name": s.name, "size": s.size, "align": s.align,
                    "fields": fields,
                });
                println!("{}", serde_json::to_string_pretty(&body)?);
                return Ok(());
            }
            let dim = "\x1b[2m";
            let off = "\x1b[0m";
            println!(
                "struct {} {dim}({} bytes, align {}){off}",
                s.name, s.size, s.align
            );
            for f in &s.fields {
                println!(
                    "  {dim}+{:<5}{off} {:<20} {}",
                    format!("{:#x}", f.offset),
                    f.ty.render(),
                    f.name
                );
            }
        }
        TypeDef::Alias { name, ty } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"schema":"redbg.v1","name":name,"alias_of":ty.render()})
                );
            } else {
                println!("typedef {name} = {}", ty.render());
            }
        }
        TypeDef::Prototype(p) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"schema":"redbg.v1","prototype":p.render()})
                );
            } else {
                println!("{}", p.render());
            }
        }
    }
    Ok(())
}

fn remove(doc: &mut Document, name: &str) -> Result<()> {
    if doc.remove_type(name)? {
        println!("removed {name}");
    } else {
        anyhow::bail!("no type named {name:?}");
    }
    Ok(())
}

fn apply(doc: &mut Document, name: &str, at: &str, json: bool) -> Result<()> {
    let va = doc.resolve(at)?;
    doc.apply_type(va, name)?;
    if json {
        println!(
            "{}",
            serde_json::json!({"schema":"redbg.v1","applied":name,"at":format!("{:#x}", va.raw())})
        );
    } else {
        println!("applied {name} at {va}");
    }
    Ok(())
}

fn signature(doc: &mut Document, name: &str, at: &str, json: bool) -> Result<()> {
    let va = doc.resolve(at)?;
    doc.apply_signature(va, name)?;
    let rendered = doc.signature_at(va).map(redbg_model::Prototype::render);
    if json {
        println!(
            "{}",
            serde_json::json!({
                "schema": "redbg.v1", "signature": name,
                "at": format!("{:#x}", va.raw()), "rendered": rendered,
            })
        );
    } else {
        println!("{} at {va}", rendered.unwrap_or_else(|| name.to_string()));
    }
    Ok(())
}

/// `redbg type trace` — the propagation view: which fields the code actually touches.
fn trace(
    doc: &mut Document,
    name: &str,
    at: &str,
    reg: &str,
    limit: usize,
    json: bool,
) -> Result<()> {
    let va = doc.resolve(at)?;
    let accesses = doc.trace_type(va, reg, name, limit)?;

    if json {
        let body = serde_json::json!({
            "schema": "redbg.v1", "type": name, "register": reg,
            "from": format!("{:#x}", va.raw()), "accesses": accesses,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let bold = "\x1b[1m";
    let off = "\x1b[0m";
    println!();
    println!("{bold}{name}{off} {dim}via {reg}, from {va}{off}");
    if accesses.is_empty() {
        println!("  {dim}no field accesses through {reg} before it was overwritten{off}");
        return Ok(());
    }
    for a in &accesses {
        let field = a.field.as_deref().unwrap_or("<outside the struct>");
        let ty = a.ty.as_deref().unwrap_or("");
        let mark = if a.interior { "~" } else { " " };
        println!(
            "  {dim}{}{off} {mark} +{:<6} {:<18} {dim}{ty}{off}  {dim}{}{off}",
            a.va,
            format!("{:#x}", a.offset),
            field,
            a.text
        );
    }
    println!();
    Ok(())
}

fn overlay(doc: &Document, at: &str, as_type: Option<&str>, json: bool) -> Result<()> {
    let va = doc.resolve(at)?;
    // The type to overlay: the one named with `--as`, else the one applied at this address.
    let type_name = match as_type {
        Some(name) => name.to_string(),
        None => doc
            .type_bindings()
            .into_iter()
            .find(|(bound, _)| *bound == va)
            .map(|(_, ty)| ty)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no type applied at {va}; pass --as <type>, or `redbg type apply` first"
                )
            })?,
    };

    let fields = doc
        .layout_at(va, &type_name)
        .ok_or_else(|| anyhow::anyhow!("{type_name:?} is not a struct that can be overlaid"))?;

    if json {
        let items: Vec<_> = fields
            .iter()
            .map(|(f, value)| {
                serde_json::json!({
                    "name": f.name, "type": f.ty, "va": format!("{:#x}", f.va),
                    "offset": f.offset, "size": f.size,
                    "value": value.map(|v| format!("{v:#x}")),
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1", "type": type_name, "at": format!("{:#x}", va.raw()),
            "fields": items,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!("{type_name} {dim}@ {va}{off}");
    for (f, value) in &fields {
        let shown = value.map_or_else(|| format!("{dim}(unmapped){off}"), |v| format!("{v:#x}"));
        let addr = format!("{:#x}", f.va);
        println!("  {dim}{addr}{off}  {:<18} {:<16} {shown}", f.ty, f.name);
    }
    Ok(())
}

fn kind_of(def: &TypeDef) -> &'static str {
    match def {
        TypeDef::Struct(_) => "struct",
        TypeDef::Alias { .. } => "typedef",
        TypeDef::Prototype(_) => "fn",
    }
}
