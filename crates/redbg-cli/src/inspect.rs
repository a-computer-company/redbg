//! `redbg info` and `redbg disasm`.
//!
//! Formatting only — every fact shown here comes from `redbg-engine` (Law 1).

use anyhow::Result;
use redbg_engine::{Document, LoadOptions};
use redbg_model::{Arch, MemorySource, SectionKind, Va};
use std::path::Path;

pub(crate) struct Target<'a> {
    pub path: &'a Path,
    pub arch: Option<Arch>,
    pub json: bool,
}

fn load(target: &Target<'_>) -> Result<Document> {
    let options = LoadOptions {
        arch: target.arch,
        raw: None,
    };
    Ok(Document::open(target.path, &options)?)
}

pub(crate) fn info(target: &Target<'_>) -> Result<()> {
    let doc = load(target)?;
    let img = doc.image();

    if target.json {
        let sections: Vec<_> = doc
            .sections()
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "va": format!("{:#x}", s.va.raw()),
                    "size": s.size,
                    "file_off": s.file_off.raw(),
                    "perms": s.perms.as_str(),
                    "kind": s.kind,
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "file": { "path": img.path(), "size": img.file_len() },
            "format": img.format.as_str(),
            "arch": img.arch.as_str(),
            "bits": img.bits,
            "image_base": format!("{:#x}", img.image_base.raw()),
            "entry": img.entry.map(|v| format!("{:#x}", v.raw())),
            "start": doc.start_address().map(|v| format!("{:#x}", v.raw())),
            "slices": img.slices.iter().map(|s| serde_json::json!({
                "arch": s.arch.as_str(), "offset": s.offset.raw(), "size": s.size,
            })).collect::<Vec<_>>(),
            "sections": sections,
            "symbols": doc.symbols().len(),
            "imports": doc.symbols().iter().filter(|s| s.is_import).count(),
            "warnings": img.warnings,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!();
    println!("{bold}{}{off}", img.path().display());
    println!(
        "  {dim}format{off}      {}/{} ({}-bit)",
        img.format.as_str(),
        img.arch.as_str(),
        img.bits
    );
    println!("  {dim}size{off}        {} bytes", img.file_len());
    println!("  {dim}image base{off}  {:#x}", img.image_base.raw());
    match img.entry {
        Some(e) => println!("  {dim}entry{off}       {:#x}", e.raw()),
        // Say so rather than quietly showing the fallback as if it were declared.
        None => println!(
            "  {dim}entry{off}       {dim}not declared; opening at {}{off}",
            doc.start_address()
                .map_or_else(|| "nothing mapped".into(), |v| format!("{v}"))
        ),
    }
    if !img.slices.is_empty() {
        let slices: Vec<&str> = img.slices.iter().map(|s| s.arch.as_str()).collect();
        println!(
            "  {dim}slices{off}      {} {dim}(showing {}){off}",
            slices.join(", "),
            img.arch
        );
    }
    println!(
        "  {dim}symbols{off}     {} {dim}({} imported){off}",
        doc.symbols().len(),
        doc.symbols().iter().filter(|s| s.is_import).count()
    );

    print_sections(&doc);
    for w in &img.warnings {
        println!("\n  \x1b[33mwarning\x1b[0m: {w}");
    }
    println!();
    Ok(())
}

fn print_sections(doc: &Document) {
    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!("\n  {bold}sections{off}");
    println!(
        "  {dim}{:<24} {:>18} {:>10}  {:<4} kind{off}",
        "name", "address", "size", "perm"
    );
    for s in doc.sections() {
        let kind = match s.kind {
            SectionKind::Code => "code",
            SectionKind::Data => "data",
            SectionKind::ReadOnlyData => "rodata",
            SectionKind::Zero => "zerofill",
            SectionKind::Debug => "debug",
            SectionKind::Symbols => "symbols",
            SectionKind::Relocations => "reloc",
            SectionKind::Other => "",
        };
        println!(
            "  {:<24} {:>18} {:>10}  {:<4} {dim}{}{off}",
            truncate(&s.name, 24),
            format!("{:#x}", s.va.raw()),
            s.size,
            s.perms.as_str(),
            kind
        );
    }
}

pub(crate) struct DisasmArgs<'a> {
    pub at: Option<&'a str>,
    pub count: usize,
    pub bytes: bool,
}

pub(crate) fn disasm(target: &Target<'_>, args: &DisasmArgs<'_>) -> Result<()> {
    let mut doc = load(target)?;
    let at = match args.at {
        Some(text) => doc.resolve(text)?,
        None => doc
            .start_address()
            .ok_or_else(|| anyhow::anyhow!("nothing mapped, and no --at given"))?,
    };
    let insns = doc.disassemble(at, args.count)?;

    if target.json {
        let items: Vec<_> = insns
            .iter()
            .map(|i| {
                serde_json::json!({
                    "va": format!("{:#x}", i.va.raw()),
                    "len": i.len,
                    "mnemonic": i.mnemonic,
                    "operands": i.operands,
                    "class": i.class,
                    "flow": i.flow,
                    "refs": i.refs.iter().map(|r| serde_json::json!({
                        "to": format!("{:#x}", r.to.raw()), "kind": r.kind,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "at": format!("{:#x}", at.raw()),
            "arch": doc.arch().as_str(),
            "instructions": items,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    if let Some(section) = doc.section_at(at) {
        println!("{dim}; {} at {}{off}", section.name, at);
    }
    for insn in &insns {
        // Label the line the way the listing does, renames included.
        if let Some(name) = doc.label_at(insn.va) {
            println!("\n{dim};{off} \x1b[1m{name}\x1b[0m:");
        }
        let raw = if args.bytes {
            let slice = doc.image().read_slice(insn.va, insn.len as usize);
            let hex = slice
                .map(|b| {
                    b.iter()
                        .map(|x| format!("{x:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            // The bytes column is marginalia: dim, fixed width, never the focus (§9.2).
            format!("{dim}{:<23}{off} ", truncate(&hex, 23))
        } else {
            String::new()
        };
        let comment = insn
            .refs
            .first()
            .and_then(|r| doc.label_at(r.to))
            .map(|name| format!("  {dim}; {name}{off}"))
            .unwrap_or_default();
        println!(
            "{dim}{:>16}{off}  {raw}{:<8} {}{comment}",
            format!("{:x}", insn.va.raw()),
            insn.mnemonic,
            insn.operands
        );
    }
    if insns.is_empty() {
        println!("{dim}(nothing decoded at {at}){off}");
    }
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!(
            "{}…",
            s.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    }
}

/// Parse `--arch`.
pub(crate) fn parse_arch(text: &str) -> Option<Arch> {
    match text.to_ascii_lowercase().as_str() {
        "x86_64" | "x64" | "amd64" => Some(Arch::X86_64),
        "x86" | "i386" => Some(Arch::X86),
        "aarch64" | "arm64" => Some(Arch::Aarch64),
        "arm" => Some(Arch::Arm),
        _ => None,
    }
}

/// Unused today, kept honest: `Va` is re-exported so callers do not reach past the engine.
#[allow(dead_code)]
pub(crate) type Address = Va;

pub(crate) fn functions(target: &Target<'_>, filter: Option<&str>) -> Result<()> {
    let doc = load(target)?;
    // Paired with the name as it is shown, so a rename reaches the CLI as well as the
    // panes: one address must not have two names depending on where it is read.
    let matching: Vec<(&redbg_engine::Function, &str)> = doc
        .functions()
        .iter()
        .map(|f| (f, doc.name_at(f.va).unwrap_or(&f.name)))
        .filter(|(_, name)| filter.is_none_or(|q| name.contains(q)))
        .collect();

    if target.json {
        let items: Vec<_> = matching
            .iter()
            .map(|(f, name)| {
                serde_json::json!({
                    "va": format!("{:#x}", f.va.raw()),
                    "name": name,
                    "size": f.size,
                    "source": f.source,
                    "named": f.is_named,
                    "xrefs_in": doc.xrefs().counts_to(f.va).total(),
                    "calls_out": f.calls_out,
                })
            })
            .collect();
        let body = serde_json::json!({"schema": "redbg.v1", "functions": items});
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!(
        "{dim}{:>18}  {:<34} {:>6} {:>5} {:>5}  source{off}",
        "address", "name", "size", "→in", "←out"
    );
    for (f, name) in &matching {
        let size = f.size.map_or_else(|| "?".to_string(), |s| s.to_string());
        println!(
            "{:>18}  {:<34} {:>6} {:>5} {:>5}  {dim}{}{off}",
            format!("{:#x}", f.va.raw()),
            truncate(name, 34),
            size,
            doc.xrefs().counts_to(f.va).total(),
            f.calls_out,
            f.source,
        );
    }
    let stats = doc.analysis_stats();
    println!(
        "\n{dim}{} functions: {} from symbols, {} from calls, {} from prologues{off}",
        matching.len(),
        stats.functions_from_symbols,
        stats.functions_from_calls,
        stats.functions_from_prologues
    );
    Ok(())
}

pub(crate) fn strings(target: &Target<'_>, min_len: usize, filter: Option<&str>) -> Result<()> {
    let doc = load(target)?;
    let matching: Vec<_> = doc
        .strings()
        .iter()
        .filter(|(_, t)| t.chars().count() >= min_len)
        .filter(|(_, t)| filter.is_none_or(|q| t.contains(q)))
        .collect();

    if target.json {
        let items: Vec<_> = matching
            .iter()
            .map(|(rec, text)| {
                serde_json::json!({
                    "va": format!("{:#x}", rec.va.raw()),
                    "encoding": rec.encoding.as_str(),
                    "len": text.chars().count(),
                    "refs": doc.xrefs().counts_to(rec.va).total(),
                    "text": text,
                })
            })
            .collect();
        let body = serde_json::json!({"schema": "redbg.v1", "strings": items});
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    for (rec, text) in &matching {
        let refs = doc.xrefs().counts_to(rec.va).total();
        let refs_text = if refs > 0 {
            format!("{refs:>3}")
        } else {
            "   ".into()
        };
        println!(
            "{dim}{:>18}{off} {dim}{refs_text}{off}  {}",
            format!("{:#x}", rec.va.raw()),
            text.replace(['\n', '\r', '\t'], " ")
        );
    }
    println!("\n{dim}{} strings{off}", matching.len());
    Ok(())
}

pub(crate) fn xrefs(target: &Target<'_>, to: &str) -> Result<()> {
    let doc = load(target)?;
    let va = doc.resolve(to)?;
    let refs: Vec<_> = doc.xrefs().to(va).collect();

    if target.json {
        let items: Vec<_> = refs
            .iter()
            .map(|r| {
                serde_json::json!({
                    "from": format!("{:#x}", r.addr.raw()),
                    "kind": r.kind,
                    "function": doc.function_name_at(r.addr),
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "to": format!("{:#x}", va.raw()),
            "xrefs": items,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    if refs.is_empty() {
        println!("nothing references {va}");
        return Ok(());
    }
    println!("{dim}references to {va}:{off}");
    for r in &refs {
        let context = doc.function_name_at(r.addr).unwrap_or_default();
        println!(
            "{:>18}  {:?}  {dim}{}{off}",
            format!("{:#x}", r.addr.raw()),
            r.kind,
            context
        );
    }
    Ok(())
}

/// `redbg search` — the same engine the TUI's Ctrl-F drives (Law 2).
pub(crate) fn search(
    target: &Target<'_>,
    query: &str,
    from: Option<&str>,
    limit: usize,
) -> Result<()> {
    let mut doc = load(target)?;
    let query = redbg_engine::Query::parse(query)?;
    let start = match from {
        Some(text) => doc.resolve(text)?,
        None => doc.start_address().unwrap_or(Va::ZERO),
    };
    let results = doc.search(&query, start, limit)?;

    if target.json {
        let items: Vec<_> = results
            .hits
            .iter()
            .map(|h| {
                serde_json::json!({
                    "va": format!("{:#x}", h.va.raw()),
                    "text": h.text,
                    "function": doc.function_name_at(h.va),
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "query": query.raw,
            "truncated": results.truncated,
            "hits": items,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    if results.hits.is_empty() {
        println!("no matches for {:?}", query.raw);
        return Ok(());
    }
    for hit in &results.hits {
        let context = doc.function_name_at(hit.va).unwrap_or_default();
        println!(
            "{:>18}  {:<46}  {dim}{}{off}",
            format!("{:#x}", hit.va.raw()),
            truncate(&hit.text, 46),
            context
        );
    }
    if results.truncated {
        // Law 9's cousin: "that is all of them" and "that is all I looked at" are
        // different answers and must not read the same.
        println!("{dim}stopped early — raise --limit or narrow the query{off}");
    }
    Ok(())
}

pub(crate) fn carve(target: &Target<'_>) -> Result<()> {
    let mut doc = load(target)?;
    let findings = doc.carve()?.to_vec();
    let entropy = doc.entropy().clone();

    if target.json {
        let items: Vec<_> = findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "offset": f.offset,
                    "size": f.size,
                    "name": f.name,
                    "confidence": f.confidence,
                    "entropy": entropy.at(redbg_model::Va(f.offset)),
                    "description": f.description,
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "findings": items,
            "entropy": {
                "window": entropy.window,
                "samples": entropy.samples.len(),
                "mean": entropy.mean(),
            },
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!(
        "{dim}entropy: {} samples of {} bytes, mean {}/255{off}",
        entropy.samples.len(),
        entropy.window,
        entropy.mean()
    );
    for f in &findings {
        let e = entropy
            .at(redbg_model::Va(f.offset))
            .map_or_else(|| "-".to_string(), |v| v.to_string());
        println!(
            "{:>10}  {:<14} {:>8}  entropy {e:>3}  {dim}{}{off}",
            format!("{:#x}", f.offset),
            f.name,
            f.size.map_or_else(|| "?".into(), |s| format!("{s:#x}")),
            f.description.chars().take(50).collect::<String>()
        );
    }
    if findings.is_empty() {
        println!("nothing embedded found");
    }
    Ok(())
}
