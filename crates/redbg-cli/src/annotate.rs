//! `redbg bookmark`, `redbg comment`, `redbg name`.
//!
//! The three differ only in what the text means, so they are one implementation: a
//! bookmark's label, a comment's body and a name are all text attached to an address, and
//! that is exactly how the engine stores them.
//!
//! These are the commands that make redbg writable from a script. The annotations land in
//! the same session database the TUI reads, so a note added here is on screen the next time
//! the binary is opened — and one added in the TUI is visible here.

use anyhow::Result;
use redbg_engine::{Document, LoadOptions};
use redbg_model::{MarkKind, Va};

use crate::{Cli, MarkAction};

pub(crate) fn run(action: &MarkAction, kind: MarkKind, cli: &Cli) -> Result<()> {
    match action {
        MarkAction::List { binary, filter } => {
            list(&open(binary, cli)?, kind, filter.as_deref(), cli.json)
        }
        MarkAction::Set { binary, at, text } => set(&mut open(binary, cli)?, kind, at, text, cli),
        MarkAction::Rm { binary, at } => remove(&mut open(binary, cli)?, kind, at, cli),
    }
}

/// Open with the session store attached: these commands exist to write to it.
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

fn list(doc: &Document, kind: MarkKind, filter: Option<&str>, json: bool) -> Result<()> {
    let found: Vec<_> = doc
        .marks()
        .all()
        .iter()
        .filter(|m| m.kind == kind)
        .filter(|m| filter.is_none_or(|q| m.text.contains(q)))
        .collect();

    if json {
        let items: Vec<_> = found
            .iter()
            .map(|m| {
                serde_json::json!({
                    "va": format!("{:#x}", m.va.raw()),
                    "text": m.text,
                    "function": doc.function_name_at(m.va),
                    "created": m.created,
                    "updated": m.updated,
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "kind": kind.as_str(),
            kind.as_str(): items,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    if found.is_empty() {
        println!(
            "no {}s{}",
            kind.as_str(),
            filter.map_or(String::new(), |q| format!(" matching {q:?}"))
        );
        return Ok(());
    }
    for mark in &found {
        let context = doc.function_name_at(mark.va).unwrap_or_default();
        println!(
            "{:>18}  {:<44}  {dim}{}{off}",
            format!("{:#x}", mark.va.raw()),
            crate::inspect::truncate(&mark.text.replace('\n', " "), 44),
            context
        );
    }
    Ok(())
}

fn set(doc: &mut Document, kind: MarkKind, at: &str, text: &str, cli: &Cli) -> Result<()> {
    let va = doc.resolve(at)?;
    // A name goes through `rename` rather than straight to the mark: it is the one that
    // has to forget a previous swap, so the two cannot disagree about what `z` does next.
    if kind == MarkKind::Name {
        doc.rename(va, text);
    } else {
        doc.set_mark(va, kind, text);
    }
    report(doc, kind, va, Some(text), cli)
}

fn remove(doc: &mut Document, kind: MarkKind, at: &str, cli: &Cli) -> Result<()> {
    let va = doc.resolve(at)?;
    if !doc.remove_mark(va, kind) {
        anyhow::bail!("no {} at {va}", kind.as_str());
    }
    report(doc, kind, va, None, cli)
}

/// Say what changed, and what the address is called now.
///
/// The name matters for `name rm`: removing one restores whatever redbg called the address
/// before, and a script should be able to see what that turned out to be.
fn report(doc: &Document, kind: MarkKind, va: Va, text: Option<&str>, cli: &Cli) -> Result<()> {
    let now = doc.label_at(va);
    if cli.json {
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "kind": kind.as_str(),
            "va": format!("{:#x}", va.raw()),
            "text": text,
            "name": now,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }
    let what = kind.as_str();
    match text {
        Some(text) => println!("{va}  {what}: {text}"),
        None => println!(
            "{va}  {what} removed{}",
            now.map_or(String::new(), |n| format!(" \u{2014} now {n}"))
        ),
    }
    Ok(())
}
