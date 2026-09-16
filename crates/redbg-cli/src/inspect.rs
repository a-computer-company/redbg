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

/// Where to start in a long list, and how much of it to print.
///
/// Every list redbg shortens is shortened for the terminal's sake, not because the rest does
/// not exist — so every cap comes with the way past it, and says so in the line that
/// announces it. A `limit` of zero is no cap at all, which is what `--json` always uses:
/// a machine reader has no screen to fill and a silently shortened list is a wrong answer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Page {
    pub offset: usize,
    pub limit: usize,
}

impl Page {
    pub(crate) const ALL: Self = Self {
        offset: 0,
        limit: 0,
    };

    /// The slice this page selects.
    pub(crate) fn of<'a, T>(&self, items: &'a [T]) -> &'a [T] {
        let rest = items
            .get(self.offset.min(items.len())..)
            .unwrap_or_default();
        match self.limit {
            0 => rest,
            n => rest.get(..n.min(rest.len())).unwrap_or(rest),
        }
    }

    /// How many entries a list of `total` still has after this page, and how to ask for
    /// them. `None` when the page reached the end.
    pub(crate) fn rest(&self, total: usize) -> Option<String> {
        let start = self.offset.min(total);
        let remaining = total - start;
        let shown = match self.limit {
            0 => remaining,
            n => n.min(remaining),
        };
        let (next, left) = (start + shown, remaining - shown);
        (left > 0).then(|| {
            format!("… {left} more — `--offset {next}` for the next page, `--limit 0` for all")
        })
    }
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

/// `redbg manifest` — the reproducibility record for this binary and toolchain.
/// `redbg runtime` — language-runtime metadata the compiler left behind.
/// `redbg diff` — what changed between two binaries, by function shape.
/// The Swift section of `redbg runtime`: reflection records first, since they carry the
/// actual stored properties, then any type names only the symbols knew about.
fn print_swift(swift: &redbg_engine::SwiftInfo, page: Page) {
    if !swift.present {
        return;
    }
    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!();
    println!(
        "{bold}swift{off}  {dim}{} reflection section(s), {} type(s){off}",
        swift.sections.len(),
        swift.types.len()
    );
    for t in &swift.reflection {
        println!("  {bold}{}{off} {dim}({}){off}", t.name, t.kind);
        for f in &t.fields {
            println!("    {:<22} {dim}{}{off}", f.name, f.ty);
        }
    }
    let named: Vec<&String> = swift
        .types
        .iter()
        .filter(|n| !swift.reflection.iter().any(|t| &t.name == *n))
        .collect();
    for t in page.of(&named) {
        println!("  {t}");
    }
    if let Some(rest) = page.rest(named.len()) {
        println!("  {dim}{rest}{off}");
    }
}

/// The Go section of `redbg runtime`.
fn print_go(report: &redbg_engine::RuntimeReport, page: Page) {
    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    if let Some(go) = &report.go {
        println!();
        println!("{bold}go build{off}");
        println!("  {dim}version{off}  {}", go.version);
        if !go.path.is_empty() {
            println!("  {dim}path{off}     {}", go.path);
        }
        if !go.main.is_empty() {
            println!("  {dim}module{off}   {}", go.main);
        }
        for (k, v) in &go.settings {
            println!("  {dim}build{off}    {k}={v}");
        }
        for d in &go.deps {
            println!("  {dim}dep{off}      {d}");
        }
    }

    if !report.go_functions.is_empty() {
        println!();
        println!(
            "{bold}go functions{off}  {dim}{} from pclntab{off}",
            report.go_functions.len()
        );
        for f in page.of(&report.go_functions) {
            let at = match (&f.file, f.line) {
                (Some(file), Some(line)) => format!("  {dim}{}:{line}{off}", short_path(file)),
                _ => String::new(),
            };
            println!("  {dim}{:#x}{off}  {}{at}", f.va.raw(), f.name);
        }
        if let Some(rest) = page.rest(report.go_functions.len()) {
            println!("  {dim}{rest}{off}");
        }
    }

    if !report.go_types.is_empty() {
        println!();
        println!("{bold}go types{off}  {dim}{}{off}", report.go_types.len());
        for t in page.of(&report.go_types) {
            println!("  {:<44} {dim}{} ({} bytes){off}", t.name, t.kind, t.size);
        }
        if let Some(rest) = page.rest(report.go_types.len()) {
            println!("  {dim}{rest}{off}");
        }
    }

    if !report.go_itabs.is_empty() {
        println!();
        println!(
            "{bold}go interfaces{off}  {dim}{} implementation(s){off}",
            report.go_itabs.len()
        );
        for i in page.of(&report.go_itabs) {
            println!(
                "  {:<28} {dim}<-{off} {:<32} {dim}{} method(s){off}",
                i.interface_name,
                i.concrete_name,
                i.methods.len()
            );
        }
        if let Some(rest) = page.rest(report.go_itabs.len()) {
            println!("  {dim}{rest}{off}");
        }
    }

    if !report.go_goroutines.is_empty() {
        println!();
        println!(
            "{bold}goroutines{off}  {dim}{} `go` statement(s){off}",
            report.go_goroutines.len()
        );
        for g in page.of(&report.go_goroutines) {
            println!("  {dim}{:#x}{off}  {}", g.site.raw(), g.function);
        }
        if let Some(rest) = page.rest(report.go_goroutines.len()) {
            println!("  {dim}{rest}{off}");
        }
    }

    if let Some(note) = &report.go_note {
        println!("  {dim}note: {note}{off}");
    }
}

/// The Rust section of `redbg runtime`.
fn print_rust(report: &redbg_engine::RustReport, page: Page) {
    if report.panics.is_empty() && report.vtables.is_empty() && report.toolchain.is_none() {
        return;
    }
    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!();
    println!(
        "{bold}rust{off}  {dim}{} panic site(s), {} vtable(s){off}",
        report.panics.len(),
        report.vtables.len()
    );
    if let Some(toolchain) = &report.toolchain {
        println!("  {dim}built by{off} {toolchain}");
    }

    if !report.crates.is_empty() {
        println!();
        println!(
            "{bold}rust crates{off}  {dim}{}, from the paths the panic table records{off}",
            report.crates.len()
        );
        for c in page.of(&report.crates) {
            println!("  {:<28} {dim}{:<12} {}{off}", c.name, c.version, c.origin);
        }
        if let Some(rest) = page.rest(report.crates.len()) {
            println!("  {dim}{rest}{off}");
        }
    }

    if !report.panics.is_empty() {
        println!();
        println!("{bold}rust panic sites{off}");
        for p in page.of(&report.panics) {
            let owner = p.function.as_deref().unwrap_or("");
            println!(
                "  {dim}{:#x}{off}  {}:{}:{}  {dim}{owner}{off}",
                p.va.raw(),
                short_path(&p.file),
                p.line,
                p.column
            );
        }
        if let Some(rest) = page.rest(report.panics.len()) {
            println!("  {dim}{rest}{off}");
        }
    }
}

/// Source paths in a Go binary are absolute and long; the package-relative tail is what
/// identifies the file.
fn short_path(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((head, file)) => match head.rsplit_once('/') {
            Some((_, parent)) => path
                .get(path.len() - file.len() - parent.len() - 1..)
                .unwrap_or(file),
            None => file,
        },
        None => path,
    }
}

/// The Objective-C section of `redbg runtime`.
fn print_objc(report: &redbg_engine::RuntimeReport, page: Page) {
    if report.objc_classes.is_empty() && report.objc_selectors == 0 {
        return;
    }
    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!();
    println!(
        "{bold}objective-c{off}  {dim}{} class(es), {} selector(s){off}",
        report.objc_classes.len(),
        report.objc_selectors
    );
    if let Some(note) = &report.objc_note {
        println!("  {dim}note: {note}{off}");
    }
    for c in &report.objc_classes {
        let sup = c
            .superclass
            .as_deref()
            .map(|s| format!(" : {s}"))
            .unwrap_or_default();
        println!("  {bold}{}{off}{dim}{sup}{off}", c.name);
        for m in page.of(&c.methods) {
            println!("    - {m}");
        }
        if let Some(rest) = page.rest(c.methods.len()) {
            println!("    {dim}{rest}{off}");
        }
        if c.methods.len() > 40 {
            println!("    {dim}… {} more{off}", c.methods.len() - 40);
        }
    }
}

/// Decompile both sides of a changed function and show what differs in the pseudocode.
///
/// The structural pass says *that* a function changed; this says *what* changed in it, which
/// is the question the reader actually has. It runs only for functions already flagged, so
/// the decompiler cost is paid on the handful that matter rather than on the whole binary.
fn print_code_diff(
    a: &mut Document,
    b: &mut Document,
    old: &redbg_engine::diff::FunctionFingerprint,
    new: &redbg_engine::diff::FunctionFingerprint,
    context: usize,
) -> Result<()> {
    let dim = "\x1b[2m";
    let red = "\x1b[31m";
    let green = "\x1b[32m";
    let off = "\x1b[0m";

    let (Some(old_code), Some(new_code)) =
        (decompiled_body(a, &old.va)?, decompiled_body(b, &new.va)?)
    else {
        println!("      {dim}(no pseudocode for one side; is a decompiler configured?){off}");
        return Ok(());
    };

    let lines = redbg_engine::diff::diff_lines(&old_code, &new_code);
    for line in redbg_engine::diff::condense(&lines, context) {
        let colour = match line.tag {
            '-' => red,
            '+' => green,
            _ => dim,
        };
        let mark = if line.tag == '~' { ' ' } else { line.tag };
        println!("      {colour}{mark} {}{off}", line.text);
    }
    Ok(())
}

/// The pseudocode of one function, using the session cache when it is warm.
fn decompiled_body(doc: &mut Document, va_text: &str) -> Result<Option<String>> {
    let config = redbg_session::Config::load()?;
    let Ok(provider) = redbg_engine::resolve_decompiler(&config.external.decompiler) else {
        return Ok(None);
    };
    let version = redbg_engine::provider_version(provider);
    let mut decomp = redbg_engine::Decompilations::default();
    let cached = doc.cached_pseudocode(provider, &version);
    if cached.is_empty() {
        let built = redbg_engine::provider_for(provider, &config.external)?;
        if built.unavailable().is_some() {
            return Ok(None);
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
    let va = u64::from_str_radix(va_text.trim_start_matches("0x"), 16).unwrap_or(0);
    Ok(decomp.covering(va).map(|d| d.code.clone()))
}

pub(crate) fn diff(
    old: &Target<'_>,
    new: &Target<'_>,
    decompile_changed: bool,
    context: usize,
) -> Result<()> {
    let mut a = load(old)?;
    let mut b = load(new)?;
    let fa = redbg_engine::fingerprint(&mut a);
    let fb = redbg_engine::fingerprint(&mut b);
    let report = redbg_engine::diff(&fa, &fb);

    if old.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let red = "\x1b[31m";
    let green = "\x1b[32m";
    let yellow = "\x1b[33m";
    let off = "\x1b[0m";

    println!();
    println!(
        "{dim}old{off}  {}  {dim}{} functions{off}",
        report.old.path, report.old.functions
    );
    println!(
        "{dim}new{off}  {}  {dim}{} functions{off}",
        report.new.path, report.new.functions
    );
    println!();
    println!(
        "  {green}{} identical{off}   {yellow}{} changed{off}   {} renamed   {green}+{} added{off}   {red}-{} removed{off}",
        report.identical,
        report.changed.len(),
        report.renamed.len(),
        report.added.len(),
        report.removed.len()
    );

    let name =
        |e: &redbg_engine::diff::FunctionFingerprint| format!("{} {dim}{}{off}", e.name, e.va);

    if !report.changed.is_empty() {
        println!();
        println!("{bold}changed{off}");
        for e in &report.changed {
            if let (Some(o), Some(n)) = (&e.old, &e.new) {
                // A pair the similarity pass found is qualified by how alike it is; an
                // exact or name match needs no qualification.
                let how = e.similarity.map_or_else(String::new, |s| {
                    format!(", {:.0}% alike", f64::from(s) * 100.0)
                });
                println!(
                    "  {yellow}~{off} {}  {dim}({} → {} bytes{how}){off}",
                    name(n),
                    o.size,
                    n.size
                );
                if decompile_changed {
                    print_code_diff(&mut a, &mut b, o, n, context)?;
                }
            }
        }
    }
    if !report.renamed.is_empty() {
        println!();
        println!("{bold}renamed{off}");
        for e in &report.renamed {
            if let (Some(o), Some(n)) = (&e.old, &e.new) {
                println!("  {dim}={off} {} {dim}→{off} {}", o.name, name(n));
            }
        }
    }
    if !report.added.is_empty() {
        println!();
        println!("{bold}added{off}");
        for e in &report.added {
            if let Some(n) = &e.new {
                println!("  {green}+{off} {}", name(n));
            }
        }
    }
    if !report.removed.is_empty() {
        println!();
        println!("{bold}removed{off}");
        for e in &report.removed {
            if let Some(o) = &e.old {
                println!("  {red}-{off} {}", name(o));
            }
        }
    }
    println!();
    Ok(())
}

pub(crate) fn runtime(target: &Target<'_>, page: Page) -> Result<()> {
    let doc = load(target)?;
    let report = doc.runtime();

    if target.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!();
    print!("{bold}languages{off}  ");
    if report.languages.is_empty() {
        println!("{dim}none detected{off}");
    } else {
        println!(
            "{}",
            report
                .languages
                .iter()
                .map(|e| e.language.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        for e in &report.languages {
            println!(
                "  {dim}{:<12}{off} {}",
                e.language.as_str(),
                e.signals.join("; ")
            );
        }
    }

    print_go(&report, page);

    print_rust(&report.rust, page);

    print_swift(&report.swift, page);

    print_objc(&report, page);
    println!();
    Ok(())
}

pub(crate) fn manifest(target: &Target<'_>) -> Result<()> {
    let doc = load(target)?;
    let config = redbg_session::Config::load().unwrap_or_default();
    let m = redbg_engine::Manifest::of(&doc, &config);

    if target.json {
        println!("{}", serde_json::to_string_pretty(&m)?);
        return Ok(());
    }

    let bold = "\x1b[1m";
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!();
    println!(
        "{bold}analysis manifest{off}  {dim}redbg {} · {}{off}",
        m.redbg_version, m.generated_utc
    );
    println!();
    println!("  {dim}binary{off}      {}", m.binary.path);
    println!(
        "  {dim}identity{off}    {} {dim}({}){off}",
        m.binary.hash, m.binary.hash_scheme
    );
    println!(
        "  {dim}format{off}      {}/{} ({}-bit), {} bytes",
        m.binary.format, m.binary.arch, m.binary.bits, m.binary.size
    );
    if let Some(entry) = &m.binary.entry {
        println!("  {dim}entry{off}       {entry}");
    }
    println!();
    println!(
        "  {dim}analysis{off}    {} functions, {} strings, {} symbols, {} sections",
        m.analysis.functions, m.analysis.strings, m.analysis.symbols, m.analysis.sections
    );
    println!(
        "  {dim}parameters{off}  min_string_len={}, entropy_window={}",
        m.analysis.min_string_len, m.analysis.entropy_window
    );
    println!();
    match (&m.decompiler.resolved, &m.decompiler.error) {
        (Some(name), _) => {
            let ver = m.decompiler.version.as_deref().unwrap_or("unknown");
            println!(
                "  {dim}decompiler{off}  {name} {ver}  {dim}({} functions cached){off}",
                m.decompiler.cached_functions
            );
        }
        // Law 9: no provider is reported as no provider, with the reason, not a guess.
        (None, Some(why)) => println!("  {dim}decompiler{off}  none — {why}"),
        (None, None) => println!("  {dim}decompiler{off}  none"),
    }
    println!();
    println!("  {dim}tools{off}");
    for t in &m.tools {
        let mark = if t.available {
            "\x1b[32m✓\x1b[0m"
        } else {
            "\x1b[2m○\x1b[0m"
        };
        let ver = t.version.as_deref().unwrap_or("");
        println!("    {mark} {:<10} {dim}{ver}{off}", t.name);
    }
    println!();
    Ok(())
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
        println!("{dim}(no readable bytes at {at}){off}");
    }
    let unknown = insns.iter().filter(|i| i.is_invalid()).count();
    if unknown > 0 {
        eprintln!(
            "redbg: {unknown} of {} words did not decode and are shown as `.word`",
            insns.len()
        );
    }
    Ok(())
}

pub(crate) fn truncate(s: &str, max: usize) -> String {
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

pub(crate) fn functions(target: &Target<'_>, filter: Option<&str>, page: Page) -> Result<()> {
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
        "address", "name", "size", "→in", "calls"
    );
    for (f, name) in page.of(&matching) {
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
    if let Some(rest) = page.rest(matching.len()) {
        println!("{dim}{rest}{off}");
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

pub(crate) fn strings(
    target: &Target<'_>,
    min_len: usize,
    filter: Option<&str>,
    page: Page,
) -> Result<()> {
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
    for (rec, text) in page.of(&matching) {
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
    if let Some(rest) = page.rest(matching.len()) {
        println!("{dim}{rest}{off}");
    }
    println!("\n{dim}{} strings{off}", matching.len());
    Ok(())
}

pub(crate) fn xrefs(
    target: &Target<'_>,
    to: Option<&str>,
    from: Option<&str>,
    kind: Option<&str>,
    page: Page,
) -> Result<()> {
    let doc = load(target)?;
    // Neither direction given means "what references the entry point", which is the
    // question `--to` alone answered before and the one a bare invocation should keep.
    let (query, outgoing) = match (to, from) {
        (_, Some(from)) => (from, true),
        (Some(to), _) => (to, false),
        (None, None) => ("entry", false),
    };
    let va = doc.resolve(query)?;
    let wanted = match kind {
        Some(text) => Some(parse_ref_kind(text).ok_or_else(|| {
            anyhow::anyhow!("unknown reference kind {text:?}; try call, jump, read, write, pointer")
        })?),
        None => None,
    };

    // Filter first, cap second: `references` returns both directions interleaved, so
    // capping before the filter can return an empty list while the direction asked for has
    // plenty.
    let want = if outgoing {
        redbg_engine::Direction::Out
    } else {
        redbg_engine::Direction::In
    };
    let all: Vec<_> = doc
        .references(va, usize::MAX)
        .into_iter()
        .filter(|r| r.direction == want)
        .filter(|r| wanted.is_none_or(|k| r.kind == k))
        .collect();
    // JSON is never shortened for the screen's sake — nothing reading it has one.
    let refs = if target.json { Page::ALL } else { page }.of(&all);
    let hidden = all.len().saturating_sub(page.offset + refs.len());

    if target.json {
        let items: Vec<_> = refs
            .iter()
            .map(|r| {
                serde_json::json!({
                    "addr": format!("{:#x}", r.addr.raw()),
                    "kind": r.kind,
                    "direction": if outgoing { "out" } else { "in" },
                    "name": doc.label_at(r.addr),
                    "function": doc.function_name_at(r.addr),
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "of": format!("{:#x}", va.raw()),
            "direction": if outgoing { "out" } else { "in" },
            "xrefs": items,
            // A truncated list that does not say it was truncated is a wrong answer for an
            // agent reading this, which cannot see the terminal note.
            "hidden": hidden,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    let heading = if outgoing {
        "references from"
    } else {
        "references to"
    };
    if refs.is_empty() {
        println!("no {heading} {va}");
        return Ok(());
    }
    println!("{dim}{heading} {va}:{off}");
    for r in refs {
        println!(
            "{:>18}  {:<8}  {:<28}  {dim}{}{off}",
            format!("{:#x}", r.addr.raw()),
            format!("{:?}", r.kind).to_lowercase(),
            doc.label_at(r.addr).unwrap_or_default(),
            doc.function_name_at(r.addr).unwrap_or_default()
        );
    }
    if let Some(rest) = page.rest(all.len()) {
        println!("{dim}{rest}{off}");
    }
    Ok(())
}

fn parse_ref_kind(text: &str) -> Option<redbg_model::RefKind> {
    use redbg_model::RefKind;
    match text.to_ascii_lowercase().as_str() {
        "call" => Some(RefKind::Call),
        "jump" | "jmp" => Some(RefKind::Jump),
        "read" => Some(RefKind::Read),
        "write" => Some(RefKind::Write),
        "pointer" | "ptr" => Some(RefKind::Pointer),
        _ => None,
    }
}

pub(crate) fn search(
    target: &Target<'_>,
    query: &str,
    from: Option<&str>,
    page: Page,
) -> Result<()> {
    let mut doc = load(target)?;
    let query = redbg_engine::Query::parse(query)?;
    let start = match from {
        Some(text) => doc.resolve(text)?,
        None => doc.start_address().unwrap_or(Va::ZERO),
    };
    // A linear scan cannot start in the middle of its own results, so a page past the
    // first is reached by scanning that far and printing the tail.
    let wanted = match page.limit {
        0 => usize::MAX,
        n => page.offset.saturating_add(n),
    };
    let results = doc.search(&query, start, wanted)?;
    let shown = Page {
        offset: page.offset,
        limit: page.limit,
    }
    .of(&results.hits);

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
            "cancelled": results.cancelled,
            "hits": items,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    if shown.is_empty() {
        println!("no matches for {:?}", query.raw);
        return Ok(());
    }
    for hit in shown {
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
        println!(
            "{dim}stopped early — `--offset {}` for the next page, or narrow the query{off}",
            page.offset + shown.len()
        );
    }
    Ok(())
}

pub(crate) fn carve(target: &Target<'_>, page: Page) -> Result<()> {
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
    for f in page.of(&findings) {
        let e = entropy
            .at(redbg_model::Va(f.offset))
            .map_or_else(|| "-".to_string(), |v| v.to_string());
        println!(
            "{:>10}  {:<14} {:>8}  entropy {e:>3}  {dim}{}{off}",
            format!("{:#x}", f.offset),
            f.name,
            f.size.map_or_else(|| "?".into(), |s| format!("{s:#x}")),
            truncate(&f.description, 50)
        );
    }
    if let Some(rest) = page.rest(findings.len()) {
        println!("{dim}{rest}{off}");
    }
    if findings.is_empty() {
        println!("nothing embedded found");
    }
    Ok(())
}

/// `redbg symbols` — what the binary imports and what it offers.
///
/// These are the system surface: every libc call and every framework entry point a program
/// reaches for, which is often the fastest read on what it actually does.
pub(crate) fn symbols(
    target: &Target<'_>,
    kind: &str,
    filter: Option<&str>,
    by_name: bool,
    page: Page,
) -> Result<()> {
    let doc = load(target)?;
    let mut found: Vec<_> = doc
        .linked_symbols()
        .filter(|s| match kind {
            "import" => s.is_import,
            "export" => s.is_export,
            _ => true,
        })
        .map(|s| (s, doc.name_at(s.va).unwrap_or_else(|| s.display_name())))
        .filter(|(_, name)| filter.is_none_or(|q| name.contains(q)))
        .collect();
    if by_name {
        found.sort_by_key(|(_, a)| *a);
    }

    if target.json {
        let items: Vec<_> = found
            .iter()
            .map(|(s, name)| {
                serde_json::json!({
                    "va": (s.va.raw() != 0).then(|| format!("{:#x}", s.va.raw())),
                    "name": name,
                    "raw_name": s.name,
                    "kind": if s.is_import { "import" } else { "export" },
                    "size": s.size,
                    "xrefs_in": doc.xrefs().counts_to(s.va).total(),
                })
            })
            .collect();
        let body = serde_json::json!({"schema": "redbg.v1", "symbols": items});
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!(
        "{dim}{:>18}  {:<7} {:<40} {:>6} {:>5}{off}",
        "address", "kind", "name", "size", "→in"
    );
    for (s, name) in page.of(&found) {
        // An import with no address is one the indirect symbol table did not name; a bare
        // zero would read as an address it does not have.
        let address = if s.va.raw() == 0 {
            String::new()
        } else {
            format!("{:#x}", s.va.raw())
        };
        println!(
            "{:>18}  {:<7} {:<40} {:>6} {:>5}",
            address,
            if s.is_import { "import" } else { "export" },
            truncate(name, 40),
            s.size.map_or_else(|| "-".into(), |n| n.to_string()),
            doc.xrefs().counts_to(s.va).total()
        );
    }
    if let Some(rest) = page.rest(found.len()) {
        println!("{dim}{rest}{off}");
    }
    println!("\n{dim}{} symbols{off}", found.len());
    Ok(())
}

/// `redbg bytes` — the hex view, in whichever shape the caller needs it.
pub(crate) fn bytes(
    target: &Target<'_>,
    at: Option<&str>,
    len: usize,
    format: &str,
    width: usize,
) -> Result<()> {
    let doc = load(target)?;
    let va = match at {
        Some(text) => doc.resolve(text)?,
        None => doc
            .start_address()
            .ok_or_else(|| anyhow::anyhow!("nothing mapped, and no --at given"))?,
    };
    let raw = doc.image().read_slice(va, len)?.to_vec();
    let width = width.clamp(1, 64);

    match format {
        // Straight to stdout, so it can be piped into a file or another tool. Nothing else
        // is printed: a stray heading would corrupt the bytes.
        "raw" => {
            use std::io::Write as _;
            std::io::stdout().write_all(&raw)?;
            return Ok(());
        }
        "c" | "rust" => {
            let body = raw.iter().fold(String::new(), |mut acc, b| {
                use std::fmt::Write as _;
                let _ = write!(acc, "0x{b:02x}, ");
                acc
            });
            let body = body.trim_end_matches(", ");
            if format == "c" {
                println!(
                    "unsigned char data_{:x}[{}] = {{ {body} }};",
                    va.raw(),
                    raw.len()
                );
            } else {
                println!("const DATA_{:X}: [u8; {}] = [{body}];", va.raw(), raw.len());
            }
            return Ok(());
        }
        _ => {}
    }

    if target.json {
        let hex = raw.iter().fold(String::new(), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02x}");
            acc
        });
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "at": format!("{:#x}", va.raw()),
            "len": raw.len(),
            "bytes": hex,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }

    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    for (row, chunk) in raw.chunks(width).enumerate() {
        let addr = va.offset(u64::try_from(row * width).unwrap_or(0));
        let hex = chunk
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii: String = chunk
            .iter()
            .map(|b| {
                if b.is_ascii_graphic() || *b == b' ' {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!(
            "{dim}{:>18}{off}  {:<w$}  {dim}{ascii}{off}",
            format!("{:#x}", addr.raw()),
            hex,
            w = width * 3
        );
    }
    Ok(())
}

pub(crate) struct DecompileArgs<'a> {
    pub func: Option<&'a str>,
    pub provider: Option<&'a str>,
    pub refresh: bool,
    pub list: bool,
}

/// `redbg decompile` — pseudocode, from the cache when it is warm.
///
/// The cache is the whole point: a decompiler run costs seconds to minutes, and the answer
/// does not change for a fixed binary and tool version. A script asking about twenty
/// functions should pay for one run, not twenty.
pub(crate) fn decompile(target: &Target<'_>, args: &DecompileArgs<'_>) -> Result<()> {
    let mut doc = load(target)?;
    // A config that will not parse stops the command rather than being swapped for
    // defaults: running under settings the user believes are in effect but are not is the
    // failure this whole module is arranged to avoid.
    let config = redbg_session::Config::load()?;
    let setting = args
        .provider
        .map_or_else(|| config.external.decompiler.clone(), ToString::to_string);
    // Settled before anything is looked up, because what the cache holds is what one named
    // provider produced.
    let name = redbg_engine::resolve_decompiler(&setting)?;
    let version = redbg_engine::provider_version(name);

    let mut decomp = redbg_engine::Decompilations::default();
    let cached = doc.cached_pseudocode(name, &version);
    if !cached.is_empty() && !args.refresh {
        decomp.load_cached(cached, name);
    } else {
        // Law 9: the provider that was asked for, or an error naming it. Never another.
        let provider = redbg_engine::provider_for(name, &config.external)?;
        if let Some(why) = provider.unavailable() {
            anyhow::bail!("{name}: {why}");
        }
        let work = doc.work_dir().join("decompiler");
        let binary = doc.decompiler_input(&work)?;
        let produced = provider.decompile_all(&binary, &work)?;
        decomp.adopt(produced, name);
        let entries = decomp.entries();
        doc.cache_pseudocode(name, &version, &entries)?;
    }

    if args.list {
        return list_decompiled(&doc, &decomp, name, target.json);
    }

    let Some(func) = args.func else {
        anyhow::bail!("say which function with --func, or pass --list to see them all");
    };
    let va = doc.resolve(func)?;
    let Some(result) = decomp.covering(va.raw()) else {
        anyhow::bail!("{name} did not decompile anything covering {va}; --list shows what it did");
    };
    // Rewritten into redbg's naming, so a name read here can be searched for in the
    // listing and vice versa.
    let code = redbg_engine::rewrite_names(&result.code, &|addr| doc.label_at(Va(addr)));
    let title = doc
        .name_at(Va(result.va))
        .unwrap_or(&result.name)
        .to_string();
    // A prototype the user bound to this function is what they worked out it takes; show it
    // above the decompiler's own guess at the arguments.
    let signature = doc
        .signature_at(Va(result.va))
        .map(redbg_model::Prototype::render);

    if target.json {
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "provider": name,
            "version": version,
            "va": format!("{:#x}", result.va),
            "name": title,
            "size": result.size,
            "signature": signature,
            "code": code,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }
    println!("\x1b[2m// {title} \u{b7} {name} {version}\x1b[0m");
    if let Some(sig) = &signature {
        println!("\x1b[2m// signature: {sig}\x1b[0m");
    }
    println!("{code}");
    Ok(())
}

fn list_decompiled(
    doc: &Document,
    decomp: &redbg_engine::Decompilations,
    provider: &str,
    json: bool,
) -> Result<()> {
    let mut rows: Vec<_> = decomp
        .all()
        .map(|d| {
            let name = doc
                .name_at(Va(d.va))
                .map_or_else(|| d.name.clone(), ToString::to_string);
            (d.va, name, d.size, d.code.lines().count())
        })
        .collect();
    rows.sort_by_key(|(va, ..)| *va);

    if json {
        let items: Vec<_> = rows
            .iter()
            .map(|(va, name, size, lines)| {
                serde_json::json!({
                    "va": format!("{va:#x}"), "name": name, "size": size, "lines": lines,
                })
            })
            .collect();
        let body = serde_json::json!({
            "schema": "redbg.v1", "provider": provider, "functions": items,
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }
    let dim = "\x1b[2m";
    let off = "\x1b[0m";
    println!(
        "{dim}{:>18}  {:<40} {:>6} {:>6}{off}",
        "address", "name", "size", "lines"
    );
    for (va, name, size, lines) in &rows {
        println!(
            "{:>18}  {:<40} {:>6} {:>6}",
            format!("{va:#x}"),
            truncate(name, 40),
            size,
            lines
        );
    }
    println!(
        "\n{dim}{} functions decompiled by {provider}{off}",
        rows.len()
    );
    Ok(())
}

/// `redbg extract` — write out what binwalk found embedded.
pub(crate) fn extract(target: &Target<'_>, out: Option<&std::path::Path>) -> Result<()> {
    let doc = load(target)?;
    let files = match out {
        Some(dir) => doc.extract_into(dir)?,
        None => doc.extract()?,
    };

    if target.json {
        let items: Vec<_> = files.iter().map(|p| p.display().to_string()).collect();
        let body = serde_json::json!({"schema": "redbg.v1", "extracted": items});
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }
    if files.is_empty() {
        println!("binwalk extracted nothing");
        return Ok(());
    }
    for path in &files {
        println!("{}", path.display());
    }
    println!("\n\x1b[2m{} file(s)\x1b[0m", files.len());
    Ok(())
}
