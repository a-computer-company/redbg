//! `redbg` — a fast terminal UI for reverse engineering.
//!
//! This binary is a thin shell (PLAN.md §3 Law 1): it parses arguments, sets up logging and
//! the panic policy, and hands off. Every capability lives in the engine and is reachable
//! from both the TUI and the CLI.

mod agents;
mod annotate;
mod doctor;
mod inspect;
mod types;

use anyhow::Result;
use clap::{Parser, Subcommand};
use redbg_session::{Config, Store};

#[derive(Parser)]
#[command(
    name = "redbg",
    version,
    about = "A fast terminal UI for reverse engineering",
    long_about = None,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Binary to open in the TUI.
    binary: Option<std::path::PathBuf>,

    /// Log to stderr as well as to the session log.
    #[arg(long, short, global = true)]
    verbose: bool,

    /// Machine-readable output. Agents should use this (see `--agents-read-this`).
    #[arg(long, global = true)]
    json: bool,

    /// Print what redbg is and how to drive it, for an agent that has not seen it before.
    #[arg(long)]
    agents_read_this: bool,

    /// Which slice of a universal binary to open: `x86_64`, `aarch64`, ...
    #[arg(long, global = true)]
    arch: Option<String>,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

/// Paging, shared by every command that prints a list.
#[derive(clap::Args, Clone, Copy, Debug)]
struct PageArgs {
    /// Skip this many entries before printing.
    #[arg(long, default_value_t = 0, global = true)]
    offset: usize,
    /// Print at most this many entries. `0` prints all of them.
    #[arg(long)]
    limit: Option<usize>,
}

impl PageArgs {
    /// `default_limit` is what the command uses when the caller says nothing; `0` there
    /// means the command prints everything unless asked not to.
    fn page(self, default_limit: usize) -> inspect::Page {
        inspect::Page {
            offset: self.offset,
            limit: self.limit.unwrap_or(default_limit),
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Show a binary's format, architecture, entry point and sections.
    Info {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Which slice of a universal binary to read: `x86_64`, `aarch64`, ...
        #[arg(long)]
        arch: Option<String>,
    },
    /// Disassemble instructions.
    Disasm {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Where to start: an address, a symbol, a section name, or `entry`.
        #[arg(long, short = 'a')]
        at: Option<String>,
        /// How many instructions to decode.
        #[arg(long, short = 'n', default_value_t = 32)]
        count: usize,
        /// Show raw instruction bytes.
        #[arg(long, short = 'b')]
        bytes: bool,
        /// Which slice of a universal binary to open: `x86_64`, `aarch64`, ...
        #[arg(long)]
        arch: Option<String>,
    },
    /// List discovered functions, with cross-reference counts.
    Functions {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Only functions whose name contains this.
        #[arg(long)]
        filter: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// List extracted strings.
    Strings {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Shortest run of printable characters to report.
        #[arg(long, default_value_t = 4)]
        min: usize,
        /// Only strings containing this.
        #[arg(long)]
        filter: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// List cross-references, in either direction.
    Xrefs {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// What references this address, symbol, or function.
        #[arg(long, short = 't', conflicts_with = "from")]
        to: Option<String>,
        /// What this address references. For a function entry this is the whole body's
        /// outgoing references, which is what "this function calls" means.
        #[arg(long, short = 'f')]
        from: Option<String>,
        /// Only references of this kind: call, jump, read, write, pointer.
        #[arg(long, short = 'k')]
        kind: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// List imported and exported symbols.
    Symbols {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Only imports, or only exports. Both by default.
        #[arg(long, value_parser = ["import", "export", "all"], default_value = "all")]
        kind: String,
        /// Only symbols whose name contains this.
        #[arg(long)]
        filter: Option<String>,
        /// Sort by name instead of by address.
        #[arg(long)]
        by_name: bool,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Dump bytes at an address.
    Bytes {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Address, symbol, or expression. Defaults to the entry point.
        #[arg(long, short = 'a')]
        at: Option<String>,
        /// How many bytes to read.
        #[arg(long, short = 'n', alias = "count", default_value_t = 256)]
        len: usize,
        /// `hex` is a dump with ASCII, `raw` writes the bytes themselves to stdout, `c` and
        /// `rust` emit a source literal ready to paste.
        #[arg(long, value_parser = ["hex", "raw", "c", "rust"], default_value = "hex")]
        format: String,
        /// Bytes per row in the hex dump.
        #[arg(long, default_value_t = 16)]
        width: usize,
    },
    /// View, add and remove bookmarks.
    Bookmark {
        #[command(subcommand)]
        action: MarkAction,
    },
    /// View, set and remove comments.
    Comment {
        #[command(subcommand)]
        action: MarkAction,
    },
    /// View, set and remove the names you have given addresses.
    ///
    /// Removing a name restores whatever redbg called the address before it.
    Name {
        #[command(subcommand)]
        action: MarkAction,
    },
    /// Decompile to pseudocode, using the cache when it is warm.
    Decompile {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Only the function covering this address, symbol, or expression.
        #[arg(long, short = 'f')]
        func: Option<String>,
        /// Which decompiler: `ghidra` or `ida`. The configured one by default, and never
        /// silently substituted.
        #[arg(long)]
        provider: Option<String>,
        /// Decompile again even if the session has a cached answer.
        #[arg(long)]
        refresh: bool,
        /// List what is decompiled instead of printing code.
        #[arg(long)]
        list: bool,
    },
    /// Extract the files binwalk found embedded in a binary.
    Extract {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Where to put them. Defaults to the session's `extracted` directory.
        #[arg(long, short = 'o')]
        out: Option<std::path::PathBuf>,
    },
    /// Search names, strings, bytes, disassembly or cached pseudocode.
    ///
    /// A prefix picks the scope: `sym:` `str:` `bytes:` `insn:` `imm:` `reg:` `pseudo:`
    /// `call:`. After it, `re:` makes the rest a regex and `fuzzy:` matches the characters
    /// in order without needing them adjacent. With no prefix it searches rendered
    /// disassembly.
    Search {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// The query, e.g. `sym:fuzzy:gtsz`, `imm:0x1000`, `reg:rdi`, `bytes:de ad ?? ef`.
        #[arg(long, short = 'q')]
        query: String,
        /// Where to start scanning disassembly; the rest wraps back to here.
        #[arg(long)]
        from: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Scan for embedded files with binwalk, and report entropy.
    Carve {
        /// The binary to work on.
        binary: std::path::PathBuf,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Report which external tools are present and what degrades without each.
    Doctor,
    /// Write the analysis manifest: the binary's identity and the tools and versions that
    /// produced its analysis, so a result can be reproduced or compared.
    Manifest {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Which slice of a universal binary to read: `x86_64`, `aarch64`, ...
        #[arg(long)]
        arch: Option<String>,
    },
    /// Recover language-runtime metadata: Objective-C classes and methods, Swift types, Go
    /// build info, and which languages the binary was built from.
    Runtime {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Which slice of a universal binary to read: `x86_64`, `aarch64`, ...
        #[arg(long)]
        arch: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Diff two binaries by function shape: what was added, removed, renamed, or changed.
    Diff {
        /// The old (or first) binary.
        old: std::path::PathBuf,
        /// The new (or second) binary.
        new: std::path::PathBuf,
        /// Which slice to read from each, if they are universal binaries.
        #[arg(long)]
        arch: Option<String>,
        /// Also decompile each changed function and show a line diff of the pseudocode.
        #[arg(long)]
        decompile: bool,
        /// Lines of unchanged context to keep around each change.
        #[arg(long, default_value_t = 2)]
        context: usize,
    },
    /// Define, apply, and overlay reconstructed types (structs, typedefs, prototypes).
    Type {
        #[command(subcommand)]
        action: TypeAction,
    },
    /// Choose which tools redbg uses, and save them as the default for every session.
    ///
    /// Runs by itself the first time the interface is opened. It is interactive, so no
    /// other command ever starts it: an agent driving redbg must never meet a prompt.
    Setup,
    /// Inspect configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// List every command redbg offers, from the one registry the CLI and TUI share.
    Commands,
    /// Inspect the session store.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
}

/// Bookmarks, comments and names differ only in what the text means, so they take the same
/// arguments. `set` creates or replaces; `rm` removes, which for a name restores whatever
/// redbg called the address before it.
#[derive(Subcommand)]
enum MarkAction {
    /// List them, in address order.
    #[command(alias = "ls")]
    List {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Only ones whose text contains this.
        #[arg(long)]
        filter: Option<String>,
    },
    /// Create or replace one.
    #[command(alias = "add")]
    Set {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Address, symbol, or expression such as `main+0x10`.
        #[arg(long, short = 'a')]
        at: String,
        /// The label, the comment body, or the new name.
        #[arg(long, short = 't')]
        text: String,
    },
    /// Remove one.
    #[command(aliases = ["remove", "delete", "del"])]
    Rm {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Address, symbol, or expression such as `main+0x10`.
        #[arg(long, short = 'a')]
        at: String,
    },
}

/// Types are defined once and then applied to addresses; the definitions and applications
/// both live in the session, so they persist and are shared with the TUI.
#[derive(Subcommand)]
enum TypeAction {
    /// Define or replace a type from a compact declaration.
    ///
    /// `"struct Foo { u32 count; ptr items; }"`, `"typedef Handle = u64;"`, or
    /// `"fn parse(char *input, u32 len) -> i32;"`.
    Add {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// The declaration, quoted.
        def: String,
    },
    /// List defined types and where they are applied.
    #[command(alias = "ls")]
    List {
        /// The binary to work on.
        binary: std::path::PathBuf,
    },
    /// Show one type's field layout.
    Show {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// The type name.
        name: String,
    },
    /// Remove a defined type.
    #[command(aliases = ["remove", "delete", "del"])]
    Rm {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// The type name.
        name: String,
    },
    /// Apply a type at an address, so its shape can be overlaid there.
    Apply {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// The type name.
        name: String,
        /// Address, symbol, or expression such as `main+0x10`.
        #[arg(long, short = 'a')]
        at: String,
    },
    /// Bind a function prototype to a function, so its signature shows with its pseudocode.
    Sig {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// The prototype's name, as declared with `type add "fn name(...) -> ret;"`.
        name: String,
        /// The function: address, symbol, or expression.
        #[arg(long, short = 'a')]
        at: String,
    },
    /// Follow a register from an address, naming every struct field the code touches.
    ///
    /// The propagation step: say which struct a register points at, and read back the
    /// field names behind each `[reg + offset]` the function uses.
    Trace {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// The struct the register points at.
        name: String,
        /// Where to start: address, symbol, or expression.
        #[arg(long, short = 'a')]
        at: String,
        /// The register holding the pointer, spelled as the disassembly spells it.
        #[arg(long, short = 'r')]
        reg: String,
        /// How many instructions to follow at most.
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Overlay a type on memory at an address, reading each field's current value.
    ///
    /// With `--as`, overlay that type; without it, use the type already applied there.
    At {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Address, symbol, or expression.
        #[arg(long, short = 'a')]
        at: String,
        /// Overlay this type instead of the one applied at the address.
        #[arg(long = "as")]
        as_type: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Print the effective configuration, after file and environment overrides.
    Print,
    /// Print where the configuration file is looked for.
    Path,
}

#[derive(Subcommand)]
enum SessionAction {
    /// List existing sessions, newest first.
    Ls,
    /// Print the store root.
    Path,
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();

    // Install before anything can panic, and before the terminal is touched.
    redbg_tui::install_panic_hook(crash_dir());
    init_logging(cli.verbose);

    match run(&cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            report_error(&e, cli.json);
            std::process::ExitCode::from(exit_status(&e))
        }
    }
}

/// One arm per command, which is what a dispatcher is. Splitting it would only move the
/// arms somewhere else and put a hop between the command and what it calls.
#[allow(clippy::too_many_lines)]
fn run(cli: &Cli) -> Result<()> {
    // Before anything else: it takes no binary and answers "what is this thing".
    if cli.agents_read_this {
        agents::orientation();
        return Ok(());
    }
    match &cli.cmd {
        Some(Cmd::Info { binary, arch }) => {
            let target = target(binary, arch.as_deref(), cli.json)?;
            inspect::info(&target)
        }
        Some(Cmd::Disasm {
            binary,
            at,
            count,
            bytes,
            arch,
        }) => {
            let target = target(binary, arch.as_deref(), cli.json)?;
            let args = inspect::DisasmArgs {
                at: at.as_deref(),
                count: *count,
                bytes: *bytes,
            };
            inspect::disasm(&target, &args)
        }
        Some(Cmd::Functions {
            binary,
            filter,
            page,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::functions(&t, filter.as_deref(), page.page(0))
        }
        Some(Cmd::Strings {
            binary,
            min,
            filter,
            page,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::strings(&t, *min, filter.as_deref(), page.page(0))
        }
        Some(Cmd::Xrefs {
            binary,
            to,
            from,
            kind,
            page,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::xrefs(
                &t,
                to.as_deref(),
                from.as_deref(),
                kind.as_deref(),
                page.page(256),
            )
        }
        Some(Cmd::Symbols {
            binary,
            kind,
            filter,
            by_name,
            page,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::symbols(&t, kind, filter.as_deref(), *by_name, page.page(0))
        }
        Some(Cmd::Bytes {
            binary,
            at,
            len,
            format,
            width,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::bytes(&t, at.as_deref(), *len, format, *width)
        }
        Some(Cmd::Bookmark { action }) => {
            annotate::run(action, redbg_model::MarkKind::Bookmark, cli)
        }
        Some(Cmd::Comment { action }) => annotate::run(action, redbg_model::MarkKind::Comment, cli),
        Some(Cmd::Name { action }) => annotate::run(action, redbg_model::MarkKind::Name, cli),
        Some(Cmd::Decompile {
            binary,
            func,
            provider,
            refresh,
            list,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            let args = inspect::DecompileArgs {
                func: func.as_deref(),
                provider: provider.as_deref(),
                refresh: *refresh,
                list: *list,
            };
            inspect::decompile(&t, &args)
        }
        Some(Cmd::Extract { binary, out }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::extract(&t, out.as_deref())
        }
        Some(Cmd::Search {
            binary,
            query,
            from,
            page,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::search(&t, query, from.as_deref(), page.page(200))
        }
        Some(Cmd::Carve { binary, page }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::carve(&t, page.page(0))
        }
        Some(Cmd::Doctor) => doctor::run(cli.json),
        Some(Cmd::Commands) => commands(cli.json),
        Some(Cmd::Manifest { binary, arch }) => {
            let target = target(binary, arch.as_deref(), cli.json)?;
            inspect::manifest(&target)
        }
        Some(Cmd::Runtime { binary, arch, page }) => {
            let target = target(binary, arch.as_deref(), cli.json)?;
            inspect::runtime(&target, page.page(30))
        }
        Some(Cmd::Diff {
            old,
            new,
            arch,
            decompile,
            context,
        }) => {
            let a = target(old, arch.as_deref(), cli.json)?;
            let b = target(new, arch.as_deref(), cli.json)?;
            inspect::diff(&a, &b, *decompile, *context)
        }
        Some(Cmd::Type { action }) => types::run(action, cli),
        Some(Cmd::Setup) => setup(),
        Some(Cmd::Config { action }) => config(action, cli.json),
        Some(Cmd::Session { action }) => session(action, cli.json),
        None => {
            if let Some(path) = &cli.binary {
                return open(path, cli.arch.as_deref());
            }
            // No arguments: the picker, not the help. Someone who typed `redbg` wants to
            // open a binary, and the directory they are standing in is where it is.
            browse(cli.arch.as_deref())
        }
    }
}

/// Build the target for an inspection command, rejecting a bad `--arch` up front rather
/// than after the file has been read.
fn target<'a>(
    binary: &'a std::path::Path,
    arch: Option<&str>,
    json: bool,
) -> Result<inspect::Target<'a>> {
    let arch = match arch {
        Some(text) => Some(
            inspect::parse_arch(text)
                .ok_or_else(|| anyhow::anyhow!("unknown architecture {text:?}"))?,
        ),
        None => None,
    };
    Ok(inspect::Target {
        path: binary,
        arch,
        json,
    })
}

fn open(path: &std::path::Path, arch: Option<&str>) -> Result<()> {
    if !path.exists() {
        anyhow::bail!("no such file: {}", path.display());
    }
    let arch = match arch {
        Some(text) => Some(
            inspect::parse_arch(text)
                .ok_or_else(|| anyhow::anyhow!("unknown architecture {text:?}"))?,
        ),
        None => None,
    };
    redbg_tui::open_and_run(path, &redbg_engine::LoadOptions { arch, raw: None })
}

/// `redbg` with nothing to open: start at the picker.
fn browse(arch: Option<&str>) -> Result<()> {
    let arch = match arch {
        Some(text) => Some(
            inspect::parse_arch(text)
                .ok_or_else(|| anyhow::anyhow!("unknown architecture {text:?}"))?,
        ),
        None => None,
    };
    redbg_tui::browse_and_run(&redbg_engine::LoadOptions { arch, raw: None })
}

/// `redbg commands` — the shared command catalogue, so a person or an agent can enumerate
/// redbg's capabilities from the same source the TUI palette reads.
fn commands(json: bool) -> Result<()> {
    let all = redbg_engine::registry::commands();
    if json {
        let items: Vec<_> = all
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.id, "title": c.title, "summary": c.summary,
                    "category": c.category.as_str(), "agent": c.agent,
                    "needs_binary": c.needs_binary,
                    "args": c.args.iter().map(|a| serde_json::json!({
                        "name": a.name, "kind": a.kind, "required": a.required,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"schema":"redbg.v1","commands":items})
            )?
        );
        return Ok(());
    }
    let dim = "\x1b[2m";
    let bold = "\x1b[1m";
    let off = "\x1b[0m";
    let mut last = "";
    for c in all {
        let cat = c.category.as_str();
        if cat != last {
            println!("\n{bold}{cat}{off}");
            last = cat;
        }
        println!("  {:<16} {dim}{}{off}", c.id, c.summary);
    }
    Ok(())
}

/// `redbg setup` — choose the tools, and write them where every later session reads them.
fn setup() -> Result<()> {
    // A config that will not parse is reported rather than silently replaced by defaults:
    // saving over it would throw away settings the user still has.
    let config = Config::load()?;
    if matches!(redbg_tui::setup::run(config)?, redbg_tui::Outcome::Skipped) {
        println!("redbg: nothing changed");
    }
    Ok(())
}

fn config(action: &ConfigAction, json: bool) -> Result<()> {
    match action {
        ConfigAction::Print => {
            let cfg = Config::load()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg)?);
            } else {
                print!("{}", cfg.to_toml()?);
            }
        }
        ConfigAction::Path => {
            let path = Config::default_path()
                .ok_or_else(|| anyhow::anyhow!("cannot determine the home directory"))?;
            let exists = path.exists();
            if json {
                println!(
                    "{}",
                    serde_json::json!({"schema": "redbg.v1", "config_path": path, "exists": exists})
                );
            } else {
                println!(
                    "{}{}",
                    path.display(),
                    if exists { "" } else { "  (not present)" }
                );
            }
        }
    }
    Ok(())
}

fn session(action: &SessionAction, json: bool) -> Result<()> {
    let store = Store::discover()?;
    match action {
        SessionAction::Ls => {
            let sessions = store.list()?;
            if json {
                let ids: Vec<&str> = sessions
                    .iter()
                    .map(redbg_session::SessionId::as_str)
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({"schema": "redbg.v1", "sessions": ids})
                );
            } else if sessions.is_empty() {
                println!("no sessions yet — open a binary to create one");
            } else {
                for id in &sessions {
                    println!("{id}");
                }
            }
        }
        SessionAction::Path => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"schema": "redbg.v1", "store": store.root()})
                );
            } else {
                println!("{}", store.root().display());
            }
        }
    }
    Ok(())
}

/// Where crash reports go when no session is open yet.
fn crash_dir() -> Option<std::path::PathBuf> {
    Store::discover().ok().map(|s| s.root().join("logs"))
}

/// Logging goes to a file by default.
///
/// Writing to stdout or stderr while the alternate screen is active corrupts the display,
/// so stderr logging is opt-in via `--verbose` and is intended for CLI runs.
fn init_logging(verbose: bool) {
    use tracing_subscriber::{EnvFilter, fmt};
    let filter = EnvFilter::try_from_env("REDBG_LOG")
        .unwrap_or_else(|_| EnvFilter::new(if verbose { "info" } else { "warn" }));
    if verbose {
        let _ = fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    } else {
        // Until a session exists there is nowhere durable to log; drop records rather than
        // risk writing escape-sequence-corrupting output to a terminal.
        let _ = fmt()
            .with_env_filter(filter)
            .with_writer(std::io::sink)
            .try_init();
    }
}

fn report_error(e: &anyhow::Error, json: bool) {
    if json {
        let body = serde_json::json!({
            "schema": "redbg.v1",
            "error": { "code": code_of(e), "message": format!("{e}") }
        });
        eprintln!("{body}");
    } else {
        eprintln!("\x1b[31merror\x1b[0m: {e}");
        if let Some(hint) = e
            .downcast_ref::<redbg_model::RedbgError>()
            .and_then(redbg_model::RedbgError::hint)
        {
            eprintln!("  \x1b[2mhint: {hint}\x1b[0m");
        }
    }
}

fn code_of(e: &anyhow::Error) -> String {
    e.downcast_ref::<redbg_model::RedbgError>()
        .map_or_else(|| "io".to_string(), |r| r.code().to_string())
}

fn exit_status(e: &anyhow::Error) -> u8 {
    let status = e
        .downcast_ref::<redbg_model::RedbgError>()
        .map_or(1, redbg_model::RedbgError::exit_status);
    u8::try_from(status).unwrap_or(1)
}

#[cfg(test)]
mod registry_parity {
    //! The registry only earns its keep if drift from it fails the build. The CLI's clap
    //! tree and the registry must list the same commands, and only the commands that block
    //! on a terminal may be kept from an agent.
    use super::*;
    use clap::CommandFactory as _;
    use std::collections::BTreeSet;

    fn cli_leaf_ids() -> BTreeSet<String> {
        fn walk(cmd: &clap::Command, path: &[String], out: &mut BTreeSet<String>) {
            let mut here = path.to_vec();
            here.push(cmd.get_name().to_string());
            let children: Vec<&clap::Command> = cmd
                .get_subcommands()
                .filter(|c| c.get_name() != "help")
                .collect();
            if children.is_empty() {
                if let Some(tail) = here.get(1..) {
                    out.insert(tail.join("_"));
                }
            } else {
                for c in children {
                    walk(c, &here, out);
                }
            }
        }
        let mut out = BTreeSet::new();
        let root = Cli::command();
        for c in root.get_subcommands().filter(|c| c.get_name() != "help") {
            walk(c, &["redbg".to_string()], &mut out);
        }
        out
    }

    fn registry_ids() -> BTreeSet<String> {
        redbg_engine::registry::commands()
            .iter()
            .map(|c| c.id.to_string())
            .collect()
    }

    #[test]
    fn every_cli_command_is_registered_and_vice_versa() {
        let cli = cli_leaf_ids();
        let registry = registry_ids();
        assert!(
            cli == registry,
            "CLI and registry disagree:\n  only in CLI: {:?}\n  only in registry: {:?}",
            cli.difference(&registry).collect::<Vec<_>>(),
            registry.difference(&cli).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn only_interactive_commands_are_withheld_from_agents() {
        // `setup` blocks on a terminal; everything else returns and exits, so everything
        // else belongs in what `--agents-read-this` prints.
        let expected: BTreeSet<String> = cli_leaf_ids()
            .into_iter()
            .filter(|id| id != "setup")
            .collect();
        let offered: BTreeSet<String> = redbg_engine::registry::agent_ids()
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(offered, expected, "registry agent flags vs. the CLI tree");
    }
}
