//! `redbg` — a fast terminal UI for reverse engineering.
//!
//! This binary is a thin shell (PLAN.md §3 Law 1): it parses arguments, sets up logging and
//! the panic policy, and hands off. Every capability lives in the engine and is reachable
//! from both the TUI and the CLI.

mod annotate;
mod doctor;
mod inspect;
mod mcp;

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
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

    /// Machine-readable output. Agents should use this (see docs/AGENTS.md).
    #[arg(long, global = true)]
    json: bool,

    /// Which slice of a universal binary to open: `x86_64`, `aarch64`, ...
    #[arg(long, global = true)]
    arch: Option<String>,

    #[command(subcommand)]
    cmd: Option<Cmd>,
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
        /// Most references to return.
        #[arg(long, default_value_t = 256)]
        limit: usize,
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
    },
    /// Dump bytes at an address.
    Bytes {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// Address, symbol, or expression. Defaults to the entry point.
        #[arg(long, short = 'a')]
        at: Option<String>,
        /// How many bytes to read.
        #[arg(long, short = 'n', default_value_t = 256)]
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
        /// Which decompiler. The configured one by default; never silently substituted.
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
    /// Search names, strings, bytes or disassembly.
    ///
    /// A prefix picks the scope: `sym:` `str:` `bytes:` `insn:` `call:`, and `re:` makes
    /// the rest a regex. With no prefix it searches rendered disassembly.
    Search {
        /// The binary to work on.
        binary: std::path::PathBuf,
        /// The query, e.g. `sym:acl`, `bytes:de ad ?? ef`, `re:^b\.(gt|lt)`.
        #[arg(long, short = 'q')]
        query: String,
        /// Where to start scanning disassembly; the rest wraps back to here.
        #[arg(long)]
        from: Option<String>,
        /// Most results to return.
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Scan for embedded files with binwalk, and report entropy.
    Carve {
        /// The binary to work on.
        binary: std::path::PathBuf,
    },
    /// Report which external tools are present and what degrades without each.
    Doctor,
    /// Inspect configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Print a tool manifest describing every command, for an LLM or an MCP client.
    ///
    /// Generated from this binary's own argument definitions, so it is never out of date:
    /// regenerate it after adding a command and the new command is in it, with its doc
    /// comment as its description.
    Mcp {
        /// Print it on one line instead of indented.
        #[arg(long)]
        compact: bool,
    },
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
        Some(Cmd::Functions { binary, filter }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::functions(&t, filter.as_deref())
        }
        Some(Cmd::Strings {
            binary,
            min,
            filter,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::strings(&t, *min, filter.as_deref())
        }
        Some(Cmd::Xrefs {
            binary,
            to,
            from,
            kind,
            limit,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::xrefs(&t, to.as_deref(), from.as_deref(), kind.as_deref(), *limit)
        }
        Some(Cmd::Symbols {
            binary,
            kind,
            filter,
            by_name,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::symbols(&t, kind, filter.as_deref(), *by_name)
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
            limit,
        }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::search(&t, query, from.as_deref(), *limit)
        }
        Some(Cmd::Carve { binary }) => {
            let t = target(binary, cli.arch.as_deref(), cli.json)?;
            inspect::carve(&t)
        }
        Some(Cmd::Doctor) => doctor::run(cli.json),
        Some(Cmd::Mcp { compact }) => mcp::manifest(!compact),
        Some(Cmd::Config { action }) => config(action, cli.json),
        Some(Cmd::Session { action }) => session(action, cli.json),
        None => {
            if let Some(path) = &cli.binary {
                return open(path, cli.arch.as_deref());
            }
            // No arguments: show help rather than an empty screen or an error.
            let _ = Cli::command().print_help();
            println!();
            Ok(())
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
    let workspace =
        redbg_engine::Workspace::open(path, &redbg_engine::LoadOptions { arch, raw: None })?;
    redbg_tui::run(workspace)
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
