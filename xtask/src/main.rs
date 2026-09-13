//! Repository automation.
//!
//! `cargo xtask <command>` — see PLAN.md Phase 0. Everything here is a development tool;
//! nothing in `xtask` ships to users.

mod bench;
mod ci;
mod doctor;
mod fixtures;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "xtask", about = "redbg repository automation", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the full check suite: fmt, clippy, tests, dependency direction, docs freshness.
    Ci {
        /// Skip the slower steps (tests, deny) for a quick local loop.
        #[arg(long)]
        fast: bool,
    },
    /// Report which external tools are present and what degrades without each.
    Doctor,
    /// Build the test fixtures into tests/fixtures/.
    Fixtures {
        /// Rebuild even if the fixture already exists.
        #[arg(long)]
        force: bool,
    },
    /// Run the criterion benchmarks and record results under docs/bench/.
    Bench {
        /// Which phase's results file to write.
        #[arg(long, default_value_t = 0)]
        phase: u8,
    },
    /// Regenerate docs/KEYMAP.md, docs/CLI.md and docs/SCHEMA.md from the command registry.
    Docs {
        /// Fail instead of writing if the generated docs are out of date.
        #[arg(long)]
        check: bool,
    },
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::Ci { fast } => ci::run(fast),
        Cmd::Doctor => doctor::run(),
        Cmd::Fixtures { force } => fixtures::run(force),
        Cmd::Bench { phase } => bench::run(phase),
        Cmd::Docs { check } => docs(check),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("\x1b[31merror\x1b[0m: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// An honest placeholder. A stub that silently succeeds is worse than one that says what it
/// is waiting for, because CI would go green over nothing.
fn not_yet(what: &str, when: &str) {
    println!("xtask {what}: not implemented yet — {when}.");
}

pub fn docs(check: bool) -> Result<()> {
    if !check {
        // Until the command registry exists (Phase 1) there is nothing to generate, so
        // there is nothing that can be stale either.
        not_yet("docs", "generation needs the command registry from Phase 1");
    }
    Ok(())
}

/// Repository root, derived from this crate's manifest rather than the current directory.
#[must_use]
pub fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf()
}
