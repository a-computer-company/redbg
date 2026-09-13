//! The check suite. `cargo xtask ci` must be green before any phase is called done.

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

pub fn run(fast: bool) -> Result<()> {
    let root = crate::repo_root();
    step("fmt", &["fmt", "--all", "--check"], &root)?;
    step(
        "clippy",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        &root,
    )?;
    if !fast {
        step("test", &["test", "--workspace"], &root)?;
    }
    dependency_direction(&root)?;
    supply_chain(&root, fast)?;
    crate::docs(true)?;
    println!("\n\x1b[32mci: all checks passed\x1b[0m");
    Ok(())
}

/// Licence and advisory audit.
///
/// `cargo-deny` is not installed by default. Skipping it is announced rather than silent:
/// a check that quietly does not run is worse than no check at all, because the green tick
/// says otherwise (PLAN.md §3 Law 9).
fn supply_chain(root: &Path, fast: bool) -> Result<()> {
    println!("\x1b[1m▸ supply chain\x1b[0m");
    if fast {
        println!("  skipped (--fast)");
        return Ok(());
    }
    if redbg_extern::which("cargo-deny").is_none() {
        println!(
            "  \x1b[33mskipped\x1b[0m: cargo-deny is not installed (cargo install cargo-deny)"
        );
        return Ok(());
    }
    let status = Command::new(env!("CARGO"))
        .args(["deny", "check"])
        .current_dir(root)
        .status()
        .context("running cargo deny")?;
    if !status.success() {
        anyhow::bail!("cargo deny found problems");
    }
    Ok(())
}

/// Dependency-table keys from `[dependencies]` only.
///
/// `[dev-dependencies]` is deliberately excluded: a test may legitimately reach across the
/// layering — `redbg-disasm`'s differential test loads real binaries through
/// `redbg-binfmt` — because none of it ships. Treating those as violations would push tests
/// towards weaker fixtures, which is the opposite of what the rule is protecting.
fn real_dependencies(manifest: &str) -> Vec<String> {
    let mut deps = Vec::new();
    let mut in_deps = false;
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            // Also covers `[target.'cfg(..)'.dependencies]`.
            in_deps = trimmed == "[dependencies]" || trimmed.ends_with(".dependencies]");
            continue;
        }
        if !in_deps || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, _)) = trimmed.split_once('=') {
            deps.push(key.trim().to_string());
        }
    }
    deps
}

fn step(name: &str, args: &[&str], root: &Path) -> Result<()> {
    println!("\x1b[1m▸ {name}\x1b[0m");
    let status = Command::new(env!("CARGO"))
        .args(args)
        .current_dir(root)
        .status()
        .with_context(|| format!("running cargo {name}"))?;
    if !status.success() {
        anyhow::bail!("{name} failed");
    }
    Ok(())
}

/// PLAN.md §4: dependencies point strictly downward. This is mechanically enforced rather
/// than left to review, because the one thing that reliably destroys this architecture is a
/// frontend reaching past the engine into an analysis crate (Law 1).
fn dependency_direction(root: &Path) -> Result<()> {
    println!("\x1b[1m▸ dependency direction\x1b[0m");

    // Lower number = lower layer. A crate may depend only on strictly lower layers.
    let layer: BTreeMap<&str, u8> = [
        ("redbg-model", 0),
        ("redbg-binfmt", 1),
        ("redbg-disasm", 1),
        ("redbg-index", 1),
        ("redbg-session", 1),
        ("redbg-extern", 1),
        ("redbg-analysis", 2),
        ("redbg-engine", 3),
        ("redbg-tui", 4),
        ("redbg-cli", 5),
    ]
    .into_iter()
    .collect();

    let mut violations = Vec::new();
    for (name, &self_layer) in &layer {
        let manifest = root.join("crates").join(name).join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest)
            .with_context(|| format!("reading {}", manifest.display()))?;
        for dep in real_dependencies(&text) {
            let Some(&dep_layer) = layer.get(dep.as_str()) else {
                continue;
            };
            if dep_layer >= self_layer {
                violations.push(format!(
                    "{name} (layer {self_layer}) depends on {dep} (layer {dep_layer})"
                ));
            }
        }
    }

    // redbg-tui must not reach past the engine, even sideways within its own layer.
    let tui = root.join("crates/redbg-tui/Cargo.toml");
    if let Ok(text) = std::fs::read_to_string(tui) {
        for dep in real_dependencies(&text) {
            if matches!(
                dep.as_str(),
                "redbg-binfmt" | "redbg-disasm" | "redbg-analysis" | "redbg-index"
            ) {
                violations.push(format!(
                    "redbg-tui depends on {dep}: frontends go through redbg-engine (Law 1)"
                ));
            }
        }
    }

    if violations.is_empty() {
        println!("  ok");
        Ok(())
    } else {
        for v in &violations {
            eprintln!("  \x1b[31m✗\x1b[0m {v}");
        }
        anyhow::bail!("{} dependency direction violation(s)", violations.len())
    }
}
