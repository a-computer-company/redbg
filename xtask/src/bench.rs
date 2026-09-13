//! Run the benchmarks and record the results.
//!
//! Results are committed under `docs/bench/phase-N.json` so that a regression shows up as a
//! diff in review rather than as a vague sense that the tool got slower (PLAN.md §8).

use anyhow::{Context, Result};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

pub fn run(phase: u8) -> Result<()> {
    let root = crate::repo_root();
    println!("\x1b[1m▸ cargo bench\x1b[0m");
    let status = Command::new(env!("CARGO"))
        .args(["bench", "--workspace"])
        .current_dir(&root)
        .status()
        .context("running cargo bench")?;
    if !status.success() {
        anyhow::bail!("benchmarks failed");
    }
    let results = collect(&root.join("target/criterion"))?;
    if results.is_empty() {
        println!("no criterion results found — nothing recorded");
        return Ok(());
    }
    let out_dir = root.join("docs/bench");
    std::fs::create_dir_all(&out_dir)?;
    let out = out_dir.join(format!("phase-{phase}.json"));
    let mut json = String::from("{\n");
    for (i, (name, ns)) in results.iter().enumerate() {
        let comma = if i + 1 == results.len() { "" } else { "," };
        let _ = writeln!(json, "  \"{name}\": {ns:.1}{comma}");
    }
    json.push_str("}\n");
    std::fs::write(&out, json)?;
    println!(
        "\nrecorded {} measurement(s) → {}",
        results.len(),
        out.display()
    );
    for (name, ns) in &results {
        println!("  {name:<32} {ns:>12.1} ns");
    }
    Ok(())
}

/// Pull the point estimate out of each benchmark's `estimates.json`.
///
/// Criterion's format is stable enough for this one field, and a hand-rolled extraction
/// avoids adding a JSON dependency to a dev tool that needs exactly one number per file.
fn collect(dir: &Path) -> Result<Vec<(String, f64)>> {
    let mut out = Vec::new();
    walk(dir, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn walk(dir: &Path, out: &mut Vec<(String, f64)>) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out)?;
            continue;
        }
        if path.file_name().is_some_and(|n| n == "estimates.json")
            && path.parent().is_some_and(|p| p.ends_with("new"))
        {
            let text = std::fs::read_to_string(&path)?;
            if let (Some(name), Some(ns)) = (bench_name(&path), point_estimate(&text)) {
                out.push((name, ns));
            }
        }
    }
    Ok(())
}

fn bench_name(estimates: &Path) -> Option<String> {
    // .../target/criterion/<group>/<bench>/new/estimates.json — take everything between
    // "criterion" and "new" so grouped and ungrouped benchmarks both read correctly.
    let mut parts: Vec<String> = Vec::new();
    let mut seen_criterion = false;
    for component in estimates.components() {
        let part = component.as_os_str().to_string_lossy();
        if part == "criterion" {
            seen_criterion = true;
            continue;
        }
        if !seen_criterion {
            continue;
        }
        if part == "new" || part == "estimates.json" {
            break;
        }
        parts.push(part.into_owned());
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn point_estimate(json: &str) -> Option<f64> {
    // {"mean":{"confidence_interval":{...},"point_estimate":1.23,...},...}
    let mean = json.find("\"mean\"")?;
    let key = json.get(mean..)?.find("\"point_estimate\"")?;
    let rest = json.get(mean + key + "\"point_estimate\"".len()..)?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find([',', '}'])?;
    rest.get(..end)?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_the_mean_point_estimate() {
        let json = r#"{"mean":{"confidence_interval":{"lower":1.0,"upper":3.0},
                       "point_estimate":2.5,"standard_error":0.1},
                       "median":{"point_estimate":9.9}}"#;
        assert_eq!(point_estimate(json), Some(2.5));
    }

    #[test]
    fn bench_names_drop_the_criterion_and_new_components() {
        let p = Path::new("/repo/target/criterion/addr_contains/new/estimates.json");
        assert_eq!(bench_name(p).as_deref(), Some("addr_contains"));
        let grouped = Path::new("/repo/target/criterion/listing/scroll_back/new/estimates.json");
        assert_eq!(bench_name(grouped).as_deref(), Some("listing/scroll_back"));
    }

    #[test]
    fn malformed_estimates_return_none_rather_than_panicking() {
        assert_eq!(point_estimate(""), None);
        assert_eq!(point_estimate("{\"mean\":{}}"), None);
        assert_eq!(point_estimate("{\"mean\":{\"point_estimate\":}}"), None);
    }
}
