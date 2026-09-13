//! Pseudocode providers.
//!
//! A provider is **selected**, never inferred from what happens to be installed (PLAN.md §3
//! Law 9). If the configured decompiler is unavailable, redbg says so and names the setting
//! — it does not quietly produce output from a different tool. Two runs of the same command
//! on the same binary must not disagree, and the user must always know which tool produced
//! what they are reading.

use redbg_model::{ErrorCode, RedbgError, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// One line of C, and the machine addresses it was built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeLine {
    /// 1-based, matching `code.lines()`.
    pub number: u32,
    /// Ascending, and never empty — a line with no address is not recorded at all.
    pub addrs: Vec<u64>,
}

/// One function's decompilation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decompilation {
    pub va: u64,
    /// Bytes covered by the function, as the decompiler sees it.
    ///
    /// Needed to answer "which decompiled function covers this address". Ghidra's function
    /// boundaries do not always coincide with redbg's, so matching on the entry address
    /// alone misses most of them.
    pub size: u64,
    pub name: String,
    pub code: String,
    /// Which line came from which addresses, ascending by line. Empty for a provider that
    /// does not report it, in which case the two panes simply do not follow each other.
    pub lines: Vec<CodeLine>,
}

impl Decompilation {
    /// The line of C to highlight for an address.
    ///
    /// Not every instruction survives into the C — the decompiler folds and reorders — so
    /// this takes the line built from the closest address at or before `va` rather than
    /// insisting on an exact hit and highlighting nothing most of the time.
    #[must_use]
    pub fn line_for(&self, va: u64) -> Option<u32> {
        let mut best: Option<(u64, u32)> = None;
        for line in &self.lines {
            for &addr in &line.addrs {
                if addr <= va && best.is_none_or(|(seen, _)| addr > seen) {
                    best = Some((addr, line.number));
                }
            }
        }
        best.map(|(_, number)| number)
    }

    /// The addresses a line of C was built from.
    #[must_use]
    pub fn addrs_for(&self, line: u32) -> &[u64] {
        self.lines
            .iter()
            .find(|l| l.number == line)
            .map_or(&[], |l| l.addrs.as_slice())
    }
}

/// Every function a provider produced, keyed by address.
pub type Decompiled = BTreeMap<u64, Decompilation>;

/// Something that turns machine code into C.
pub trait Decompiler {
    fn id(&self) -> &'static str;

    /// Why this provider cannot run, if it cannot.
    fn unavailable(&self) -> Option<String>;

    /// Decompile every function in `binary`, writing working files under `work_dir`.
    ///
    /// Whole-binary rather than per-function: the cost here is almost entirely the JVM
    /// starting and Ghidra analysing the program, which is paid once either way. Having
    /// paid it, decompiling everything costs little more than decompiling one thing, and
    /// the result is cached.
    fn decompile_all(&self, binary: &Path, work_dir: &Path) -> Result<Decompiled>;
}

/// Ghidra, driven through `analyzeHeadless`.
#[derive(Clone, Debug)]
pub struct Ghidra {
    install: Option<PathBuf>,
    timeout: std::time::Duration,
}

/// The export script, compiled by Ghidra on the fly.
const EXPORT_SCRIPT: &str = include_str!("../scripts/RedbgExport.java");

impl Ghidra {
    pub fn discover() -> Self {
        Self {
            install: crate::discover::find_ghidra().map(|(p, _)| p),
            timeout: std::time::Duration::from_secs(600),
        }
    }

    #[must_use]
    pub const fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Decompiler for Ghidra {
    fn id(&self) -> &'static str {
        "ghidra"
    }

    fn unavailable(&self) -> Option<String> {
        if self.install.is_some() {
            return None;
        }
        Some(
            "Ghidra was not found. Install it from ghidra-sre.org, or set REDBG_GHIDRA_DIR \
             to its directory."
                .to_string(),
        )
    }

    fn decompile_all(&self, binary: &Path, work_dir: &Path) -> Result<Decompiled> {
        let Some(install) = &self.install else {
            return Err(RedbgError::new(
                ErrorCode::ExternalUnavailable,
                self.unavailable().unwrap_or_default(),
            )
            .with_hint("choose another provider with external.decompiler"));
        };

        std::fs::create_dir_all(work_dir).map_err(|e| RedbgError::from(e).with_path(work_dir))?;
        // Ghidra requires the project directory to exist already, and fails with a bare
        // FileNotFoundException if it does not.
        let project = work_dir.join("project");
        std::fs::create_dir_all(&project).map_err(|e| RedbgError::from(e).with_path(&project))?;

        let scripts = work_dir.join("scripts");
        std::fs::create_dir_all(&scripts).map_err(|e| RedbgError::from(e).with_path(&scripts))?;
        let script_path = scripts.join("RedbgExport.java");
        std::fs::write(&script_path, EXPORT_SCRIPT)
            .map_err(|e| RedbgError::from(e).with_path(&script_path))?;

        let output_path = work_dir.join("decomp.jsonl");
        let _ = std::fs::remove_file(&output_path);

        let headless = crate::discover::analyze_headless(install);
        let status = std::process::Command::new(&headless)
            .arg(&project)
            .arg("redbg")
            .arg("-import")
            .arg(binary)
            .arg("-scriptPath")
            .arg(&scripts)
            .arg("-postScript")
            .arg("RedbgExport.java")
            .arg(&output_path)
            .arg("-deleteProject")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .map_err(|e| {
                RedbgError::new(
                    ErrorCode::ExternalFailed,
                    format!("could not run analyzeHeadless: {e}"),
                )
                .with_path(&headless)
            })?;

        if !output_path.exists() {
            // Ghidra logs a great deal at ERROR level that is not fatal, so the last line
            // is a better summary than the whole stream.
            let stderr = String::from_utf8_lossy(&status.stderr);
            let detail = stderr
                .lines()
                .rev()
                .find(|l| l.contains("ERROR"))
                .unwrap_or("");
            return Err(RedbgError::new(
                ErrorCode::ExternalFailed,
                format!("Ghidra produced no output. {detail}"),
            )
            .with_hint("the full log is in the session's logs directory"));
        }

        let text = std::fs::read_to_string(&output_path)
            .map_err(|e| RedbgError::from(e).with_path(&output_path))?;
        Ok(parse_jsonl(&text))
    }
}

/// Parse the script's JSON-lines output.
///
/// A malformed line is skipped rather than failing the whole run: one function that would
/// not decompile should not cost the user the other nine hundred.
fn parse_jsonl(text: &str) -> Decompiled {
    let mut out = Decompiled::new();
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(va_text) = value.get("va").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Ok(va) = u64::from_str_radix(va_text.trim_start_matches("0x"), 16) else {
            continue;
        };
        let name = value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let code = value
            .get("c")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if code.is_empty() {
            continue;
        }
        let size = value
            .get("size")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        out.insert(
            va,
            Decompilation {
                va,
                size,
                name,
                code,
                lines: parse_line_map(value.get("lines")),
            },
        );
    }
    out
}

/// The `lines` field: `[{"n":4,"a":["100000960","100000964"]}, ...]`.
///
/// Absent for a provider that reports no mapping, and absent from anything cached before
/// redbg asked for one. Both are fine: the panes just stop following each other.
fn parse_line_map(value: Option<&serde_json::Value>) -> Vec<CodeLine> {
    let Some(items) = value.and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(number) = item
            .get("n")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
        else {
            continue;
        };
        let addrs: Vec<u64> = item
            .get("a")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(serde_json::Value::as_str)
                    .filter_map(|t| u64::from_str_radix(t.trim_start_matches("0x"), 16).ok())
                    .collect()
            })
            .unwrap_or_default();
        if !addrs.is_empty() {
            out.push(CodeLine { number, addrs });
        }
    }
    out.sort_by_key(|l| l.number);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn parses_the_script_output() {
        let text = concat!(
            r#"{"va":"01001590","size":16,"name":"helper_a","c":"int helper_a(int x)\n{\n  return x;\n}"}"#,
            "\n",
            r#"{"va":"010015a0","name":"helper_b","c":"int helper_b(void) { return 1; }"}"#,
        );
        let out = parse_jsonl(text);
        assert_eq!(out.len(), 2);
        let a = out.get(&0x0100_1590).unwrap_or_else(|| unreachable!());
        assert_eq!(a.name, "helper_a");
        assert!(a.code.contains("return x;"));
        assert!(
            a.code.contains('\n'),
            "escapes must be decoded, not left literal"
        );
    }

    #[test]
    fn skips_malformed_and_empty_entries() {
        // One bad line must not cost the user every other function.
        let text = concat!(
            "not json at all\n",
            r#"{"va":"zzz","name":"x","c":"y"}"#,
            "\n",
            r#"{"va":"01001590","name":"empty","c":""}"#,
            "\n",
            r#"{"va":"010015a0","name":"good","c":"int f(void){return 0;}"}"#,
        );
        let out = parse_jsonl(text);
        assert_eq!(out.len(), 1, "only the one usable entry");
        assert!(out.contains_key(&0x0100_15a0));
    }

    #[test]
    fn reports_unavailability_with_an_actionable_message() {
        let ghidra = Ghidra {
            install: None,
            timeout: std::time::Duration::from_secs(1),
        };
        let message = ghidra.unavailable().unwrap_or_default();
        assert!(
            message.contains("REDBG_GHIDRA_DIR"),
            "must say how to fix it: {message}"
        );

        let err = ghidra
            .decompile_all(Path::new("/bin/ls"), Path::new("/tmp"))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ExternalUnavailable);
        // Law 9: it names the setting rather than falling back to another tool.
        assert!(
            err.hint()
                .unwrap_or_default()
                .contains("external.decompiler")
        );
    }

    #[test]
    fn an_installed_ghidra_reports_available() {
        let ghidra = Ghidra::discover();
        if ghidra.install.is_some() {
            assert!(ghidra.unavailable().is_none());
        }
    }
}
