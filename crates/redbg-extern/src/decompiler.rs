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

/// Which functions matter most, for a run that reports as it goes.
///
/// Analysis is paid once and decompiling everything is still worth doing — but the order it
/// happens in decides how long someone waits to read the one function they are looking at.
/// On a 400-function binary, IDA is ready to decompile after a second and takes fifteen more
/// to work through the list; the function under the cursor belongs at the front of it.
#[derive(Clone, Debug, Default)]
pub struct Plan<'a> {
    /// Entry addresses to decompile before anything else, most wanted first.
    pub first: &'a [u64],
}

/// What a streaming run reports as it goes.
#[derive(Clone, Debug)]
pub enum Produced {
    /// How many functions the run will attempt, sent once before the first of them.
    ///
    /// The provider knows this exactly — it has the list in hand before it starts — which
    /// is the only way a progress bar here can mean anything. Nothing else in the process
    /// can count them: redbg's own function total is arrived at differently and disagrees.
    Total(usize),
    /// One finished function.
    Function(Box<Decompilation>),
}

/// Something that turns machine code into C.
pub trait Decompiler {
    fn id(&self) -> &'static str;

    /// Why this provider cannot run, if it cannot.
    fn unavailable(&self) -> Option<String>;

    /// Decompile every function in `binary`, handing each one back as it is finished.
    ///
    /// Whole-binary rather than per-function: the cost here is almost entirely the tool
    /// starting and analysing the program, which is paid once either way. Having paid it,
    /// decompiling everything costs little more, and the result is cached.
    ///
    /// Reporting as it goes rather than at the end, because those are very different waits.
    /// The tool writes one JSON record per function as it finishes; this reads them while
    /// the process is still running, so the pane can show a function seconds after the
    /// analysis rather than minutes later when the last one is done.
    fn decompile_streaming(
        &self,
        binary: &Path,
        work_dir: &Path,
        plan: &Plan<'_>,
        out: &mut dyn FnMut(Produced),
    ) -> Result<()>;

    /// Everything, collected. What a one-shot command wants, having nothing to show early.
    fn decompile_all(&self, binary: &Path, work_dir: &Path) -> Result<Decompiled> {
        let mut all = Decompiled::new();
        self.decompile_streaming(binary, work_dir, &Plan::default(), &mut |p| {
            if let Produced::Function(d) = p {
                all.insert(d.va, *d);
            }
        })?;
        Ok(all)
    }
}

/// How often the output file is checked while the tool runs.
///
/// A function takes tens of milliseconds, so this adds no perceptible latency, and polling a
/// file this rarely costs nothing next to the decompiler it is watching.
const PUMP_EVERY: std::time::Duration = std::time::Duration::from_millis(100);

/// Reads whole JSON records from a file another process is still appending to.
///
/// A partial last line is normal — the writer is mid-record — so the remainder is held back
/// until its newline arrives rather than being parsed as a truncated record.
struct JsonlTail {
    path: PathBuf,
    offset: u64,
    partial: String,
    /// The provider's own report that it could not run at all, if it made one.
    error: Option<String>,
}

impl JsonlTail {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            offset: 0,
            partial: String::new(),
            error: None,
        }
    }

    /// Deliver every complete record written since the last call.
    fn pump(&mut self, out: &mut dyn FnMut(Produced)) {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut file) = std::fs::File::open(&self.path) else {
            return; // not created yet; the tool is still analysing
        };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return;
        }
        let mut fresh = Vec::new();
        let Ok(read) = file.read_to_end(&mut fresh) else {
            return;
        };
        self.offset = self.offset.saturating_add(read as u64);
        self.partial.push_str(&String::from_utf8_lossy(&fresh));

        while let Some(end) = self.partial.find('\n') {
            let line = self.partial.get(..end).unwrap_or_default().to_string();
            self.partial.drain(..=end);
            if let Some(message) = record_error(&line) {
                self.error = Some(message);
            } else if let Some(total) = record_total(&line) {
                out(Produced::Total(total));
            } else if let Some(one) = parse_record(&line) {
                out(Produced::Function(Box::new(one)));
            }
        }
    }
}

/// Run a provider's process, delivering functions as its output file grows.
///
/// The child's stderr goes to a file rather than a pipe: Ghidra writes a great deal of it,
/// and a pipe nobody is draining fills up and stops the process that is filling it.
fn stream_process(
    mut command: std::process::Command,
    output_path: &Path,
    stderr_path: &Path,
    timeout: std::time::Duration,
    out: &mut dyn FnMut(Produced),
) -> Result<Option<String>> {
    let log = std::fs::File::create(stderr_path)
        .map_err(|e| RedbgError::from(e).with_path(stderr_path))?;
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(log))
        .spawn()
        .map_err(|e| {
            RedbgError::new(
                ErrorCode::ExternalFailed,
                format!("could not start the decompiler: {e}"),
            )
        })?;

    let mut tail = JsonlTail::new(output_path);
    let started = std::time::Instant::now();
    loop {
        tail.pump(out);
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(e) => {
                return Err(RedbgError::new(
                    ErrorCode::ExternalFailed,
                    format!("lost track of the decompiler: {e}"),
                ));
            }
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            // Whatever arrived before the cut-off is still worth keeping.
            tail.pump(out);
            return Err(RedbgError::new(
                ErrorCode::ExternalFailed,
                format!("the decompiler ran longer than {}s", timeout.as_secs()),
            )
            .with_hint("raise external.timeout_secs, or decompile a smaller binary"));
        }
        std::thread::sleep(PUMP_EVERY);
    }
    // Once more after exit: the last records are usually written on the way out.
    tail.pump(out);
    Ok(tail.error)
}

/// The priority list, as the scripts read it: one hex address per line.
fn write_plan(work_dir: &Path, plan: &Plan<'_>) -> Result<PathBuf> {
    let path = work_dir.join("priority.txt");
    let mut text = String::new();
    for va in plan.first {
        use std::fmt::Write as _;
        let _ = writeln!(text, "{va:x}");
    }
    std::fs::write(&path, text).map_err(|e| RedbgError::from(e).with_path(&path))?;
    Ok(path)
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

    /// Use this installation rather than looking for one.
    ///
    /// A configured path that turns out to be wrong is reported as such and never quietly
    /// swapped for one discovery happened to find: that is the setting not doing what it
    /// says, which is the thing Law 9 is about.
    #[must_use]
    pub fn at(install: impl Into<PathBuf>) -> Self {
        Self {
            install: Some(install.into()),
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
        match &self.install {
            Some(dir) if crate::discover::analyze_headless(dir).is_file() => None,
            Some(dir) => Some(format!(
                "{} has no support/analyzeHeadless, so it is not a Ghidra installation",
                dir.display()
            )),
            None => Some(
                "Ghidra was not found. Install it from ghidra-sre.org, or set \
                 REDBG_GHIDRA_DIR to its directory."
                    .to_string(),
            ),
        }
    }

    fn decompile_streaming(
        &self,
        binary: &Path,
        work_dir: &Path,
        plan: &Plan<'_>,
        out: &mut dyn FnMut(Produced),
    ) -> Result<()> {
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
        let priority = write_plan(work_dir, plan)?;
        let stderr_path = work_dir.join("ghidra-stderr.log");

        let headless = crate::discover::analyze_headless(install);
        let mut command = std::process::Command::new(&headless);
        command
            .arg(&project)
            .arg("redbg")
            .arg("-import")
            .arg(binary)
            .arg("-scriptPath")
            .arg(&scripts)
            .arg("-postScript")
            .arg("RedbgExport.java")
            .arg(&output_path)
            .arg(&priority)
            .arg("-deleteProject");

        let reported = stream_process(command, &output_path, &stderr_path, self.timeout, out)
            .map_err(|e| {
                if e.hint().is_some() {
                    e
                } else {
                    e.with_path(&headless)
                }
            })?;
        if let Some(message) = reported {
            return Err(RedbgError::new(ErrorCode::ExternalFailed, message));
        }

        if !output_path.exists() {
            // Ghidra logs a great deal at ERROR level that is not fatal, so the last such
            // line is a better summary than the whole stream.
            let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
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
        Ok(())
    }
}

/// IDA, driven through the headless `idat` and `IDAPython`.
#[derive(Clone, Debug)]
pub struct Ida {
    install: Option<PathBuf>,
    timeout: std::time::Duration,
}

/// The export script, run by `IDAPython`.
const IDA_EXPORT_SCRIPT: &str = include_str!("../scripts/RedbgExport.py");

impl Ida {
    pub fn discover() -> Self {
        Self {
            install: crate::discover::find_ida().map(|(p, _)| p),
            timeout: std::time::Duration::from_secs(600),
        }
    }

    /// Use this installation rather than looking for one.
    #[must_use]
    pub fn at(install: impl Into<PathBuf>) -> Self {
        Self {
            install: Some(install.into()),
            timeout: std::time::Duration::from_secs(600),
        }
    }

    #[must_use]
    pub const fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Decompiler for Ida {
    fn id(&self) -> &'static str {
        "ida"
    }

    fn unavailable(&self) -> Option<String> {
        match &self.install {
            Some(dir) if crate::discover::idat(dir).is_some() => None,
            Some(dir) => Some(format!(
                "{} has no headless `idat`; IDA Pro is the only edition that ships one",
                dir.display()
            )),
            None => Some(
                "IDA was not found. Headless `idat` and IDAPython ship with IDA Pro only; \
                 set REDBG_IDA_DIR to the installation if it is somewhere unusual."
                    .to_string(),
            ),
        }
    }

    fn decompile_streaming(
        &self,
        binary: &Path,
        work_dir: &Path,
        plan: &Plan<'_>,
        out: &mut dyn FnMut(Produced),
    ) -> Result<()> {
        let Some(install) = &self.install else {
            return Err(RedbgError::new(
                ErrorCode::ExternalUnavailable,
                self.unavailable().unwrap_or_default(),
            )
            .with_hint("choose another provider with external.decompiler"));
        };
        let Some(idat) = crate::discover::idat(install) else {
            return Err(RedbgError::new(
                ErrorCode::ExternalUnavailable,
                "the IDA installation has no headless `idat`".to_string(),
            )
            .with_path(install)
            .with_hint("headless IDA ships with Pro only, not with Free or Home"));
        };

        std::fs::create_dir_all(work_dir).map_err(|e| RedbgError::from(e).with_path(work_dir))?;
        let script_path = work_dir.join("RedbgExport.py");
        std::fs::write(&script_path, IDA_EXPORT_SCRIPT)
            .map_err(|e| RedbgError::from(e).with_path(&script_path))?;

        let output_path = work_dir.join("decomp.jsonl");
        let _ = std::fs::remove_file(&output_path);
        write_plan(work_dir, plan)?;

        let log_path = work_dir.join("ida.log");
        let stderr_path = work_dir.join("ida-stderr.log");
        let mut command = std::process::Command::new(&idat);
        command
            // IDA's text-mode interface refuses to start with redirected stdio unless it is
            // told that nobody is watching, and it reads the terminal directly if given
            // one — which from the TUI means eating the user's keystrokes.
            .env("TVHEADLESS", "1")
            .current_dir(work_dir)
            // `-c` takes a new database rather than asking about the one left by a previous
            // run, and `-A` answers every other dialog with its default.
            .arg("-c")
            .arg("-A")
            // IDA splits the value of `-S` on spaces itself, so the script and its arguments
            // have to be bare names resolved against the working directory. All three are
            // names redbg chose, which is what makes that safe.
            .arg("-SRedbgExport.py decomp.jsonl priority.txt")
            .arg("-Lida.log")
            .arg("-odb.i64")
            .arg(binary);

        let streamed = stream_process(command, &output_path, &stderr_path, self.timeout, out);

        // The database is IDA's working file, and `-c` rebuilds it from scratch on the next
        // run, so keeping tens of megabytes of it per session buys nothing. The Ghidra
        // provider passes `-deleteProject` for the same reason. The log stays: it is the
        // only account of a run that went wrong.
        for ext in ["i64", "idb", "id0", "id1", "id2", "nam", "til"] {
            let _ = std::fs::remove_file(work_dir.join(format!("db.{ext}")));
        }

        let reported = streamed.map_err(|e| {
            if e.hint().is_some() {
                e
            } else {
                e.with_path(&idat)
            }
        })?;
        if let Some(message) = reported {
            return Err(RedbgError::new(ErrorCode::ExternalFailed, message)
                .with_hint("Hex-Rays is licensed separately from IDA, and per architecture"));
        }

        if !output_path.exists() {
            // IDA says almost nothing on stderr and everything in its log. A script that
            // raised leaves a Python traceback whose last `Error:` line is the one worth
            // repeating; anything else is better summarised by its last line than by all
            // of it.
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let lines: Vec<&str> = log
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let detail = lines
                .iter()
                .rev()
                .find(|l| l.contains("Error") || l.contains("error"))
                .or_else(|| lines.last())
                .copied()
                .unwrap_or_default();
            return Err(RedbgError::new(
                ErrorCode::ExternalFailed,
                format!("IDA produced no output. {detail}"),
            )
            .with_path(&log_path)
            .with_hint("IDA's own log has the whole run"));
        }
        Ok(())
    }
}

/// The script's report that it could not run at all, as opposed to an empty result.
///
/// Hex-Rays is a separate product from IDA and is licensed per architecture, so an IDA that
/// decompiles x86-64 may have nothing whatever to say about an ARM64 binary. The record
/// carries no `va`, so [`parse_jsonl`] ignores it and only this looks for it.
/// The count a run announces before it starts. Carries no `va`, so the function parser
/// ignores it and only this looks for it.
fn record_total(line: &str) -> Option<usize> {
    let value = serde_json::from_str::<serde_json::Value>(line).ok()?;
    if value.get("va").is_some() {
        return None;
    }
    value
        .get("total")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
}

fn record_error(line: &str) -> Option<String> {
    let value = serde_json::from_str::<serde_json::Value>(line).ok()?;
    if value.get("va").is_some() {
        return None;
    }
    value
        .get("error")
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string)
}

/// The same question over a whole file. Only the tests ask it that way — a run is read line
/// by line as it is written — but the file is still the format's unit and worth testing as
/// one.
#[cfg(test)]
fn jsonl_error(text: &str) -> Option<String> {
    text.lines().find_map(record_error)
}

/// Parse the script's JSON-lines output.
///
/// A malformed line is skipped rather than failing the whole run: one function that would
/// not decompile should not cost the user the other nine hundred.
/// Every record in a whole file. See [`jsonl_error`] on why this is test-only.
#[cfg(test)]
fn parse_jsonl(text: &str) -> Decompiled {
    let mut out = Decompiled::new();
    for line in text.lines() {
        if let Some(one) = parse_record(line) {
            out.insert(one.va, one);
        }
    }
    out
}

/// One JSON record, as both providers emit it. `None` for anything that is not a function:
/// a malformed line, or the error record a provider writes when it cannot run at all.
fn parse_record(line: &str) -> Option<Decompilation> {
    let value = serde_json::from_str::<serde_json::Value>(line).ok()?;
    let va_text = value.get("va").and_then(serde_json::Value::as_str)?;
    let va = u64::from_str_radix(va_text.trim_start_matches("0x"), 16).ok()?;
    let code = value
        .get("c")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    if code.is_empty() {
        return None;
    }
    Some(Decompilation {
        va,
        size: value
            .get("size")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        name: value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        code,
        lines: parse_line_map(value.get("lines")),
    })
}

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

    /// The first line a run writes, verbatim from a real IDA run. It is what makes the
    /// progress bar a real fraction rather than a guess, so the exact bytes matter.
    #[test]
    fn the_announced_total_is_read_and_is_not_mistaken_for_a_function() {
        let line = r#"{"total": 402}"#;
        assert_eq!(record_total(line), Some(402));
        assert!(parse_record(line).is_none(), "not a function");
        assert!(record_error(line).is_none(), "not a failure");

        // A function record carries a `va` and must never be read as a count.
        let func = r#"{"va":"100030430","size":6537,"name":"_main","c":"int main(void){}"}"#;
        assert_eq!(record_total(func), None);
        assert!(parse_record(func).is_some());

        assert_eq!(record_total("not json"), None);
        assert_eq!(record_total(r#"{"error":"no hexrays"}"#), None);
    }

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
    fn ida_reports_unavailability_with_an_actionable_message() {
        let ida = Ida {
            install: None,
            timeout: std::time::Duration::from_secs(1),
        };
        let message = ida.unavailable().unwrap_or_default();
        assert!(
            message.contains("REDBG_IDA_DIR"),
            "must say how to fix it: {message}"
        );
        assert!(
            message.contains("Pro"),
            "the usual reason is IDA Free, which has neither idat nor IDAPython: {message}"
        );

        let err = ida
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
    fn both_providers_parse_one_format() {
        // The IDAPython script writes the same records as the Ghidra one, which is what
        // lets a single parser serve both.
        let text = concat!(
            r#"{"va":"10000090b","size":50,"name":"sub_10000090B","c":"int f(void)\n{\n  return 1;\n}","#,
            r#""lines":[{"n":3,"a":["10000090f"]}]}"#,
        );
        let out = parse_jsonl(text);
        let f = out.get(&0x1_0000_090b).unwrap_or_else(|| unreachable!());
        assert_eq!(f.size, 50);
        assert_eq!(f.line_for(0x1_0000_0910), Some(3));
    }

    #[test]
    fn a_refusal_to_run_is_told_apart_from_an_empty_result() {
        // Hex-Rays is licensed per architecture, so "nothing decompiled" and "this IDA
        // cannot decompile this architecture" are different answers and must read
        // differently.
        let refusal = r#"{"error":"the Hex-Rays decompiler is not available for ARM"}"#;
        assert_eq!(
            jsonl_error(refusal).unwrap_or_default(),
            "the Hex-Rays decompiler is not available for ARM"
        );
        assert!(parse_jsonl(refusal).is_empty());
        assert!(
            jsonl_error(r#"{"va":"1000","name":"f","c":"int f(void);"}"#).is_none(),
            "a run that produced functions is not a refusal"
        );
        assert!(jsonl_error("").is_none());
    }

    #[test]
    fn an_installed_ida_reports_available() {
        let ida = Ida::discover();
        if ida.install.is_some() {
            assert!(ida.unavailable().is_none());
        }
    }

    #[test]
    fn an_installed_ghidra_reports_available() {
        let ghidra = Ghidra::discover();
        if ghidra.install.is_some() {
            assert!(ghidra.unavailable().is_none());
        }
    }
}
