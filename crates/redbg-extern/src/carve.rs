//! Finding embedded files, via binwalk.
//!
//! binwalk 3 is a Rust program with a `--log` flag that writes JSON, so redbg drives the
//! CLI rather than linking the library: the process boundary costs a few milliseconds on a
//! run that already scans the whole file, and it keeps a third-party signature engine from
//! being able to take the interface down with it.

use redbg_model::{ErrorCode, RedbgError, Result};
use std::path::{Path, PathBuf};

/// One thing binwalk recognised inside a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub offset: u64,
    /// Size in bytes, when binwalk could determine one.
    pub size: Option<u64>,
    /// Signature name, such as `gzip` or `squashfs`.
    pub name: String,
    pub description: String,
    /// binwalk's own confidence score; higher is better.
    pub confidence: u32,
}

impl Finding {
    /// Is this worth offering to extract?
    ///
    /// A zero-length match is a signature sighting rather than a file, and extracting one
    /// produces an empty artifact and a confusing new tab.
    pub fn is_extractable(&self) -> bool {
        self.size.is_some_and(|s| s > 0)
    }
}

#[derive(Clone, Debug)]
pub struct Binwalk {
    program: Option<PathBuf>,
}

impl Default for Binwalk {
    fn default() -> Self {
        Self::discover()
    }
}

impl Binwalk {
    pub fn discover() -> Self {
        Self {
            program: crate::discover::which("binwalk"),
        }
    }

    pub fn unavailable(&self) -> Option<String> {
        self.program
            .is_none()
            .then(|| "binwalk was not found. Install it with `brew install binwalk`.".to_string())
    }

    /// Scan `binary` for embedded files.
    pub fn scan(&self, binary: &Path, work_dir: &Path) -> Result<Vec<Finding>> {
        let program = self.require()?;
        std::fs::create_dir_all(work_dir).map_err(|e| RedbgError::from(e).with_path(work_dir))?;
        let log = work_dir.join("carve.json");
        let _ = std::fs::remove_file(&log);

        let out = std::process::Command::new(program)
            .arg("-q")
            .arg("-l")
            .arg(&log)
            .arg(binary)
            .output()
            .map_err(|e| {
                RedbgError::new(
                    ErrorCode::ExternalFailed,
                    format!("could not run binwalk: {e}"),
                )
            })?;

        if !log.exists() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(RedbgError::new(
                ErrorCode::ExternalFailed,
                format!(
                    "binwalk produced no output. {}",
                    stderr.lines().next().unwrap_or("")
                ),
            ));
        }
        let text =
            std::fs::read_to_string(&log).map_err(|e| RedbgError::from(e).with_path(&log))?;
        Ok(parse(&text))
    }

    /// Extract everything binwalk can, returning the files it produced.
    ///
    /// Extraction is confined to `into`, and the returned paths are checked to be inside it:
    /// an archive with `../` in its entries is a real and old trick, and the point of
    /// carving is to open files written by someone who may not wish us well.
    pub fn extract(&self, binary: &Path, into: &Path) -> Result<Vec<PathBuf>> {
        let program = self.require()?;
        std::fs::create_dir_all(into).map_err(|e| RedbgError::from(e).with_path(into))?;

        let out = std::process::Command::new(program)
            .arg("-q")
            .arg("-e")
            .arg("-C")
            .arg(into)
            .arg(binary)
            .output()
            .map_err(|e| {
                RedbgError::new(
                    ErrorCode::ExternalFailed,
                    format!("could not run binwalk: {e}"),
                )
            })?;
        if !out.status.success() && !into.exists() {
            return Err(RedbgError::new(
                ErrorCode::ExternalFailed,
                "binwalk extraction failed",
            ));
        }

        let mut found = Vec::new();
        collect_files(into, into, &mut found, 0);
        found.sort();
        Ok(found)
    }

    fn require(&self) -> Result<&PathBuf> {
        self.program.as_ref().ok_or_else(|| {
            RedbgError::new(
                ErrorCode::ExternalUnavailable,
                self.unavailable().unwrap_or_default(),
            )
            .with_hint("brew install binwalk")
        })
    }
}

/// Walk the extraction tree, refusing anything that escaped it.
fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>, depth: u32) {
    // Recursive extraction can nest deeply; a bound keeps a hostile archive from walking us
    // into the ground.
    if depth > 8 || out.len() > 512 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let escaped = path
            .canonicalize()
            .ok()
            .zip(root.canonicalize().ok())
            .is_some_and(|(p, r)| !p.starts_with(r));
        if escaped {
            continue;
        }
        if path.is_dir() {
            collect_files(root, &path, out, depth + 1);
        } else if path.is_file() && std::fs::metadata(&path).is_ok_and(|m| m.len() > 0) {
            out.push(path);
        }
    }
}

/// Parse binwalk's `--log` output.
///
/// The shape is `[{"Analysis": {"file_map": [...]}}]`. Anything unexpected yields no
/// findings rather than an error: a signature scanner changing its output format should
/// cost the carve panel, not the whole session.
fn parse(text: &str) -> Vec<Finding> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let analyses = root
        .as_array()
        .map_or_else(|| vec![root.clone()], Clone::clone);
    for entry in analyses {
        let Some(map) = entry
            .pointer("/Analysis/file_map")
            .and_then(|v| v.as_array())
        else {
            continue;
        };
        for item in map {
            let Some(offset) = item.get("offset").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let size = item
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .filter(|s| *s > 0);
            findings.push(Finding {
                offset,
                size,
                name: item
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
                description: item
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                confidence: item
                    .get("confidence")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|c| u32::try_from(c).ok())
                    .unwrap_or(0),
            });
        }
    }
    findings.sort_by_key(|f| f.offset);
    findings
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const SAMPLE: &str = r#"[{"Analysis":{"file_path":"/tmp/fw.bin","file_map":[
        {"offset":32806,"size":98,"name":"gzip","confidence":250,
         "description":"gzip compressed data, original file name: \".fw_payload\""},
        {"offset":0,"size":0,"name":"elf","confidence":100,"description":"ELF header"}
    ],"extractions":{}}}]"#;

    #[test]
    fn parses_binwalks_output() {
        let found = parse(SAMPLE);
        assert_eq!(found.len(), 2);
        // Sorted by offset, so the list reads in file order.
        assert_eq!(found.first().map(|f| f.offset), Some(0));
        let gzip = found.iter().find(|f| f.name == "gzip").unwrap();
        assert_eq!(gzip.offset, 32806);
        assert_eq!(gzip.size, Some(98));
        assert_eq!(gzip.confidence, 250);
        assert!(gzip.description.contains("fw_payload"));
    }

    #[test]
    fn zero_length_matches_are_not_offered_for_extraction() {
        // A signature sighting with no length is not a file; extracting it would produce an
        // empty artifact and a baffling new tab.
        let found = parse(SAMPLE);
        let elf = found.iter().find(|f| f.name == "elf").unwrap();
        assert_eq!(elf.size, None);
        assert!(!elf.is_extractable());
        assert!(
            found
                .iter()
                .find(|f| f.name == "gzip")
                .unwrap()
                .is_extractable()
        );
    }

    #[test]
    fn unexpected_output_yields_nothing_rather_than_failing() {
        assert!(parse("not json").is_empty());
        assert!(parse("{}").is_empty());
        assert!(parse("[]").is_empty());
        assert!(parse(r#"[{"Analysis":{"file_map":"wrong type"}}]"#).is_empty());
    }

    #[test]
    fn missing_binwalk_reports_how_to_install_it() {
        let bw = Binwalk { program: None };
        let message = bw.unavailable().unwrap_or_default();
        assert!(message.contains("brew install binwalk"), "{message}");
        let err = bw
            .scan(Path::new("/bin/ls"), Path::new("/tmp"))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ExternalUnavailable);
    }
}
