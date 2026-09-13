//! The write commands, against a real fixture and a real session store.
//!
//! These run the built binary rather than calling the library, because what is being tested
//! is the command surface: an agent drives redbg through `redbg bookmark add`, not through
//! `Document::set_mark`, and the two can drift.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture() -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/macho-arm64");
    p.exists().then_some(p)
}

/// A store of its own, so a test never writes into the developer's real `~/.redbg` — and
/// one per test, because these run in parallel in one process and a shared name would have
/// them deleting each other's sessions mid-run.
fn home(who: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("redbg-cli-{}-{who}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn redbg(home: &Path, args: &[&str]) -> (String, bool) {
    let exe = Path::new(env!("CARGO_BIN_EXE_redbg"));
    let out = Command::new(exe)
        .args(args)
        .env("REDBG_HOME", home)
        .output()
        .expect("running redbg");
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    (text, out.status.success())
}

#[test]
fn annotations_written_by_the_cli_are_there_when_it_is_asked_again() {
    let Some(binary) = fixture() else { return };
    let binary = binary.display().to_string();
    let home = home("annotate");

    for (command, verb) in [("bookmark", "add"), ("comment", "set"), ("name", "set")] {
        let (out, ok) = redbg(
            &home,
            &[command, verb, &binary, "--at", "entry", "--text", "a note"],
        );
        assert!(ok, "{command} {verb}: {out}");

        // A second process, reading the same session database.
        let (listed, ok) = redbg(&home, &[command, "list", &binary]);
        assert!(ok, "{command} list: {listed}");
        assert!(
            listed.contains("a note"),
            "{command} did not survive the process ending: {listed}"
        );
    }

    // A name is not just a note: it has to show up wherever that address is named.
    let (functions, _) = redbg(&home, &["functions", &binary, "--filter", "a note"]);
    assert!(
        functions.contains("a note"),
        "a rename must reach the function list too: {functions}"
    );

    // And removing it restores what redbg called the address before.
    let (removed, ok) = redbg(&home, &["name", "rm", &binary, "--at", "entry"]);
    assert!(ok, "{removed}");
    let (after, _) = redbg(&home, &["name", "list", &binary]);
    assert!(!after.contains("a note"), "{after}");

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn the_read_commands_answer_in_json() {
    let Some(binary) = fixture() else { return };
    let binary = binary.display().to_string();
    let home = home("json");

    for args in [
        vec!["symbols", &binary, "--json"],
        vec!["bytes", &binary, "--at", "entry", "--len", "16", "--json"],
        vec!["xrefs", &binary, "--from", "entry", "--json"],
    ] {
        let (out, ok) = redbg(&home, &args);
        assert!(ok, "{args:?}: {out}");
        let parsed: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{args:?}: {e}\n{out}"));
        assert_eq!(
            parsed.get("schema").and_then(serde_json::Value::as_str),
            Some("redbg.v1"),
            "every machine-readable answer carries its schema: {args:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
}

/// `--format raw` writes the bytes and nothing else, so it can be piped into a file.
#[test]
fn raw_bytes_are_only_bytes() {
    let Some(binary) = fixture() else { return };
    let binary = binary.display().to_string();
    let home = home("raw");
    let exe = Path::new(env!("CARGO_BIN_EXE_redbg"));
    let out = Command::new(exe)
        .args([
            "bytes", &binary, "--at", "entry", "--len", "16", "--format", "raw",
        ])
        .env("REDBG_HOME", &home)
        .output()
        .expect("running redbg");
    assert_eq!(
        out.stdout.len(),
        16,
        "no heading, no newline, just the bytes"
    );
    let _ = std::fs::remove_dir_all(&home);
}
