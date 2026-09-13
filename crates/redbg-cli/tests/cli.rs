//! End-to-end tests of the `redbg` binary.
//!
//! These are the tests that would have caught the gap between "the loader works" and "a user
//! can load a binary": every one of them runs the actual shipped executable.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn redbg(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_redbg"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("running redbg {args:?}: {e}"))
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn fixture(name: &str) -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name);
    p.exists().then_some(p)
}

#[test]
fn info_reports_format_and_sections() {
    for (name, format, arch) in [
        ("macho-arm64", "macho", "aarch64"),
        ("elf-x86_64", "elf", "x86_64"),
        ("pe-x86_64.exe", "pe", "x86_64"),
    ] {
        let Some(path) = fixture(name) else { continue };
        let out = redbg(&["info", path.to_str().unwrap(), "--json"]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_eq!(v["schema"], "redbg.v1");
        assert_eq!(v["format"], format, "{name}");
        assert_eq!(v["arch"], arch, "{name}");
        assert!(v["entry"].is_string(), "{name}: no entry point");
        assert!(
            v["sections"].as_array().is_some_and(|s| !s.is_empty()),
            "{name}: no sections"
        );
    }
}

#[test]
fn disasm_decodes_at_the_entry_point() {
    for name in ["macho-arm64", "elf-x86_64"] {
        let Some(path) = fixture(name) else { continue };
        let out = redbg(&[
            "disasm",
            path.to_str().unwrap(),
            "--at",
            "entry",
            "-n",
            "8",
            "--json",
        ]);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
        let insns = v["instructions"].as_array().unwrap();
        assert_eq!(insns.len(), 8, "{name}");
        assert!(
            insns[0]["mnemonic"].as_str().is_some_and(|m| !m.is_empty()),
            "{name}"
        );
        // Addresses must be contiguous and ascending.
        let addrs: Vec<u64> = insns
            .iter()
            .map(|i| {
                u64::from_str_radix(i["va"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
            })
            .collect();
        assert!(
            addrs.windows(2).all(|w| w[1] > w[0]),
            "{name}: addresses not ascending"
        );
    }
}

#[test]
fn disasm_accepts_every_address_spelling() {
    let Some(path) = fixture("elf-x86_64") else {
        return;
    };
    let p = path.to_str().unwrap();

    let by_symbol = redbg(&["disasm", p, "--at", "main", "-n", "4", "--json"]);
    assert!(by_symbol.status.success());
    let v: serde_json::Value = serde_json::from_str(&stdout(&by_symbol)).unwrap();
    let at = v["at"].as_str().unwrap().to_string();

    // The same place, spelled three other ways.
    for spelling in [at.clone(), at.trim_start_matches("0x").to_string() + "h", {
        let n = u64::from_str_radix(at.trim_start_matches("0x"), 16).unwrap();
        n.to_string()
    }] {
        let out = redbg(&["disasm", p, "--at", &spelling, "-n", "4", "--json"]);
        assert!(out.status.success(), "spelling {spelling:?} rejected");
        let got: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_eq!(got["at"], at, "spelling {spelling:?} resolved elsewhere");
    }
}

#[test]
fn unresolvable_addresses_fail_with_a_hint() {
    let Some(path) = fixture("elf-x86_64") else {
        return;
    };
    let out = redbg(&["disasm", path.to_str().unwrap(), "--at", "no_such_symbol"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no_such_symbol"), "{err}");
    assert!(
        err.contains("hint"),
        "an unresolvable address must suggest what works: {err}"
    );
}

#[test]
fn json_errors_carry_a_stable_code() {
    let out = redbg(&["info", "/definitely/not/a/file", "--json"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    let v: serde_json::Value = serde_json::from_str(err.trim()).unwrap();
    assert_eq!(v["schema"], "redbg.v1");
    assert_eq!(v["error"]["code"], "not_found");
}

#[test]
fn fat_binaries_select_a_slice() {
    let Some(path) = fixture("macho-fat") else {
        return;
    };
    let p = path.to_str().unwrap();
    for arch in ["x86_64", "aarch64"] {
        let out = redbg(&["info", p, "--arch", arch, "--json"]);
        assert!(
            out.status.success(),
            "{arch}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_eq!(v["arch"], arch);
    }
    // An architecture that is not present must fail, not silently pick another (Law 9).
    let out = redbg(&["info", p, "--arch", "arm"]);
    assert!(!out.status.success());
}

#[test]
fn malformed_input_is_refused_without_crashing() {
    for name in [
        "hostile/truncated-elf",
        "hostile/empty",
        "hostile/macho-absurd-sizes",
    ] {
        let Some(path) = fixture(name) else { continue };
        let out = redbg(&["info", path.to_str().unwrap(), "--json"]);
        // Either outcome is acceptable; a panic is not.
        let combined = format!("{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
        assert!(!combined.contains("panicked"), "{name}: panicked");
        assert!(!combined.contains("RUST_BACKTRACE"), "{name}: panicked");
    }
}

/// Section kinds must come from the section's own flags, not its segment's permissions.
/// On Mach-O the whole `__TEXT` segment is `r-x`, so taking executability from the segment
/// marks `__cstring` as code — and the sweep would then disassemble string literals.
#[test]
fn string_sections_are_not_reported_as_code() {
    let Some(path) = fixture("macho-arm64") else {
        return;
    };
    let out = redbg(&["info", path.to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    for section in v["sections"].as_array().unwrap() {
        let name = section["name"].as_str().unwrap_or_default();
        if name.contains("__cstring") || name.contains("__const") {
            assert_ne!(
                section["kind"], "code",
                "{name} must not be classified as code"
            );
        }
        if name.ends_with("__text") {
            assert_eq!(section["kind"], "code", "{name} must be code");
        }
    }
}
