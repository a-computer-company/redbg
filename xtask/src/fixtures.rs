//! Build the test fixtures (PLAN.md Phase 0).
//!
//! Fixtures are generated, not committed, so the repository stays small and the binaries
//! match the toolchain that built them. Anything that cannot be built on this machine is
//! skipped with a precise reason — a silent skip would let tests pass over missing coverage.

use anyhow::{Context, Result};
use std::path::Path;
use std::process::Command;

const SOURCE: &str = r#"
#include <stdio.h>
#include <string.h>

static int check_license(const char *key) {
    if (strlen(key) != 16) return 0;
    int sum = 0;
    for (int i = 0; i < 16; i++) sum += key[i];
    return sum % 7 == 0;
}

int helper_a(int x) { return x * 3 + 1; }
int helper_b(int x) { return helper_a(x) ^ 0x5a; }

int main(int argc, char **argv) {
    const char *banner = "redbg fixture: hello, world";
    const char *usage  = "usage: fixture <license-key>";
    puts(banner);
    if (argc < 2) { puts(usage); return 1; }
    if (check_license(argv[1])) {
        printf("accepted %d\n", helper_b(argc));
        return 0;
    }
    puts("rejected");
    return 2;
}
"#;

pub fn run(force: bool) -> Result<()> {
    let root = crate::repo_root();
    let out = root.join("tests/fixtures");
    std::fs::create_dir_all(&out)?;
    let src = out.join("fixture.c");
    std::fs::write(&src, SOURCE).context("writing fixture source")?;

    let mut built = 0usize;
    let mut skipped: Vec<String> = Vec::new();

    // Native Mach-O, both slices. This is the development platform, so these must exist.
    for (arch, name) in [("arm64", "macho-arm64"), ("x86_64", "macho-x86_64")] {
        match cc_build(&src, &out.join(name), &["-arch", arch], force) {
            Ok(true) => built += 1,
            Ok(false) => {}
            Err(e) => skipped.push(format!("{name}: {e}")),
        }
    }

    // A fat binary exercises slice selection, which most system binaries on macOS need.
    let fat = out.join("macho-fat");
    if force || !fat.exists() {
        let a = out.join("macho-arm64");
        let b = out.join("macho-x86_64");
        if a.exists() && b.exists() {
            match run_tool("lipo", &["-create", s(&a), s(&b), "-output", s(&fat)]) {
                Ok(()) => built += 1,
                Err(e) => skipped.push(format!("macho-fat: {e}")),
            }
        } else {
            skipped.push("macho-fat: needs both single-arch Mach-O fixtures".into());
        }
    }

    // Cross-built ELF and PE. Without these, the whole design is tested only against one
    // format on one architecture, which hides format-specific assumptions.
    for (name, cc, args) in elf_pe_targets() {
        match cc_with(&cc, &src, &out.join(name), &args, force) {
            Ok(true) => built += 1,
            Ok(false) => {}
            Err(e) => skipped.push(format!("{name}: {e}")),
        }
    }

    // Packed sample for the Phase 6 packer heuristics.
    let packed = out.join("macho-arm64-upx");
    if force || !packed.exists() {
        let base = out.join("macho-arm64");
        if crate::doctor::which("upx").is_some() && base.exists() {
            std::fs::copy(&base, &packed)?;
            match run_tool("upx", &["-qq", "--best", s(&packed)]) {
                Ok(()) => built += 1,
                Err(e) => {
                    let _ = std::fs::remove_file(&packed);
                    skipped.push(format!("macho-arm64-upx: {e}"));
                }
            }
        } else {
            skipped.push("macho-arm64-upx: upx not installed (brew install upx)".into());
        }
    }

    built += synthetic_firmware(&out, force)?;
    built += hostile_inputs(&out, force)?;

    println!("\nfixtures: {built} built, {} skipped", skipped.len());
    for s in &skipped {
        println!("  \x1b[33m○\x1b[0m {s}");
    }
    println!("  → {}", out.display());
    Ok(())
}

/// Cross compilers, in preference order per target. `zig cc` is the most likely to be
/// present on a Mac and handles every target below.
fn elf_pe_targets() -> Vec<(&'static str, String, Vec<String>)> {
    let mut v = Vec::new();
    let zig = crate::doctor::which("zig").is_some();
    if zig {
        for (name, target) in [
            ("elf-x86_64", "x86_64-linux-gnu"),
            ("elf-aarch64", "aarch64-linux-gnu"),
            ("pe-x86_64.exe", "x86_64-windows-gnu"),
        ] {
            v.push((
                name,
                "zig".to_string(),
                vec!["cc".into(), "-target".into(), target.into()],
            ));
        }
    } else {
        for (name, cc) in [
            ("elf-x86_64", "x86_64-linux-gnu-gcc"),
            ("elf-aarch64", "aarch64-linux-gnu-gcc"),
            ("pe-x86_64.exe", "x86_64-w64-mingw32-gcc"),
        ] {
            v.push((name, cc.to_string(), Vec::new()));
        }
    }
    v
}

/// A blob shaped like firmware: header, an embedded gzip member, high-entropy padding, and
/// a second embedded file. Exercises binwalk carving and the entropy map (Phase 6).
fn synthetic_firmware(out: &Path, force: bool) -> Result<usize> {
    let path = out.join("firmware.bin");
    if path.exists() && !force {
        return Ok(0);
    }
    let mut blob: Vec<u8> = Vec::with_capacity(1 << 20);
    blob.extend_from_slice(b"FIRMWARE\x01\x00\x00\x00redbg synthetic image v1\0");
    blob.resize(0x1000, 0);

    // Low-entropy region: compressible text.
    let text = "config: enabled=1 timeout=30 endpoint=https://example.invalid/api\n";
    while blob.len() < 0x8000 {
        blob.extend_from_slice(text.as_bytes());
    }

    // A real gzip member, so binwalk has something genuine to find.
    let tmp = out.join(".fw_payload");
    std::fs::write(&tmp, "payload: the quick brown fox\n".repeat(256))?;
    let _ = std::fs::remove_file(out.join(".fw_payload.gz"));
    if run_tool("gzip", &["-9", "-k", "-f", s(&tmp)]).is_ok()
        && let Ok(gz) = std::fs::read(out.join(".fw_payload.gz"))
    {
        blob.extend_from_slice(&gz);
    }
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(out.join(".fw_payload.gz"));

    // High-entropy region, so the entropy map has a visible hot band. A small xorshift
    // keeps the fixture byte-identical across runs, which matters for golden tests.
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    while blob.len() < 0x40000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        blob.extend_from_slice(&state.to_le_bytes());
    }
    blob.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    blob.resize(0x41000, 0xff);

    std::fs::write(&path, &blob)?;
    Ok(1)
}

/// Malformed inputs. Law 7 says these must produce errors, never panics, never huge
/// allocations, and never a hang — the loader tests consume these directly.
fn hostile_inputs(out: &Path, force: bool) -> Result<usize> {
    let dir = out.join("hostile");
    std::fs::create_dir_all(&dir)?;
    let mut n = 0;

    let write = |name: &str, bytes: &[u8]| -> Result<bool> {
        let p = dir.join(name);
        if p.exists() && !force {
            return Ok(false);
        }
        std::fs::write(p, bytes)?;
        Ok(true)
    };

    // Truncated: a valid magic and nothing else.
    n += usize::from(write("truncated-elf", b"\x7fELF\x02\x01\x01")?);
    n += usize::from(write("truncated-macho", b"\xcf\xfa\xed\xfe")?);
    n += usize::from(write("truncated-pe", b"MZ\x90\x00\x03")?);
    n += usize::from(write("empty", b"")?);

    // Absurd counts: a loader that trusts these allocates gigabytes from a 64-byte file.
    let mut elf = vec![0u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little endian
    elf[6] = 1; // version
    elf[16] = 2; // ET_EXEC
    elf[18] = 0x3e; // x86-64
    elf[56..58].copy_from_slice(&0xffffu16.to_le_bytes()); // e_phnum
    elf[60..62].copy_from_slice(&0xffffu16.to_le_bytes()); // e_shnum
    n += usize::from(write("elf-absurd-counts", &elf)?);

    // A file whose declared sizes far exceed its actual length.
    let mut macho = vec![0u8; 128];
    macho[..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho[16..20].copy_from_slice(&0xffff_ffffu32.to_le_bytes()); // ncmds
    macho[20..24].copy_from_slice(&0xffff_ffffu32.to_le_bytes()); // sizeofcmds
    n += usize::from(write("macho-absurd-sizes", &macho)?);

    Ok(n)
}

fn cc_build(src: &Path, out: &Path, extra: &[&str], force: bool) -> Result<bool> {
    let args: Vec<String> = extra.iter().map(|s| (*s).to_string()).collect();
    cc_with("cc", src, out, &args, force)
}

fn cc_with(cc: &str, src: &Path, out: &Path, extra: &[String], force: bool) -> Result<bool> {
    if out.exists() && !force {
        return Ok(false);
    }
    if crate::doctor::which(cc).is_none() {
        anyhow::bail!("{cc} not installed");
    }
    let mut cmd = Command::new(cc);
    cmd.args(extra).arg("-O1").arg("-o").arg(out).arg(src);
    let o = cmd.output().with_context(|| format!("running {cc}"))?;
    if !o.status.success() {
        anyhow::bail!(
            "{}",
            String::from_utf8_lossy(&o.stderr)
                .lines()
                .next()
                .unwrap_or("failed")
        );
    }
    Ok(true)
}

fn run_tool(name: &str, args: &[&str]) -> Result<()> {
    if crate::doctor::which(name).is_none() {
        anyhow::bail!("{name} not installed");
    }
    let o = Command::new(name).args(args).output()?;
    if !o.status.success() {
        anyhow::bail!(
            "{}",
            String::from_utf8_lossy(&o.stderr)
                .lines()
                .next()
                .unwrap_or("failed")
        );
    }
    Ok(())
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap_or_default()
}
