//! Differential testing against `objdump`.
//!
//! Mnemonic spelling differs between disassemblers for uninteresting reasons (`call` vs
//! `callq`, `b.eq` vs `beq`), so this does not compare text. It compares **instruction
//! boundaries** — where each instruction starts — which is the property everything else in
//! redbg is built on: the boundary bitmap, backward scrolling, basic blocks, and every
//! address the user is ever shown. If redbg and objdump disagree about where an instruction
//! begins, one of them is showing fiction.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use redbg_binfmt::{LoadOptions, LoadedImage};
use redbg_disasm::{CapstoneDecoder, decode_all};
use redbg_model::{Endian, MemorySource};
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name);
    p.exists().then_some(p)
}

fn objdump() -> Option<PathBuf> {
    // Prefer GNU objdump, which handles Mach-O as well as ELF.
    [
        "/opt/homebrew/opt/binutils/bin/objdump",
        "/usr/local/opt/binutils/bin/objdump",
        "objdump",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.is_absolute() && p.is_file())
    .or_else(|| {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|d| d.join("objdump"))
            .find(|p| p.is_file())
    })
}

/// Parse the addresses out of `objdump -d` output.
fn objdump_addresses(tool: &Path, path: &Path, start: u64, stop: u64) -> Option<Vec<u64>> {
    let out = Command::new(tool)
        .arg("-d")
        .arg(format!("--start-address={start:#x}"))
        .arg(format!("--stop-address={stop:#x}"))
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut addrs = Vec::new();
    for line in text.lines() {
        // An instruction line is `<addr>:\t<bytes>\t<mnemonic ...>`.
        //
        // The trap: when an instruction has more bytes than fit, objdump wraps the byte
        // dump onto a continuation line that *also* begins with an address —
        //
        //     1000004d6:\t66 2e 0f 1f 84 00 00 \tcs nopw 0x0(%rax,%rax,1)
        //     1000004dd:\t00 00 00
        //
        // Counting that second line as an instruction invents a boundary objdump never
        // claimed, and makes a correct decoder look wrong. Continuation lines carry no
        // mnemonic field, so requiring one is what tells them apart.
        let mut parts = line.split('\t');
        let Some(head) = parts.next() else { continue };
        if parts.next().is_none() {
            continue; // no bytes column
        }
        if parts.next().is_none_or(|m| m.trim().is_empty()) {
            continue; // no mnemonic: a wrapped byte dump, not an instruction
        }
        let head = head.trim().trim_end_matches(':');
        if head.is_empty() || !head.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if let Ok(a) = u64::from_str_radix(head, 16) {
            addrs.push(a);
        }
    }
    (!addrs.is_empty()).then_some(addrs)
}

#[test]
fn instruction_boundaries_agree_with_objdump() {
    let Some(tool) = objdump() else {
        eprintln!("skipping: objdump not installed (brew install binutils)");
        return;
    };

    let mut compared = 0usize;
    for name in ["macho-arm64", "macho-x86_64", "elf-x86_64", "elf-aarch64"] {
        let Some(path) = fixture(name) else { continue };
        let img = LoadedImage::open(&path, &LoadOptions::default()).unwrap();
        let start = img.start_address().unwrap();

        // Confine the window to the single section containing the entry point.
        //
        // objdump lists one section at a time and skips the gaps between them, while redbg
        // decodes straight through the mapped range. Comparing across a section boundary
        // therefore shows a difference in *coverage* that looks exactly like a difference
        // in *boundaries*. Staying inside one section compares like with like.
        let section = img
            .section_at(start)
            .unwrap_or_else(|| panic!("{name}: entry point is in no section"));
        let section_end = section.va.offset(section.size);
        let to_section_end = start.distance_to(section_end).unwrap_or(0);
        let available = img.readable_from(start).min(to_section_end).min(512);
        if available < 64 {
            continue;
        }
        let stop = start.raw() + available;

        let Some(theirs) = objdump_addresses(&tool, &path, start.raw(), stop) else {
            eprintln!("skipping {name}: objdump produced no disassembly");
            continue;
        };

        let mut d = CapstoneDecoder::new(img.arch, Endian::Little, true).unwrap();
        let bytes = img.read_slice(start, available as usize).unwrap();
        let ours: Vec<u64> = decode_all(&mut d, &bytes, start, 4096)
            .iter()
            .map(|i| i.va.raw())
            .collect();

        assert!(!ours.is_empty(), "{name}: decoded nothing");

        // Compare the shared prefix.
        //
        // The two tools stop for different reasons — objdump stops at the end of the
        // section it is listing, we stop when the read window runs out — so their lists
        // have different lengths even when they agree completely. Comparing position by
        // position over the shorter list is what actually tests the property in question:
        // a real disagreement about where an instruction begins shifts every subsequent
        // address and shows up immediately, while a benign difference in stopping point
        // does not.
        let n = ours.len().min(theirs.len());
        assert!(n > 8, "{name}: only {n} instructions to compare");
        assert_eq!(
            &ours[..n],
            &theirs[..n],
            "{name}: instruction boundaries diverge from objdump\n  ours:   {:x?}\n  theirs: {:x?}",
            &ours[..n.min(12)],
            &theirs[..n.min(12)],
        );
        compared += 1;
    }

    assert!(
        compared > 0,
        "no fixtures were compared — run `cargo xtask fixtures`"
    );
    eprintln!("compared instruction boundaries against objdump on {compared} fixture(s)");
}
