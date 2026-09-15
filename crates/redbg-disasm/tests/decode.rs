//! Decoding hand-written byte sequences and real binaries.
//!
//! The hand-written cases pin down control-flow classification exactly, because that is what
//! the analyser builds the call graph from. The real-binary cases check that the decoder
//! agrees with the fixtures end to end.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use redbg_binfmt::{LoadOptions, LoadedImage};
use redbg_disasm::{CapstoneDecoder, Decoder, decode_all};
use redbg_model::{Arch, Endian, Flow, InsnClass, MemorySource, Va};
use std::path::{Path, PathBuf};

fn dec(arch: Arch) -> CapstoneDecoder {
    CapstoneDecoder::new(arch, Endian::Little, true).unwrap()
}

fn fixture(name: &str) -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name);
    p.exists().then_some(p)
}

/// x86-64 control flow, the case that matters most because the ISA is variable-length and
/// every kind of branch looks different.
#[test]
fn x86_control_flow() {
    let mut d = dec(Arch::X86_64);
    let base = Va(0x2000);
    // call rel32 | jmp rel32 | je rel8 | ret | call rax | jmp [rip] | ud2 | nop
    let code: &[u8] = &[
        0xe8, 0x10, 0x00, 0x00, 0x00, // call 0x2015
        0xe9, 0x0b, 0x00, 0x00, 0x00, // jmp 0x2015
        0x74, 0x09, // je 0x2015
        0xc3, // ret
        0xff, 0xd0, // call rax
        0xff, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp [rip]
        0x0f, 0x0b, // ud2
        0x90, // nop
    ];
    let insns = decode_all(&mut d, code, base, 16);
    assert_eq!(
        insns.len(),
        8,
        "decoded: {:?}",
        insns.iter().map(|i| &i.mnemonic).collect::<Vec<_>>()
    );

    assert_eq!(insns[0].flow, Flow::Call(Va(0x2015)));
    assert_eq!(insns[0].class, InsnClass::Call);
    assert_eq!(
        insns[1].flow,
        Flow::Jump(Va(0x2015)),
        "jmp is unconditional"
    );
    assert_eq!(
        insns[2].flow,
        Flow::CondJump(Va(0x2015)),
        "je also falls through"
    );
    assert_eq!(insns[3].flow, Flow::Return);
    assert_eq!(
        insns[4].flow,
        Flow::IndirectCall,
        "call rax has no static target"
    );
    assert_eq!(
        insns[5].flow,
        Flow::Indirect,
        "jmp through memory is indirect"
    );
    assert_eq!(insns[6].flow, Flow::Halt, "ud2 does not continue");
    assert_eq!(insns[7].class, InsnClass::Nop);

    // The distinction that matters to the analyser.
    assert!(!insns[1].flow.falls_through());
    assert!(insns[2].flow.falls_through());
    assert!(
        !insns[0].flow.ends_block(),
        "a call does not end a basic block"
    );
}

/// aarch64 control flow. `b` and `b.eq` share an instruction id, and `cbz` is conditional
/// while carrying no condition code — both are easy to get wrong.
#[test]
fn aarch64_control_flow() {
    let mut d = dec(Arch::Aarch64);
    let base = Va(0x1000);
    let code: &[u8] = &[
        0x08, 0x00, 0x00, 0x94, // bl 0x1020
        0x04, 0x00, 0x00, 0x14, // b  0x1014
        0x40, 0x00, 0x00, 0x54, // b.eq 0x1010
        0xc0, 0x03, 0x5f, 0xd6, // ret
        0x00, 0x01, 0x3f, 0xd6, // blr x8
        0x20, 0x01, 0x1f, 0xd6, // br x9
        0x40, 0x00, 0x00, 0xb4, // cbz x0, ...
    ];
    let insns = decode_all(&mut d, code, base, 16);
    assert_eq!(insns.len(), 7);

    assert_eq!(insns[0].flow, Flow::Call(Va(0x1020)));
    assert_eq!(
        insns[1].flow,
        Flow::Jump(Va(0x1014)),
        "plain b is unconditional"
    );
    assert_eq!(
        insns[2].flow,
        Flow::CondJump(Va(0x1010)),
        "b.eq is conditional"
    );
    assert_eq!(insns[3].flow, Flow::Return);
    assert_eq!(
        insns[4].flow,
        Flow::IndirectCall,
        "blr goes through a register"
    );
    assert_eq!(insns[5].flow, Flow::Indirect, "br goes through a register");
    assert!(
        matches!(insns[6].flow, Flow::CondJump(_)),
        "cbz is conditional despite reporting no condition code, got {:?}",
        insns[6].flow
    );
    assert!(
        insns[6].flow.falls_through(),
        "losing this truncates every cbnz loop"
    );
}

/// Every architecture must agree on what a call is, because the call graph is built from it.
#[test]
fn call_classification_is_consistent_across_architectures() {
    let mut x86 = dec(Arch::X86_64);
    let mut a64 = dec(Arch::Aarch64);
    let x = x86
        .decode(&[0xe8, 0x10, 0x00, 0x00, 0x00], Va(0x2000))
        .unwrap();
    let a = a64.decode(&[0x08, 0x00, 0x00, 0x94], Va(0x1000)).unwrap();
    assert_eq!(
        x.class, a.class,
        "x86 call and aarch64 bl must classify identically"
    );
    assert_eq!(x.class, InsnClass::Call);
    assert!(matches!(x.flow, Flow::Call(_)) && matches!(a.flow, Flow::Call(_)));
}

/// rip-relative operands are how strings are referenced on x86-64. Without resolving them
/// the operand is an opaque offset and the listing cannot show what is being pointed at.
#[test]
fn x86_rip_relative_references_resolve() {
    let mut d = dec(Arch::X86_64);
    // lea rsi, [rip + 0x10]  — 7 bytes, so the target is 0x1000 + 7 + 0x10.
    let insn = d
        .decode(&[0x48, 0x8d, 0x35, 0x10, 0x00, 0x00, 0x00], Va(0x1000))
        .unwrap();
    assert_eq!(insn.len, 7);
    let r = insn
        .refs
        .first()
        .copied()
        .unwrap_or_else(|| panic!("no ref: {insn:?}"));
    assert_eq!(
        r.to,
        Va(0x1017),
        "displacement is from the end of the instruction"
    );
    assert_eq!(
        r.kind,
        redbg_model::RefKind::Pointer,
        "lea takes an address"
    );
}

/// Invalid bytes must decode to nothing rather than to a plausible-looking instruction.
#[test]
fn undecodable_bytes_yield_nothing() {
    let mut d = dec(Arch::Aarch64);
    // Not a valid aarch64 encoding.
    assert!(d.decode(&[0xff, 0xff, 0xff, 0xff], Va(0x1000)).is_none());
    // Empty and short buffers must not panic.
    assert!(d.decode(&[], Va(0x1000)).is_none());
    assert!(d.decode(&[0x00], Va(0x1000)).is_none());
    assert_eq!(
        decode_all(&mut d, &[0xff, 0xff, 0xff, 0xff], Va(0x1000), 10).len(),
        0
    );
}

/// Decoding straight out of a real binary, through `MemorySource`.
#[test]
fn decodes_real_binaries_at_the_entry_point() {
    for (name, arch) in [
        ("macho-arm64", Arch::Aarch64),
        ("elf-x86_64", Arch::X86_64),
        ("macho-x86_64", Arch::X86_64),
    ] {
        let Some(path) = fixture(name) else { continue };
        let img = LoadedImage::open(&path, &LoadOptions::default()).unwrap();
        assert_eq!(img.arch, arch, "{name}");
        let mut d = dec(img.arch);

        let start = img.start_address().unwrap();
        let bytes = img.read_slice(start, 256).unwrap();
        let insns = decode_all(&mut d, &bytes, start, 32);
        assert!(
            insns.len() > 4,
            "{name}: only decoded {} instructions",
            insns.len()
        );

        // Addresses must be contiguous: each instruction starts where the last one ended.
        for pair in insns.windows(2) {
            assert_eq!(
                pair[0].next_va(),
                pair[1].va,
                "{name}: gap in decoded addresses"
            );
        }
        // Nothing decoded from real code should be invalid.
        assert!(
            !insns.iter().any(redbg_model::Instruction::is_invalid),
            "{name}: invalid instruction in real code"
        );
        // Real code reaches a control-flow instruction within 32 instructions of the entry.
        assert!(
            insns.iter().any(|i| i.class.is_control_flow()),
            "{name}: no control flow near the entry point"
        );
    }
}

/// Branch targets found in a real binary must land inside the image.
#[test]
fn branch_targets_land_inside_the_image() {
    for name in ["macho-arm64", "elf-x86_64"] {
        let Some(path) = fixture(name) else { continue };
        let img = LoadedImage::open(&path, &LoadOptions::default()).unwrap();
        let mut d = dec(img.arch);
        let start = img.start_address().unwrap();
        let bytes = img.read_slice(start, 1024).unwrap();

        let mut checked = 0;
        for insn in decode_all(&mut d, &bytes, start, 128) {
            if let Some(target) = insn.flow.target() {
                assert!(
                    img.is_mapped(target),
                    "{name}: {} at {} targets unmapped {target}",
                    insn.mnemonic,
                    insn.va
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "{name}: found no direct branches to check");
    }
}

/// 32-bit x86 has no pc-relative addressing, so the address of a string is in the encoding
/// itself: as a bare immediate that `push` hands to a function, or as a memory operand with
/// no registers in it at all. Both were missed, which left every 32-bit binary with no data
/// references whatever — a string that is used ten times reads as one nothing points at.
#[test]
fn x86_32_reaches_data_by_absolute_address() {
    let mut d = dec(Arch::X86);
    let base = Va(0x0040_1000);
    // push 0x004b_1045 | mov eax, 0x004b_1045 | mov eax, [0x004b_1045] | add esp, 8
    let code: &[u8] = &[
        0x68, 0x45, 0x10, 0x4b, 0x00, // push offset 0x004b_1045
        0xb8, 0x45, 0x10, 0x4b, 0x00, // mov eax, 0x004b_1045
        0xa1, 0x45, 0x10, 0x4b, 0x00, // mov eax, ds:0x004b_1045
        0x83, 0xc4, 0x08, // add esp, 8
    ];
    let insns = decode_all(&mut d, code, base, 16);
    let refs: Vec<(u64, Vec<u64>)> = insns
        .iter()
        .map(|i| (i.va.raw(), i.refs.iter().map(|r| r.to.raw()).collect()))
        .collect();

    assert_eq!(
        refs[0].1,
        vec![0x004b_1045],
        "`push offset` is how a 32-bit binary passes a string: {:?}",
        insns[0].operands
    );
    assert_eq!(
        refs[1].1,
        vec![0x004b_1045],
        "and `mov reg, offset` the same"
    );
    assert_eq!(refs[2].1, vec![0x004b_1045], "as does an absolute load");
    // A small constant is a constant. Nothing maps address 8, so the analyser drops it,
    // but the decoder offering it at all is what lets the analyser decide.
    assert_eq!(refs[3].1, vec![8], "offered, for the analyser to reject");
}
