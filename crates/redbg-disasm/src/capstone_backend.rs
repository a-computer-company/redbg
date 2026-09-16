//! Capstone-backed decoding.
//!
//! Capstone is chosen for breadth: x86, x86-64, aarch64 and arm from one dependency, all
//! well tested against real binaries. `iced-x86` decodes x86 roughly an order of magnitude
//! faster and may replace that path in Phase 8 — but only behind a benchmark that proves it,
//! and behind this same trait.
//!
//! Everything here reads Capstone's **structured** detail — instruction groups, typed
//! operands, condition codes — and never its rendered text. Rendered text varies by
//! architecture and syntax flavour (aarch64 writes branch targets as `#0x1000`, x86 as
//! `0x1000`), so parsing it is both fragile and silently arch-specific.

use capstone::arch::{ArchDetail, BuildsCapstone, BuildsCapstoneEndian, BuildsCapstoneSyntax};
use capstone::arch::{DetailsArchInsn, arm, arm64, x86};
use capstone::{AccessType, Capstone, InsnDetail, InsnGroupId, InsnGroupType};
use redbg_model::{
    Arch, Endian, ErrorCode, Flow, InsnClass, Instruction, RedbgError, Ref, RefKind, Result, Va,
};
use smallvec::SmallVec;

use crate::decoder::Decoder;

pub struct CapstoneDecoder {
    cs: Capstone,
    arch: Arch,
}

impl std::fmt::Debug for CapstoneDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The Capstone handle itself has no useful debug representation.
        f.debug_struct("CapstoneDecoder")
            .field("arch", &self.arch)
            .finish_non_exhaustive()
    }
}

impl CapstoneDecoder {
    /// Build a decoder for `arch`.
    ///
    /// `detail` controls whether operand, group and register information is produced.
    /// Turning it off is markedly faster, which is why the linear sweep uses a separate
    /// detail-free decoder from the one the listing uses.
    pub fn new(arch: Arch, endian: Endian, detail: bool) -> Result<Self> {
        let big = matches!(endian, Endian::Big);
        let endian = if big {
            capstone::Endian::Big
        } else {
            capstone::Endian::Little
        };
        let built = match arch {
            Arch::X86_64 => Capstone::new()
                .x86()
                .mode(x86::ArchMode::Mode64)
                .syntax(x86::ArchSyntax::Intel)
                .detail(detail)
                .build(),
            Arch::X86 => Capstone::new()
                .x86()
                .mode(x86::ArchMode::Mode32)
                .syntax(x86::ArchSyntax::Intel)
                .detail(detail)
                .build(),
            Arch::Aarch64 => Capstone::new()
                .arm64()
                .mode(arm64::ArchMode::Arm)
                .endian(endian)
                .detail(detail)
                .build(),
            Arch::Arm => Capstone::new()
                .arm()
                .mode(arm::ArchMode::Arm)
                .endian(endian)
                .detail(detail)
                .build(),
            other => {
                return Err(RedbgError::new(
                    ErrorCode::Unsupported,
                    format!("no decoder for {other} yet"),
                )
                .with_hint("x86, x86_64, aarch64 and arm are supported"));
            }
        };
        let cs = built.map_err(|e| {
            RedbgError::new(
                ErrorCode::Unsupported,
                format!("capstone rejected {arch}: {e}"),
            )
        })?;
        Ok(Self { cs, arch })
    }
}

impl Decoder for CapstoneDecoder {
    fn arch(&self) -> Arch {
        self.arch
    }

    fn decode_len(&mut self, bytes: &[u8], va: Va) -> Option<u8> {
        // `disasm_count(.., 1)` decodes exactly one instruction and stops, so this does not
        // pay for the rest of the buffer.
        if let Ok(insns) = self.cs.disasm_count(bytes, va.raw(), 1)
            && let Some(insn) = insns.iter().next()
            && let Ok(len) = u8::try_from(insn.len())
            && len > 0
        {
            return Some(len);
        }
        self.decode_extra_len(bytes)
    }

    fn decode(&mut self, bytes: &[u8], va: Va) -> Option<Instruction> {
        self.decode_capstone(bytes, va)
            .or_else(|| self.decode_extra(bytes, va))
    }

    fn registers(&mut self, bytes: &[u8], va: Va) -> Option<crate::RegisterUse> {
        self.registers_inner(bytes, va)
    }
}

impl CapstoneDecoder {
    /// Encodings Capstone does not know, tried only once it has declined the bytes.
    ///
    /// Ordering matters: nothing consulted here can shadow an instruction Capstone decodes,
    /// so adding to it can only ever turn a failure into an answer.
    fn decode_extra(&self, bytes: &[u8], va: Va) -> Option<Instruction> {
        match self.arch {
            Arch::Aarch64 => crate::pauth_lr::decode(bytes, va),
            _ => None,
        }
    }

    fn decode_extra_len(&self, bytes: &[u8]) -> Option<u8> {
        match self.arch {
            Arch::Aarch64 => crate::pauth_lr::decode_len(bytes),
            _ => None,
        }
    }

    fn decode_capstone(&mut self, bytes: &[u8], va: Va) -> Option<Instruction> {
        let insns = self.cs.disasm_count(bytes, va.raw(), 1).ok()?;
        let insn = insns.iter().next()?;
        let len = u8::try_from(insn.len()).ok().filter(|n| *n > 0)?;
        let mnemonic = insn.mnemonic().unwrap_or("(bad)");
        let operands = insn.op_str().unwrap_or("");

        let Ok(detail) = self.cs.insn_detail(insn) else {
            // Without detail there is nothing trustworthy to say about control flow, and
            // guessing would corrupt the call graph. Fall through is the safe answer.
            return Some(Instruction {
                va,
                len,
                mnemonic: mnemonic.into(),
                operands: operands.into(),
                class: InsnClass::Other,
                flow: Flow::Fallthrough,
                refs: SmallVec::new(),
            });
        };

        let groups = detail.groups();
        let class = classify(mnemonic, groups);
        let flow = control_flow(self.arch, insn.id().0, mnemonic, &detail, groups);

        let mut refs: SmallVec<[Ref; 2]> = SmallVec::new();
        match flow {
            Flow::Call(to) => refs.push(Ref::new(to, RefKind::Call)),
            Flow::Jump(to) | Flow::CondJump(to) => refs.push(Ref::new(to, RefKind::Jump)),
            _ => {}
        }
        if let Some(data) = data_ref(self.arch, va, len, mnemonic, flow, &detail) {
            refs.push(data);
        }

        Some(Instruction {
            va,
            len,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            class,
            flow,
            refs,
        })
    }

    fn registers_inner(&mut self, bytes: &[u8], va: Va) -> Option<crate::RegisterUse> {
        let insns = self.cs.disasm_count(bytes, va.raw(), 1).ok()?;
        let insn = insns.iter().next()?;
        let detail = self.cs.insn_detail(insn).ok()?;
        let mut used = crate::RegisterUse::default();

        // A memory operand's base and index are read to form the address even when the
        // operand as a whole is written: `str x0, [x1]` reads x1, it does not set it.
        let mut note =
            |cs: &Capstone, id: capstone::RegId, access: Option<AccessType>, addr: bool| {
                let Some(name) = cs.reg_name(id) else { return };
                if name.is_empty() {
                    return;
                }
                // An address register is read whatever the operand's own access says, and
                // an operand with no access information counts as read: claiming a write
                // that is not one would send the user to a line that did nothing of the
                // kind.
                let writes =
                    !addr && matches!(access, Some(AccessType::WriteOnly | AccessType::ReadWrite));
                let reads = !writes || matches!(access, Some(AccessType::ReadWrite));
                if reads {
                    used.reads.push(name.clone().into_boxed_str());
                }
                if writes {
                    used.writes.push(name.into_boxed_str());
                }
            };

        match detail.arch_detail() {
            ArchDetail::Arm64Detail(d) => {
                for op in d.operands() {
                    match op.op_type {
                        arm64::Arm64OperandType::Reg(id) => note(&self.cs, id, op.access, false),
                        arm64::Arm64OperandType::Mem(mem) => {
                            note(&self.cs, mem.base(), op.access, true);
                            note(&self.cs, mem.index(), op.access, true);
                        }
                        _ => {}
                    }
                }
            }
            ArchDetail::X86Detail(d) => {
                for op in d.operands() {
                    match op.op_type {
                        x86::X86OperandType::Reg(id) => note(&self.cs, id, op.access, false),
                        x86::X86OperandType::Mem(mem) => {
                            note(&self.cs, mem.base(), op.access, true);
                            note(&self.cs, mem.index(), op.access, true);
                        }
                        _ => {}
                    }
                }
            }
            // Another architecture's operands are not read here, and "nothing writes this"
            // is a different claim from "I cannot tell" (Law 9).
            _ => return None,
        }
        // Registers the encoding touches without naming: the flags a compare sets, the
        // stack pointer a push moves. They are not selectable on screen, but "what set
        // this" has to know about them or it walks straight past the answer.
        for id in detail.regs_read() {
            if let Some(name) = self.cs.reg_name(*id).filter(|n| !n.is_empty()) {
                used.reads.push(name.into_boxed_str());
            }
        }
        for id in detail.regs_write() {
            if let Some(name) = self.cs.reg_name(*id).filter(|n| !n.is_empty()) {
                used.writes.push(name.into_boxed_str());
            }
        }

        Some(used)
    }
}

fn has(groups: &[InsnGroupId], want: u32) -> bool {
    u8::try_from(want).is_ok_and(|w| groups.iter().any(|g| g.0 == w))
}

/// Classify an instruction.
///
/// Control-flow classes come from Capstone's instruction-group tables, so they are correct
/// for every architecture. The rest falls back to the mnemonic — which only affects colour,
/// never analysis. A misfiled `Arithmetic` is cosmetic; a misfiled `Call` would corrupt the
/// call graph, which is exactly why the control-flow half never touches strings.
fn classify(mnemonic: &str, groups: &[InsnGroupId]) -> InsnClass {
    if has(groups, InsnGroupType::CS_GRP_CALL) {
        return InsnClass::Call;
    }
    if has(groups, InsnGroupType::CS_GRP_RET) || has(groups, InsnGroupType::CS_GRP_IRET) {
        return InsnClass::Return;
    }
    if has(groups, InsnGroupType::CS_GRP_JUMP) {
        return InsnClass::Jump;
    }
    if has(groups, InsnGroupType::CS_GRP_INT) || has(groups, InsnGroupType::CS_GRP_PRIVILEGE) {
        return InsnClass::System;
    }

    let m = mnemonic.trim();
    // aarch64 suffixes conditions and sizes onto the base mnemonic (`b.eq`, `ldrb`).
    let base = m.split('.').next().unwrap_or(m);
    match base {
        "nop" | "nopw" | "nopl" | "hint" => InsnClass::Nop,
        "push" | "pop" | "pushfq" | "popfq" | "stp" | "ldp" => InsnClass::Stack,
        "mov" | "movz" | "movk" | "movn" | "lea" | "ldr" | "str" | "ldur" | "stur" | "adrp"
        | "adr" | "movabs" | "movsx" | "movzx" | "ldrb" | "strb" | "ldrh" | "strh" | "ldrsw" => {
            InsnClass::Move
        }
        "cmp" | "test" | "cmn" | "tst" | "ccmp" | "fcmp" => InsnClass::Compare,
        "add" | "sub" | "mul" | "div" | "idiv" | "imul" | "neg" | "adds" | "subs" | "madd"
        | "msub" | "sdiv" | "udiv" | "inc" | "dec" => InsnClass::Arithmetic,
        "and" | "or" | "xor" | "not" | "shl" | "shr" | "sar" | "ror" | "rol" | "orr" | "eor"
        | "bic" | "lsl" | "lsr" | "asr" | "ands" => InsnClass::Logic,
        "syscall" | "svc" | "int" | "int3" | "brk" | "hlt" | "mrs" | "msr" | "eret" | "ud2"
        | "udf" => InsnClass::System,
        _ if base.starts_with('f') || base.starts_with('v') => InsnClass::Vector,
        _ => InsnClass::Other,
    }
}

/// Work out where control goes after this instruction.
fn control_flow(
    arch: Arch,
    insn_id: u32,
    mnemonic: &str,
    detail: &InsnDetail,
    groups: &[InsnGroupId],
) -> Flow {
    if is_halt(mnemonic) {
        return Flow::Halt;
    }
    if has(groups, InsnGroupType::CS_GRP_RET) || has(groups, InsnGroupType::CS_GRP_IRET) {
        return Flow::Return;
    }
    let is_call = has(groups, InsnGroupType::CS_GRP_CALL);
    let is_jump = has(groups, InsnGroupType::CS_GRP_JUMP);
    if !is_call && !is_jump {
        return Flow::Fallthrough;
    }

    // A direct branch carries its target as an immediate operand; anything else — a
    // register, a memory dereference, a jump table — is indirect. Treating an unresolved
    // target as indirect rather than guessing is what stops recursive descent inventing
    // control flow that does not exist.
    let Some(target) = branch_target(detail) else {
        return if is_call {
            Flow::IndirectCall
        } else {
            Flow::Indirect
        };
    };
    if is_call {
        return Flow::Call(target);
    }
    if is_conditional(arch, insn_id, mnemonic, detail) {
        Flow::CondJump(target)
    } else {
        Flow::Jump(target)
    }
}

/// Instructions after which execution does not continue.
fn is_halt(mnemonic: &str) -> bool {
    matches!(mnemonic.trim(), "ud2" | "udf" | "hlt" | "brk")
}

/// The last immediate operand, which is the branch target on every architecture here.
///
/// "Last" rather than "first" because compare-and-branch forms put the tested register
/// first: aarch64 `cbz x0, #0x1018` has operands `[Reg, Imm]`.
fn branch_target(detail: &InsnDetail) -> Option<Va> {
    let imm = match detail.arch_detail() {
        ArchDetail::X86Detail(d) => d
            .operands()
            .filter_map(|op| match op.op_type {
                x86::X86OperandType::Imm(v) => Some(v),
                _ => None,
            })
            .last(),
        ArchDetail::Arm64Detail(d) => d
            .operands()
            .filter_map(|op| match op.op_type {
                arm64::Arm64OperandType::Imm(v) => Some(v),
                _ => None,
            })
            .last(),
        ArchDetail::ArmDetail(d) => d
            .operands()
            .filter_map(|op| match op.op_type {
                arm::ArmOperandType::Imm(v) => Some(i64::from(v)),
                _ => None,
            })
            .last(),
        _ => None,
    }?;
    u64::try_from(imm).ok().map(Va)
}

/// Does this branch also fall through?
fn is_conditional(arch: Arch, insn_id: u32, mnemonic: &str, detail: &InsnDetail) -> bool {
    match arch {
        // Every x86 jump except `jmp`/`ljmp` is conditional, and the instruction id says so
        // exactly — `b` and `b.eq` would be indistinguishable by id on aarch64, but x86
        // gives every `jcc` its own.
        Arch::X86 | Arch::X86_64 => {
            insn_id != x86::X86Insn::X86_INS_JMP as u32
                && insn_id != x86::X86Insn::X86_INS_LJMP as u32
        }
        Arch::Aarch64 => {
            let conditional_cc = matches!(
                detail.arch_detail(),
                ArchDetail::Arm64Detail(ref d)
                    if !matches!(
                        d.cc(),
                        arm64::Arm64CC::ARM64_CC_INVALID | arm64::Arm64CC::ARM64_CC_AL
                    )
            );
            // Compare-and-branch and test-and-branch are conditional but carry no condition
            // code, so Capstone reports `ARM64_CC_INVALID` for them. Without this they would
            // be read as unconditional and the fallthrough path would be lost — which
            // silently truncates every loop built on `cbnz`.
            conditional_cc || matches!(mnemonic.trim(), "cbz" | "cbnz" | "tbz" | "tbnz")
        }
        Arch::Arm => matches!(
            detail.arch_detail(),
            ArchDetail::ArmDetail(ref d)
                if !matches!(d.cc(), arm::ArmCC::ARM_CC_AL | arm::ArmCC::ARM_CC_INVALID)
        ),
        _ => true,
    }
}

/// A reference to data computed from the program counter.
///
/// This is what makes string references visible in the listing: on x86-64 a string is
/// almost always reached through `lea rsi, [rip + disp]`, and without resolving it the
/// operand is an opaque offset. aarch64's `adrp` gives only the page; pairing it with the
/// following `add`/`ldr` needs two instructions and so happens in analysis (Phase 2) — the
/// page address is recorded here so that pass has something to build on.
/// Where an instruction reaches for data, for the reference graph.
///
/// The architectures get at data three different ways, and all three have to be read or a
/// string looks like something nothing points at:
///
/// - **x86-64** addresses data relative to the program counter: `[rip + disp]`.
/// - **32-bit x86** has no such mode, so the address is in the encoding itself — either a
///   memory operand with no registers in it (`ds:0x4b1045`) or a bare immediate that `push`
///   hands to a function (`push offset str`). Reading only the first form, and only for
///   x86-64, is what left every 32-bit binary with no data references at all.
/// - **aarch64** needs two instructions; this reports the `adrp` half and the caller pairs
///   it with the `add`/`ldr` that follows.
///
/// An immediate is a *candidate* rather than a reference: any constant can look like an
/// address. The caller keeps the ones that land in the image and drops the rest, which is
/// the only place that can tell the difference.
fn data_ref(
    arch: Arch,
    va: Va,
    len: u8,
    mnemonic: &str,
    flow: Flow,
    detail: &InsnDetail,
) -> Option<Ref> {
    match arch {
        Arch::X86 | Arch::X86_64 => {
            let ArchDetail::X86Detail(d) = detail.arch_detail() else {
                return None;
            };
            // `lea` takes the address of a thing; everything else touches the thing itself.
            let kind = if mnemonic.trim() == "lea" {
                RefKind::Pointer
            } else {
                RefKind::Read
            };
            let rip = capstone::RegId(u16::try_from(x86::X86Reg::X86_REG_RIP).unwrap_or(0));
            let none = capstone::RegId(u16::try_from(x86::X86Reg::X86_REG_INVALID).unwrap_or(0));
            for op in d.operands() {
                let x86::X86OperandType::Mem(mem) = op.op_type else {
                    continue;
                };
                if mem.base() == rip {
                    // rip-relative displacement is from the *end* of the instruction.
                    let base = va.raw().wrapping_add(u64::from(len));
                    return Some(Ref::new(Va(base.wrapping_add_signed(mem.disp())), kind));
                }
                // No base and no index: the displacement is the whole address. This is how
                // 32-bit code names a global.
                if mem.base() == none && mem.index() == none && mem.disp() != 0 {
                    return Some(Ref::new(Va(mem.disp().cast_unsigned()), kind));
                }
            }
            // A branch's immediate is its target and is already reported as control flow;
            // reporting it again here would double every call in the graph.
            if !matches!(flow, Flow::Fallthrough) {
                return None;
            }
            d.operands().find_map(|op| match op.op_type {
                x86::X86OperandType::Imm(v) => u64::try_from(v)
                    .ok()
                    .map(|addr| Ref::new(Va(addr), RefKind::Pointer)),
                _ => None,
            })
        }
        Arch::Aarch64 if mnemonic.trim() == "adrp" => {
            let ArchDetail::Arm64Detail(d) = detail.arch_detail() else {
                return None;
            };
            let imm = d.operands().find_map(|op| match op.op_type {
                arm64::Arm64OperandType::Imm(v) => Some(v),
                _ => None,
            })?;
            u64::try_from(imm)
                .ok()
                .map(|page| Ref::new(Va(page), RefKind::Pointer))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    #[test]
    fn register_access_says_which_side_of_a_move_is_written() {
        // `mov x20, x0` on aarch64: x20 is set, x0 is read. Getting this backwards would
        // walk the user to the wrong instruction every time.
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let used = d.registers(&[0xf4, 0x03, 0x00, 0xaa], Va(0x1000)).unwrap();
        assert!(used.writes("x20"), "{used:?}");
        assert!(!used.writes("x0"), "{used:?}");
        assert!(used.mentions("x0"), "{used:?}");
    }

    #[test]
    fn a_store_reads_its_address_register_rather_than_writing_it() {
        // `str xzr, [x21, #0x10]` \u2014 x21 forms the address, so it is read. Treating it as
        // written would make every store look like the definition of its base pointer.
        let mut d = CapstoneDecoder::new(Arch::Aarch64, Endian::Little, true).unwrap();
        let used = d.registers(&[0xbf, 0x0a, 0x00, 0xf9], Va(0x1000)).unwrap();
        assert!(used.mentions("x21"), "{used:?}");
        assert!(!used.writes("x21"), "{used:?}");
    }
    use super::*;

    #[test]
    fn unsupported_architectures_are_refused_clearly() {
        let err = CapstoneDecoder::new(Arch::Mips, Endian::Little, true).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
        assert!(err.message().contains("mips"));
    }

    #[test]
    fn halts_are_recognised() {
        assert!(is_halt("ud2"));
        assert!(is_halt(" brk "));
        assert!(!is_halt("nop"));
        assert!(!is_halt("ret"));
    }
}
