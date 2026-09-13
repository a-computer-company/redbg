//! Decoded instructions, and what redbg understands about them.
//!
//! The classification here is computed once by the decoder and consumed everywhere else:
//! the colouriser, the branch-arrow renderer, the recursive-descent analyser and the
//! data-flow walker all read [`InsnClass`] and [`Flow`] rather than inspecting mnemonic
//! text. Frontends must never re-derive this from strings (PLAN.md §3 Law 1) — `starts_with("j")`
//! matches `jmp`, and also `jae`, and also nothing at all on aarch64.

use crate::addr::Va;
use smallvec::SmallVec;

/// What kind of operation this is. Drives colour and analysis, not formatting.
#[derive(
    Clone, Copy, PartialEq, Eq, Debug, Default, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum InsnClass {
    /// Calls a subroutine.
    Call,
    /// Transfers control within a function.
    Jump,
    /// Returns from a subroutine.
    Return,
    Arithmetic,
    Logic,
    /// Moves data between registers and memory.
    Move,
    Compare,
    Stack,
    /// Floating point or vector.
    Vector,
    /// System, privileged, or interrupt.
    System,
    Nop,
    /// Decoding failed: these bytes are not a valid instruction.
    Invalid,
    #[default]
    Other,
}

impl InsnClass {
    /// Does control flow leave this instruction by some path other than falling through?
    pub const fn is_control_flow(self) -> bool {
        matches!(self, Self::Call | Self::Jump | Self::Return)
    }
}

/// Where control goes after this instruction. This is what the analyser walks.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "target")]
pub enum Flow {
    /// Continues to the next instruction.
    #[default]
    Fallthrough,
    /// Always transfers to a known address.
    Jump(Va),
    /// Transfers to a known address, or falls through.
    CondJump(Va),
    /// Calls a known address and (usually) comes back.
    Call(Va),
    /// Returns to the caller.
    Return,
    /// Transfers somewhere that is not statically known: `jmp rax`, `blr x8`, a jump table.
    ///
    /// Distinguishing this from a known target matters: recursive descent has to stop here
    /// rather than guess, and a function whose only exit is indirect is exactly the kind
    /// that a naive analyser silently truncates.
    Indirect,
    /// Calls somewhere not statically known.
    IndirectCall,
    /// Control does not continue: `ud2`, `hlt`, a call to a noreturn function.
    Halt,
}

impl Flow {
    /// The statically known target, if there is one.
    pub const fn target(self) -> Option<Va> {
        match self {
            Self::Jump(va) | Self::CondJump(va) | Self::Call(va) => Some(va),
            _ => None,
        }
    }

    /// Does execution continue at the following instruction?
    pub const fn falls_through(self) -> bool {
        matches!(
            self,
            Self::Fallthrough | Self::CondJump(_) | Self::Call(_) | Self::IndirectCall
        )
    }

    /// Does this end a basic block?
    pub const fn ends_block(self) -> bool {
        !matches!(self, Self::Fallthrough | Self::Call(_) | Self::IndirectCall)
    }
}

/// Why one address refers to another.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    Call,
    Jump,
    /// Reads data at the target.
    Read,
    /// Writes data at the target.
    Write,
    /// Takes the address of the target without dereferencing it — `lea`, `adrp`+`add`.
    /// Usually how a string or a function pointer is picked up.
    Pointer,
}

/// A reference from one instruction to an address.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub struct Ref {
    pub to: Va,
    pub kind: RefKind,
}

impl Ref {
    #[must_use]
    pub const fn new(to: Va, kind: RefKind) -> Self {
        Self { to, kind }
    }
}

/// One decoded instruction.
///
/// `mnemonic` and `operands` are owned because every decoder backend produces them as
/// freshly formatted text. The linear sweep in §7.5 does not construct these at all — it
/// uses the decoder's length-only path — so the allocation cost is paid once per *visible*
/// line, not once per instruction in the binary.
#[derive(Clone, Debug)]
pub struct Instruction {
    pub va: Va,
    pub len: u8,
    pub mnemonic: Box<str>,
    pub operands: Box<str>,
    pub class: InsnClass,
    pub flow: Flow,
    pub refs: SmallVec<[Ref; 2]>,
}

impl Instruction {
    /// Address of the next instruction, if this one falls through.
    pub fn next_va(&self) -> Va {
        self.va.offset(u64::from(self.len))
    }

    pub fn is_invalid(&self) -> bool {
        self.class == InsnClass::Invalid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditional_jumps_both_branch_and_fall_through() {
        let f = Flow::CondJump(Va(0x1000));
        assert_eq!(f.target(), Some(Va(0x1000)));
        assert!(f.falls_through(), "the not-taken path continues");
        assert!(f.ends_block(), "but the block still ends here");
    }

    #[test]
    fn unconditional_jumps_do_not_fall_through() {
        let f = Flow::Jump(Va(0x1000));
        assert!(!f.falls_through());
        assert!(f.ends_block());
    }

    #[test]
    fn calls_fall_through_and_do_not_end_a_block() {
        // A call is not a block terminator: execution comes back to the next instruction.
        // Treating it as one fragments every function into single-call blocks.
        let f = Flow::Call(Va(0x2000));
        assert!(f.falls_through());
        assert!(!f.ends_block());
        assert!(!Flow::IndirectCall.ends_block());
    }

    #[test]
    fn indirect_flow_has_no_static_target() {
        assert_eq!(Flow::Indirect.target(), None);
        assert_eq!(Flow::IndirectCall.target(), None);
        assert_eq!(Flow::Return.target(), None);
        assert!(Flow::Indirect.ends_block());
    }

    #[test]
    fn halt_terminates_everything() {
        assert!(!Flow::Halt.falls_through());
        assert!(Flow::Halt.ends_block());
        assert_eq!(Flow::Halt.target(), None);
    }

    #[test]
    fn control_flow_classes() {
        assert!(InsnClass::Call.is_control_flow());
        assert!(InsnClass::Jump.is_control_flow());
        assert!(InsnClass::Return.is_control_flow());
        assert!(!InsnClass::Move.is_control_flow());
        assert!(!InsnClass::Nop.is_control_flow());
    }
}
