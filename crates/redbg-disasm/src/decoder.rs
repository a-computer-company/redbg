//! The decoder interface.
//!
//! Two decode paths, deliberately:
//!
//! - [`Decoder::decode_len`] returns only an instruction's length. This is what the linear
//!   sweep (PLAN.md §7.5, tier T1) calls tens of millions of times to build the instruction
//!   boundary bitmap, so it must not format text or allocate.
//! - [`Decoder::decode`] returns everything, and is called once per *visible* line.
//!
//! Conflating the two is the reason naive disassemblers spend a second formatting strings
//! nobody will ever read.

use redbg_model::{Arch, Instruction, Va};

/// Decodes bytes into instructions for one architecture.
///
/// Not `Sync`: backends hold mutable engine state, so each thread makes its own. The
/// parallel sweep creates one per chunk, which costs microseconds and avoids locking on the
/// hottest path in the program.
pub trait Decoder {
    fn arch(&self) -> Arch;

    /// Longest instruction this architecture can encode.
    fn max_insn_len(&self) -> u8 {
        self.arch().max_insn_len()
    }

    /// Length of the instruction at `bytes[0]`, or `None` if it does not decode.
    ///
    /// `va` still matters: some encodings are address-dependent, and errors are reported
    /// against it.
    fn decode_len(&mut self, bytes: &[u8], va: Va) -> Option<u8>;

    /// Fully decode the instruction at `bytes[0]`.
    fn decode(&mut self, bytes: &[u8], va: Va) -> Option<Instruction>;

    /// Which registers the instruction at `bytes[0]` reads and which it writes.
    ///
    /// Separate from `decode` because it costs an extra walk of the operand list and
    /// almost nothing asks for it: this answers "what set this register", which is a
    /// question about one instruction the user is looking at, not about all of them.
    ///
    /// An architecture whose operands redbg cannot read returns `None` — not an empty
    /// answer, which would be indistinguishable from "nothing writes it" (Law 9).
    fn registers(&mut self, _bytes: &[u8], _va: Va) -> Option<RegisterUse> {
        None
    }
}

/// The registers one instruction touches, by name as the disassembly spells them.
///
/// Names rather than ids because that is what the operand text says, and matching the two
/// is the whole point: the user picks `w0` off the screen and asks what wrote it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegisterUse {
    pub reads: Vec<Box<str>>,
    pub writes: Vec<Box<str>>,
}

impl RegisterUse {
    #[must_use]
    pub fn writes(&self, reg: &str) -> bool {
        self.writes.iter().any(|r| &**r == reg)
    }

    #[must_use]
    pub fn mentions(&self, reg: &str) -> bool {
        self.writes(reg) || self.reads.iter().any(|r| &**r == reg)
    }
}

/// Decode instructions from `bytes` starting at `va` until the buffer runs out.
///
/// Stops at the first byte sequence that does not decode, rather than skipping it: in a
/// linear sweep an undecodable byte usually means the sweep has wandered into data, and
/// stepping over it invents instructions that are not there.
pub fn decode_all(decoder: &mut dyn Decoder, bytes: &[u8], va: Va, max: usize) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while out.len() < max && offset < bytes.len() {
        let Some(rest) = bytes.get(offset..) else {
            break;
        };
        let Some(insn) = decoder.decode(rest, va.offset(offset as u64)) else {
            break;
        };
        let len = insn.len as usize;
        if len == 0 {
            break; // a zero-length decode would loop forever
        }
        out.push(insn);
        offset += len;
    }
    out
}
