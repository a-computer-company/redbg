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

use redbg_model::{Arch, Flow, InsnClass, Instruction, Va};
use smallvec::SmallVec;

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
/// Bytes that do not decode become one [`InsnClass::Invalid`] placeholder of the
/// architecture's instruction alignment, and decoding continues past them. Stopping instead
/// — which is what this did — loses the whole function to a single opcode the decoder has
/// not been taught, and there is nothing to resynchronise on a fixed-width ISA: the next
/// instruction begins exactly `insn_align` bytes along. The placeholder is what an
/// assembler would emit to reproduce the bytes, so the line names the opcode that failed
/// rather than leaving an empty listing to be explained.
pub fn decode_all(decoder: &mut dyn Decoder, bytes: &[u8], va: Va, max: usize) -> Vec<Instruction> {
    let align = usize::try_from(decoder.arch().insn_align())
        .unwrap_or(1)
        .max(1);
    let mut out = Vec::new();
    let mut offset = 0usize;
    while out.len() < max && offset < bytes.len() {
        let Some(rest) = bytes.get(offset..) else {
            break;
        };
        let at = va.offset(offset as u64);
        // A zero-length decode would loop forever, so it counts as a failure to decode.
        let insn = decoder
            .decode(rest, at)
            .filter(|i| i.len > 0)
            .unwrap_or_else(|| undecodable(rest, at, align));
        offset += usize::from(insn.len);
        out.push(insn);
    }
    out
}

/// The placeholder for bytes that do not decode.
fn undecodable(bytes: &[u8], va: Va, align: usize) -> Instruction {
    let (mnemonic, operands, len) = match bytes.get(..align.min(4)) {
        Some(&[a, b, c, d]) => (
            ".word",
            format!("{:#010x}", u32::from_le_bytes([a, b, c, d])),
            4u8,
        ),
        Some(&[a, b]) => (".short", format!("{:#06x}", u16::from_le_bytes([a, b])), 2),
        _ => (
            ".byte",
            format!("{:#04x}", bytes.first().copied().unwrap_or(0)),
            1,
        ),
    };
    Instruction {
        va,
        len,
        mnemonic: mnemonic.into(),
        operands: operands.into(),
        class: InsnClass::Invalid,
        flow: Flow::Fallthrough,
        refs: SmallVec::new(),
    }
}
