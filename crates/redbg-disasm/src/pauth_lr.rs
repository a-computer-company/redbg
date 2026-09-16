//! `FEAT_PAuth_LR` (Armv9.5-A), which Capstone 5 does not decode.
//!
//! Apple's arm64e toolchain emits `pacibsppc` in the prologue and `retabsppc` in the
//! epilogue of nearly every function on recent Apple silicon. A decoder that gives up at an
//! encoding it does not know therefore gives up at the *first* instruction of almost every
//! function in such a binary, and takes the listing, the call graph and the xref index with
//! it — one missing opcode family reads as a broken loader.
//!
//! Consulted only after Capstone has declined the bytes, so nothing here can shadow an
//! encoding it already knows. The encodings were read out of Apple clang's assembler
//! (`clang -march=armv9.5-a+pauth-lr`) rather than transcribed from the manual.

use redbg_model::{Flow, InsnClass, Instruction, Va};
use smallvec::SmallVec;

/// Where the operand sits, for the four shapes this family uses.
#[derive(Clone, Copy, Debug)]
enum Shape {
    Bare,
    /// `Xn` in bits 9..5.
    RegAt5,
    /// `Xm` in bits 4..0.
    RegAt0,
    /// The signing site, as a count of instructions back from here, in bits 20..5.
    Label,
}

/// `(mask, value, mnemonic, operand shape, returns)`.
const TABLE: &[(u32, u32, &str, Shape, bool)] = &[
    (0xffff_ffff, 0xdac1_a3fe, "paciasppc", Shape::Bare, false),
    (0xffff_ffff, 0xdac1_a7fe, "pacibsppc", Shape::Bare, false),
    (0xffff_ffff, 0xdac1_83fe, "pacnbiasppc", Shape::Bare, false),
    (0xffff_ffff, 0xdac1_87fe, "pacnbibsppc", Shape::Bare, false),
    (0xffff_fc1f, 0xdac1_901e, "autiasppcr", Shape::RegAt5, false),
    (0xffff_fc1f, 0xdac1_941e, "autibsppcr", Shape::RegAt5, false),
    (0xffe0_001f, 0xf380_001f, "autiasppc", Shape::Label, false),
    (0xffe0_001f, 0xf3a0_001f, "autibsppc", Shape::Label, false),
    (0xffff_ffe0, 0xd65f_0be0, "retaasppcr", Shape::RegAt0, true),
    (0xffff_ffe0, 0xd65f_0fe0, "retabsppcr", Shape::RegAt0, true),
    (0xffe0_001f, 0x5500_001f, "retaasppc", Shape::Label, true),
    (0xffe0_001f, 0x5520_001f, "retabsppc", Shape::Label, true),
];

pub(crate) fn decode(bytes: &[u8], va: Va) -> Option<Instruction> {
    let word = word(bytes)?;
    let (_, _, mnemonic, shape, returns) = TABLE
        .iter()
        .find(|(mask, value, ..)| word & mask == *value)?;
    Some(Instruction {
        va,
        len: 4,
        mnemonic: (*mnemonic).into(),
        operands: operands(*shape, word, va).into(),
        class: if *returns {
            InsnClass::Return
        } else {
            InsnClass::Other
        },
        flow: if *returns {
            Flow::Return
        } else {
            Flow::Fallthrough
        },
        // A label here names where the return address was signed, not somewhere control
        // goes. Recording it as a reference would put an edge in the call graph that the
        // program never takes.
        refs: SmallVec::new(),
    })
}

pub(crate) fn decode_len(bytes: &[u8]) -> Option<u8> {
    let word = word(bytes)?;
    TABLE
        .iter()
        .any(|(mask, value, ..)| word & mask == *value)
        .then_some(4)
}

fn word(bytes: &[u8]) -> Option<u32> {
    bytes
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)
}

fn operands(shape: Shape, word: u32, va: Va) -> String {
    match shape {
        Shape::Bare => String::new(),
        Shape::RegAt5 => reg((word >> 5) & 0x1f),
        Shape::RegAt0 => reg(word & 0x1f),
        Shape::Label => {
            let back = u64::from((word >> 5) & 0xffff).saturating_mul(4);
            format!("#{:#x}", va.raw().saturating_sub(back))
        }
    }
}

fn reg(n: u32) -> String {
    if n == 31 {
        "xzr".to_string()
    } else {
        format!("x{n}")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The two encodings that started this: the prologue and epilogue of an arm64e function
    /// in a real system binary, whose label operands must resolve to each other.
    #[test]
    fn decodes_an_arm64e_prologue_and_epilogue() {
        let start = Va(0x1a5f_8b208);
        let prologue = decode(&[0xfe, 0xa7, 0xc1, 0xda], start).unwrap();
        assert_eq!(&*prologue.mnemonic, "pacibsppc");
        assert_eq!(prologue.flow, Flow::Fallthrough);

        // `retabsppc` names the address its return value was signed at, which is the
        // `pacibsppc` above — a decode that gets the immediate wrong points somewhere else.
        let epilogue = decode(&[0xdf, 0x01, 0x20, 0x55], Va(0x1a5f_8b240)).unwrap();
        assert_eq!(&*epilogue.mnemonic, "retabsppc");
        assert_eq!(&*epilogue.operands, "#0x1a5f8b208");
        assert_eq!(epilogue.class, InsnClass::Return);
        assert_eq!(epilogue.flow, Flow::Return, "or the walk runs past the end");
    }

    /// Every encoding here, as Apple clang's assembler emits it.
    #[test]
    fn decodes_the_whole_family() {
        let expect: &[(u32, &str, &str)] = &[
            (0xdac1_a3fe, "paciasppc", ""),
            (0xdac1_87fe, "pacnbibsppc", ""),
            (0xdac1_901e, "autiasppcr", "x0"),
            (0xdac1_93de, "autiasppcr", "x30"),
            (0xdac1_941e, "autibsppcr", "x0"),
            (0xd65f_0be0, "retaasppcr", "x0"),
            (0xd65f_0bfe, "retaasppcr", "x30"),
            (0xd65f_0fe0, "retabsppcr", "x0"),
        ];
        for (word, mnemonic, operands) in expect {
            let insn = decode(&word.to_le_bytes(), Va(0x1000)).unwrap();
            assert_eq!(&*insn.mnemonic, *mnemonic, "{word:#010x}");
            assert_eq!(&*insn.operands, *operands, "{word:#010x}");
            assert_eq!(insn.len, 4);
        }
    }

    /// The masks must not claim bytes that are not in this family at all.
    #[test]
    fn declines_everything_else() {
        for word in [0xd503_201fu32, 0xa9be_4ff4, 0xd65f_03c0, 0xffff_ffff, 0] {
            assert!(
                decode(&word.to_le_bytes(), Va(0x1000)).is_none(),
                "{word:#010x}"
            );
        }
        assert!(
            decode(&[0xfe, 0xa7, 0xc1], Va(0x1000)).is_none(),
            "short buffer"
        );
    }
}
