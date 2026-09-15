//! Propagating a struct type along a register.
//!
//! Knowing that `a1` is a `Task *` is only useful if it answers the next question: which
//! fields does this function actually touch? That means following the register forward from
//! the point the type is known and naming every `[reg + offset]` the code reads or writes.
//!
//! The walk is deliberately a straight-line one. It follows the listing from a starting
//! address and stops when the register is written, because at that point the pointer is no
//! longer the thing the type described — continuing would attribute a later object's fields
//! to this one. Following it across branches needs the control-flow-graph dataflow redbg does
//! not have yet, and guessing at it would produce confident nonsense; a short honest trace
//! beats a long wrong one.
//!
//! Displacements are read out of the operand text rather than a structured operand, matching
//! how [`redbg_disasm::RegisterUse`] already names registers: the disassembler's spelling is
//! what the user sees and what they type.

use redbg_model::{StructDef, Type, TypeStore};
use serde::Serialize;

/// One instruction that touched a field of the traced structure.
#[derive(Clone, Debug, Serialize)]
pub struct FieldAccess {
    pub va: String,
    /// The instruction as the listing renders it.
    pub text: String,
    pub offset: i64,
    /// The field the offset lands in, when it lands in one.
    pub field: Option<String>,
    pub ty: Option<String>,
    /// True when the offset is inside a field but not at its start — an access to part of a
    /// larger member, which is worth showing differently from a clean hit.
    pub interior: bool,
}

/// The displacement of a memory operand based on `reg`, if this instruction has one.
///
/// Handles the two syntaxes redbg's architectures produce: Intel's `qword ptr [rdi + 0x60]`
/// and AArch64/ARM's `[x0, #0x60]`. A bare `[rdi]` is offset zero, which is a real access to
/// the first field and must not be confused with "no match".
#[must_use]
pub fn displacement(operands: &str, reg: &str) -> Option<i64> {
    let mut rest = operands;
    while let Some(open) = rest.find('[') {
        let after = rest.get(open + 1..)?;
        let close = after.find(']')?;
        let inside = after.get(..close)?;
        rest = after.get(close + 1..)?;

        // The base register is the first token inside the brackets.
        let mut parts = inside.splitn(2, [',', '+', '-']);
        let base = parts.next().unwrap_or_default().trim();
        if base != reg {
            continue;
        }
        let Some(tail) = parts.next() else {
            // `[rdi]` — the object's first field.
            return Some(0);
        };
        // Recover the sign the split consumed.
        let negative = inside
            .get(base.len()..)
            .is_some_and(|s| s.trim_start().starts_with('-'));
        let tail = tail.trim().trim_start_matches('#').trim();
        // An index register (`[rax + rcx*4]`) is not a fixed field offset; decline it rather
        // than reporting the wrong member.
        if tail.contains('*') || tail.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            return None;
        }
        let magnitude = parse_number(tail)?;
        return Some(if negative { -magnitude } else { magnitude });
    }
    None
}

fn parse_number(text: &str) -> Option<i64> {
    let text = text.trim().trim_start_matches('#').trim();
    let (text, negative) = text
        .strip_prefix('-')
        .map_or((text, false), |rest| (rest, true));
    let value = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        text.parse::<i64>().ok()?
    };
    Some(if negative { -value } else { value })
}

/// The field an offset lands in, with whether it landed inside rather than at the start.
#[must_use]
pub fn field_at(def: &StructDef, store: &TypeStore, offset: i64) -> Option<(String, Type, bool)> {
    let offset = u64::try_from(offset).ok()?;
    for field in &def.fields {
        let size = field.ty.size(store).unwrap_or(1).max(1);
        if offset >= field.offset && offset < field.offset.saturating_add(size) {
            return Some((field.name.clone(), field.ty.clone(), offset != field.offset));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use redbg_model::{TypeDef, lay_out_struct};

    #[test]
    fn intel_memory_operands_give_up_their_displacement() {
        assert_eq!(
            displacement("qword ptr [rdi + 0x60], rax", "rdi"),
            Some(0x60)
        );
        assert_eq!(displacement("rax, qword ptr [rdi + 8]", "rdi"), Some(8));
        assert_eq!(displacement("rax, qword ptr [rdi]", "rdi"), Some(0));
        assert_eq!(
            displacement("rax, qword ptr [rdi - 0x10]", "rdi"),
            Some(-0x10)
        );
        // A different base register is not this object.
        assert_eq!(displacement("rax, qword ptr [rsi + 0x60]", "rdi"), None);
    }

    #[test]
    fn aarch64_memory_operands_give_up_their_displacement() {
        assert_eq!(displacement("x1, [x0, #0x60]", "x0"), Some(0x60));
        assert_eq!(displacement("x1, [x0]", "x0"), Some(0));
        assert_eq!(displacement("x1, [x0, #-8]", "x0"), Some(-8));
        assert_eq!(displacement("w1, [x2, #4]", "x0"), None);
    }

    #[test]
    fn an_indexed_access_is_declined_rather_than_misreported() {
        // `[rax + rcx*4]` has no single field offset; naming one would be a guess.
        assert_eq!(displacement("rdx, qword ptr [rax + rcx*4]", "rax"), None);
        assert_eq!(displacement("rdx, qword ptr [rax + rcx]", "rax"), None);
    }

    #[test]
    fn offsets_resolve_to_the_field_that_contains_them() {
        let store = TypeStore::new();
        let def = lay_out_struct(
            "Task",
            vec![
                (
                    "id".into(),
                    Type::Int {
                        signed: false,
                        bytes: 4,
                    },
                ),
                (
                    "flags".into(),
                    Type::Int {
                        signed: false,
                        bytes: 4,
                    },
                ),
                (
                    "name".into(),
                    Type::Pointer(Box::new(Type::Int {
                        signed: true,
                        bytes: 1,
                    })),
                ),
            ],
            &store,
        );
        let mut store = TypeStore::new();
        store.insert(TypeDef::Struct(def.clone()));

        let (name, _, interior) = field_at(&def, &store, 0).unwrap();
        assert_eq!(name, "id");
        assert!(!interior);

        let (name, _, interior) = field_at(&def, &store, 8).unwrap();
        assert_eq!(name, "name");
        assert!(!interior);

        // Two bytes into `flags` is still `flags`, but flagged as an interior access.
        let (name, _, interior) = field_at(&def, &store, 6).unwrap();
        assert_eq!(name, "flags");
        assert!(interior);

        // Past the end of the struct belongs to no field.
        assert!(field_at(&def, &store, 64).is_none());
    }
}
