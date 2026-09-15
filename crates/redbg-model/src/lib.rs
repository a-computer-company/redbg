//! Pure data types shared by every other crate.
//!
//! Depends on **nothing** in the workspace (PLAN.md §4). No IO, no parsing, no formatting.
//! If you are tempted to add a sibling crate to this manifest, the type you are writing
//! belongs somewhere else.

pub mod addr;
pub mod error;
pub mod headers;
pub mod image;
pub mod insn;
pub mod mark;
pub mod memory;
pub mod provenance;
pub mod types;

pub use addr::{AddrRange, FileOffset, Rva, Va};
pub use error::{ErrorCode, RedbgError, Result};
pub use headers::{HeaderField, HeaderGroup};
pub use image::{
    Arch, BinFormat, Endian, Perms, Section, SectionKind, Segment, Slice, Symbol, SymbolKind,
};
pub use insn::{Flow, InsnClass, Instruction, Ref, RefKind};
pub use mark::{Mark, MarkKind, Marks, NumFormat};
pub use memory::{MemorySource, Region};
pub use provenance::Provenance;
pub use types::{
    Field, FieldInstance, Prototype, StructDef, Type, TypeDef, TypeStore, lay_out_struct,
};
