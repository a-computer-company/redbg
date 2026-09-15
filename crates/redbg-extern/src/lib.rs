//! External tool providers: Ghidra, Binary Ninja, IDA, radare2, binwalk, upx.
//!
//! Every provider is behind a trait, runs out of process with a timeout, and degrades to a
//! clear 'unavailable' rather than an error wall (PLAN.md Phase 4).

pub mod assemble;
pub mod carve;
pub mod decompiler;
pub mod discover;

pub use assemble::{Assembler, parse_hex};
pub use carve::{Binwalk, Finding};
pub use decompiler::{
    CodeLine, Decompilation, Decompiled, Decompiler, Ghidra, Ida, Plan, Produced,
};
pub use discover::{Tool, ToolStatus, find_binaryninja, find_ghidra, find_ida, survey, which};
