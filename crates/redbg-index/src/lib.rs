//! The hot index: rank/select instruction bitmap, CSR xrefs, arenas, snapshots.
//!
//! This crate is why navigation is instant (PLAN.md §7.3). Its on-disk format *is* its
//! in-memory format: warm open is `mmap` + validate, with no deserialisation pass.

pub mod code;
pub mod xref;

pub use code::{CodeIndex, CodeIndexBuilder};
pub use xref::{CsrParts, CsrView, Edge, Xref, XrefCounts, XrefIndex};
