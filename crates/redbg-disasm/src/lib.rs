//! Architecture abstraction, instruction decoding, and the listing line model.
//!
//! Decoders are pluggable behind `Decoder`. Instruction classification lives here, never in
//! the frontend (PLAN.md §3 Law 1).

pub mod capstone_backend;
pub mod decoder;
mod pauth_lr;

pub use capstone_backend::CapstoneDecoder;
pub use decoder::{Decoder, RegisterUse, decode_all};
