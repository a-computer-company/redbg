//! Object-file loading: ELF, PE, Mach-O (incl. fat), and raw blobs.
//!
//! Produces a `LoadedImage` plus the address map. All input is hostile (PLAN.md §3 Law 7):
//! never panic, never trust a length field, never allocate from a header value.

pub mod addrmap;
pub mod demangle;
pub mod fixups;
pub mod formats;
pub mod headers;
pub mod loader;
pub mod mmap;

pub use addrmap::{AddressMap, MapEntry};
pub use formats::detect;
pub use loader::{DetectedFormat, LoadOptions, LoadedImage, RawOptions};
pub use mmap::MappedFile;
