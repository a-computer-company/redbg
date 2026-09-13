//! Tiered analysis: functions, xrefs, strings, entropy, data flow, packing.
//!
//! Fills `redbg-index`. Every tier is cancellable, streams results, and publishes progress
//! (PLAN.md §7.5).

pub mod entropy;
pub mod functions;
pub mod strings;
pub mod sweep;

pub use entropy::EntropyMap;
pub use functions::{Analysis, AnalysisStats, Function, analyze, scan_prologues};
pub use strings::{Encoding, StringRec, StringTable};
pub use sweep::{SweepStats, default_budget, sweep};
