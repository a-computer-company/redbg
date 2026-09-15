//! Tiered analysis: functions, xrefs, strings, entropy, data flow, packing.
//!
//! Fills `redbg-index`. Every tier is cancellable, streams results, and publishes progress
//! (PLAN.md §7.5).

pub mod entropy;
pub mod functions;
pub mod golang;
pub mod progress;
pub mod runtime;
pub mod rustlang;
pub mod strings;
pub mod sweep;

pub use entropy::EntropyMap;
pub use functions::{Analysis, AnalysisStats, Function, analyze, scan_prologues};
pub use golang::GoReport;
pub use progress::{Monitor, Tier, TierState};
pub use rustlang::RustReport;
pub use strings::{Encoding, StringRec, StringTable};
pub use sweep::{SweepStats, default_budget, sweep, sweep_parallel};
