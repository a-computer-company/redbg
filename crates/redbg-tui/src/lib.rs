//! The terminal frontend.
//!
//! Layout, input mapping, rendering. No analysis, no parsing, no file IO (Law 1). Owns the
//! terminal guard that restores the screen on quit, panic, and signal.

pub mod app;
pub mod carve;
pub mod clipboard;
pub mod listing;
pub mod menu;
pub mod panel;
pub mod patch;
pub mod settings;
pub mod syntax;
pub mod terminal;
pub mod theme;

pub use app::{App, run};
pub use terminal::{TerminalGuard, install_panic_hook};
pub use theme::Theme;
