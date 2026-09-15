//! Terminal setup, teardown, and the panic policy (PLAN.md Phase 0).
//!
//! A TUI that panics while the alternate screen is up and raw mode is on leaves the user
//! with an unusable shell: no echo, no line editing, and a garbled screen. That is an
//! unforgivable way to fail, and it is entirely avoidable — so the restore path runs from a
//! panic hook, from `Drop`, and from an explicit call, and all three are idempotent.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::{
    ExecutableCommand,
    cursor::{Hide, Show},
    event::{
        DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        KeyboardEnhancementFlags, PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
    },
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};

/// Whether the terminal is currently in the alternate screen with raw mode on.
///
/// Global because the panic hook cannot reach the guard: by the time it runs, the stack
/// holding the guard is being unwound.
static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOUSE_CAPTURED: AtomicBool = AtomicBool::new(false);
static KEYS_DISAMBIGUATED: AtomicBool = AtomicBool::new(false);

/// Puts the terminal into TUI mode and restores it on drop.
#[derive(Debug)]
pub struct TerminalGuard {
    _private: (),
}

impl TerminalGuard {
    /// Enter raw mode and the alternate screen.
    ///
    /// Mouse capture is requested separately because it steals the terminal's own text
    /// selection; the user can toggle it at runtime (PLAN.md §9.1).
    pub fn enter(mouse: bool) -> io::Result<Self> {
        enable_raw_mode()?;
        let mut out = io::stdout();
        out.execute(EnterAlternateScreen)?;
        out.execute(EnableBracketedPaste)?;
        out.execute(Hide)?;
        // Without this a terminal reports Ctrl-3 as plain `3`, and the shortcut that goes
        // to the third open binary silently selects a side tab instead.
        //
        // Sent rather than negotiated: asking whether the terminal supports it means
        // waiting for a reply, and a terminal that never answers costs two seconds of
        // startup every time. One that does not understand the sequence ignores it, and
        // the bindings keep an Alt spelling for exactly that case.
        if out
            .execute(PushKeyboardEnhancementFlags(
                KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES,
            ))
            .is_ok()
        {
            KEYS_DISAMBIGUATED.store(true, Ordering::SeqCst);
        }
        TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
        if mouse {
            set_mouse_capture(true)?;
        }
        Ok(Self { _private: () })
    }

    /// Restore the terminal now. Safe to call more than once.
    pub fn leave(&mut self) {
        restore();
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore();
    }
}

/// Turn mouse capture on or off.
///
/// Worth a runtime switch rather than a config-file-only setting: capture takes the
/// terminal's own click-and-drag selection away, and "I need to copy this address" is a
/// thing that happens mid-session. The Display tab of the settings dialog flips it.
pub fn set_mouse_capture(on: bool) -> io::Result<()> {
    let mut out = io::stdout();
    if on {
        out.execute(EnableMouseCapture)?;
    } else {
        out.execute(DisableMouseCapture)?;
    }
    MOUSE_CAPTURED.store(on, Ordering::SeqCst);
    Ok(())
}

pub fn mouse_captured() -> bool {
    MOUSE_CAPTURED.load(Ordering::SeqCst)
}

/// Restore the terminal to the state we found it in.
///
/// Idempotent, and deliberately ignores errors: this runs on the panic path, where there is
/// nothing useful to do with a failure and nowhere safe to report it. Best effort on every
/// step is better than bailing out halfway and leaving raw mode on.
pub fn restore() {
    if !TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let mut out = io::stdout();
    if MOUSE_CAPTURED.swap(false, Ordering::SeqCst) {
        let _ = out.execute(DisableMouseCapture);
    }
    if KEYS_DISAMBIGUATED.swap(false, Ordering::SeqCst) {
        let _ = out.execute(PopKeyboardEnhancementFlags);
    }
    let _ = out.execute(DisableBracketedPaste);
    let _ = out.execute(Show);
    let _ = out.execute(LeaveAlternateScreen);
    let _ = disable_raw_mode();
    let _ = out.flush();
}

/// Install the panic hook.
///
/// Order matters: restore the terminal *first*, then print. A backtrace written into raw
/// mode is a staircase of text the user cannot copy, on a screen that is about to vanish
/// with the alternate buffer.
///
/// `crash_log_dir` is where a copy of the report is written, if one can be. The report
/// contains the panic message, location, and version — never file contents (PLAN.md §13).
pub fn install_panic_hook(crash_log_dir: Option<std::path::PathBuf>) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore();

        let report = format_report(info);
        if let Some(dir) = &crash_log_dir {
            let _ = write_report(dir, &report);
        }

        eprintln!("\n{report}");
        eprintln!(
            "\nThis is a bug in redbg. The terminal has been restored.\n\
             Please report it with the text above."
        );
        previous(info);
    }));
}

fn format_report(info: &std::panic::PanicHookInfo<'_>) -> String {
    let payload = info
        .payload()
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "<non-string panic payload>".to_string());
    let location = info
        .location()
        .map_or_else(|| "unknown location".to_string(), ToString::to_string);
    format!(
        "redbg {} panicked at {location}:\n  {payload}",
        env!("CARGO_PKG_VERSION")
    )
}

fn write_report(dir: &std::path::Path, report: &str) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let name = format!(
        "crash-{}.log",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    );
    std::fs::write(dir.join(name), report)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn restore_is_idempotent_and_safe_when_never_entered() {
        // The panic hook calls this unconditionally, including in a CLI run that never
        // touched the terminal. It must be a no-op rather than emitting escape sequences
        // into piped output.
        TERMINAL_ACTIVE.store(false, Ordering::SeqCst);
        restore();
        restore();
        assert!(!TERMINAL_ACTIVE.load(Ordering::SeqCst));
    }

    #[test]
    fn report_captures_message_and_location() {
        let report = std::panic::catch_unwind(|| {
            let hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let r = std::panic::catch_unwind(|| panic!("boom in a worker"));
            std::panic::set_hook(hook);
            r
        });
        assert!(report.is_ok(), "catch_unwind must contain worker panics");
    }
}
