//! The screen shown while a cold analysis runs (PLAN.md §7.5).
//!
//! A binary that has not been analysed before costs seconds. The tool has two obligations
//! during those seconds and neither is speed: say how far along it is, and let the user stop.
//! A frozen terminal with no output is indistinguishable from a hang, and a wait nobody can
//! escape is the reason people kill tools with `Ctrl-C` and lose their session.
//!
//! Warm opens never reach the render loop below — they finish before the first frame is due,
//! and flashing a progress screen for eight milliseconds would be worse than showing nothing.

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};
use redbg_engine::{LoadOptions, Workspace};
use redbg_engine::{Monitor, Tier, TierState};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::theme::Theme;

/// How long the open is given to finish before the screen appears at all.
///
/// A warm open is single-digit milliseconds. Drawing a progress bar for one is a flash of
/// noise on every launch, so the first frame waits — long enough to miss the fast path,
/// short enough that a slow open still feels acknowledged.
const QUIET_PERIOD: Duration = Duration::from_millis(120);

/// Open `path`, showing progress and honouring `Esc` while it runs.
///
/// The analysis stays on this thread and the *screen* moves to another one, which is the
/// opposite of the obvious arrangement. It has to be: a `Document` owns a Capstone handle,
/// which is a raw pointer and therefore not `Send`, so the document cannot be built on a
/// worker and handed back. Drawing and reading keys are both perfectly happy off the main
/// thread, so that is what moves.
///
/// Cancelling is reported as an error rather than an empty workspace: there is no document,
/// and the caller has nothing to show.
pub fn open(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    path: &Path,
    options: &LoadOptions,
    theme: &Theme,
) -> Result<Workspace> {
    let monitor = Monitor::new();
    let finished = AtomicBool::new(false);
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into(),
    );

    let opened = std::thread::scope(|scope| {
        let watcher = scope.spawn(|| watch(terminal, &monitor, &finished, &name, theme));
        let opened = Workspace::open_watched(path, options, &monitor);
        finished.store(true, Ordering::Relaxed);
        let _ = watcher.join();
        opened
    });
    opened.map_err(anyhow::Error::from)
}

/// Run `work` on this thread while another watches for `Esc`.
///
/// The same inversion as [`open`], for the same reason: the work owns a decoder that cannot
/// leave its thread, so the *watching* moves instead. A scan over a large image runs for
/// seconds, and the answer to "this is taking too long" has to be a key rather than a wait
/// (PLAN.md §9.6).
///
/// Keys pressed while the work runs are consumed and dropped. That is deliberate: a search
/// is not a text field, and replaying a burst of navigation the moment it finishes would
/// leave the cursor somewhere the user did not choose.
pub fn while_watching_for_escape<T>(work: impl FnOnce(&Monitor) -> T) -> T {
    let monitor = Monitor::new();
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            while !finished.load(Ordering::Relaxed) {
                match event::poll(Duration::from_millis(40)) {
                    Ok(true) => {
                        if let Ok(Event::Key(key)) = event::read()
                            && key.kind == KeyEventKind::Press
                            && key.code == KeyCode::Esc
                        {
                            monitor.cancel();
                        }
                    }
                    Ok(false) => {}
                    Err(_) => return,
                }
            }
        });
        let out = work(&monitor);
        finished.store(true, Ordering::Relaxed);
        let _ = watcher.join();
        out
    })
}

/// Draw the progress screen and watch for a cancel until the open finishes.
///
/// Errors are dropped rather than propagated. A terminal that will not redraw is not a
/// reason to abandon an analysis that is otherwise going fine, and the failure will surface
/// again the moment the real event loop starts.
fn watch(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    monitor: &Monitor,
    finished: &AtomicBool,
    name: &str,
    theme: &Theme,
) {
    let started = Instant::now();
    while !finished.load(Ordering::Relaxed) {
        if started.elapsed() >= QUIET_PERIOD {
            let _ =
                terminal.draw(|frame| draw(frame.area(), frame.buffer_mut(), name, monitor, theme));
        }
        match event::poll(Duration::from_millis(80)) {
            Ok(true) => {
                if let Ok(Event::Key(key)) = event::read()
                    && key.kind == KeyEventKind::Press
                    && (key.code == KeyCode::Esc
                        || (key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL)))
                {
                    monitor.cancel();
                }
            }
            Ok(false) => {}
            Err(_) => return,
        }
    }
}

fn draw(
    area: Rect,
    buf: &mut ratatui::buffer::Buffer,
    name: &str,
    monitor: &Monitor,
    theme: &Theme,
) {
    use ratatui::widgets::Widget;

    let mut lines = vec![
        Line::from(Span::styled(
            name.to_string(),
            Style::default()
                .fg(theme.symbol)
                .add_modifier(Modifier::BOLD),
        )),
        Line::raw(""),
    ];
    for tier in Tier::ALL {
        lines.push(tier_line(tier, monitor.state(tier), theme));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "Esc  cancel",
        Style::default().fg(theme.bytes),
    )));

    // Vertically centred, because a block of text pinned to the top of an empty screen looks
    // like a crash report rather than a status.
    let height = u16::try_from(lines.len()).unwrap_or(0);
    let block = Rect {
        x: area.x,
        y: area.y + area.height.saturating_sub(height) / 2,
        width: area.width,
        height: height.min(area.height),
    };
    Block::default()
        .style(Style::default().bg(theme.bg))
        .render(area, buf);
    Paragraph::new(lines)
        .alignment(Alignment::Center)
        .render(block, buf);
}

/// How wide the bar is, in cells.
const BAR: usize = 24;

fn tier_line(tier: Tier, state: TierState, theme: &Theme) -> Line<'static> {
    let (bar, tail, style) = match state {
        TierState::Waiting => (
            "░".repeat(BAR),
            "  waiting".to_string(),
            Style::default().fg(theme.bytes),
        ),
        TierState::Done => (
            "▓".repeat(BAR),
            "  done".to_string(),
            Style::default().fg(theme.string_text),
        ),
        TierState::Running { .. } => {
            let percent = state.percent();
            let filled = percent.map_or(0, |p| (p as usize * BAR).div_ceil(100).min(BAR));
            (
                format!("{}{}", "▓".repeat(filled), "░".repeat(BAR - filled)),
                percent.map_or_else(|| "  …".to_string(), |p| format!("{p:>4}%")),
                Style::default().fg(theme.addr),
            )
        }
    };
    Line::from(vec![
        Span::styled(
            format!("{:<14}", tier.label()),
            Style::default().fg(theme.bytes),
        ),
        Span::styled(bar, style),
        Span::styled(tail, Style::default().fg(theme.bytes)),
    ])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use ratatui::backend::TestBackend;

    fn text(state: TierState) -> String {
        tier_line(Tier::Sweep, state, &Theme::dark())
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect()
    }

    /// A tier that has not begun must not look like one that is stuck at zero.
    #[test]
    fn a_waiting_tier_says_so_rather_than_showing_an_empty_bar_at_zero_percent() {
        assert!(text(TierState::Waiting).contains("waiting"));
        assert!(!text(TierState::Waiting).contains('%'));
    }

    #[test]
    fn a_running_tier_fills_its_bar_in_proportion() {
        let half = text(TierState::Running {
            done: 50,
            total: 100,
        });
        assert!(half.contains("50%"), "{half}");
        assert_eq!(half.matches('▓').count(), BAR / 2);
        assert_eq!(half.matches('░').count(), BAR / 2);
    }

    #[test]
    fn a_finished_tier_is_full_and_says_done() {
        let done = text(TierState::Done);
        assert_eq!(done.matches('▓').count(), BAR);
        assert!(done.contains("done"));
    }

    /// The whole screen, rendered. A progress display that compiles but paints nothing is
    /// the failure this catches.
    #[test]
    fn the_screen_names_the_binary_and_every_tier() {
        let mut terminal = Terminal::new(TestBackend::new(60, 14)).unwrap();
        let monitor = Monitor::new();
        monitor.begin(Tier::Sweep, 100);
        monitor.advance(Tier::Sweep, 25);
        let theme = Theme::dark();
        terminal
            .draw(|f| draw(f.area(), f.buffer_mut(), "target.bin", &monitor, &theme))
            .unwrap();

        let screen: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(screen.contains("target.bin"), "{screen}");
        assert!(screen.contains("25%"), "{screen}");
        for tier in Tier::ALL {
            assert!(screen.contains(tier.label()), "missing {}", tier.label());
        }
        assert!(screen.contains("Esc"), "no way to cancel is offered");
    }
}
