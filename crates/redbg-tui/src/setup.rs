//! The first-run wizard.
//!
//! redbg has no decompiler until somebody chooses one — Law 9 forbids inferring it from
//! whatever happens to be installed. This is where the choosing happens: it surveys what is
//! on the machine, shows each candidate with the installation it found, and writes the
//! answer to `~/.config/redbg/config.toml` so no later run has to ask again.
//!
//! It runs on first launch and on `redbg setup`, never from a non-interactive command: an
//! agent driving the CLI must never meet a prompt.

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use redbg_engine::{Config, DecompilerStatus, ToolStatus};

use crate::terminal::TerminalGuard;
use crate::theme::Theme;

/// What the user did with the wizard.
#[derive(Debug)]
pub enum Outcome {
    /// Settings written to the given path.
    Saved(Box<Config>),
    /// Dismissed without choosing. Nothing is written, and nothing is assumed.
    Skipped,
}

/// The decompiler row meaning "none": pseudocode off, deliberately.
const NONE: usize = usize::MAX;

/// Columns a choice row spends before its note: indent, the mark, and the name column.
const CHOICE_INDENT: usize = 19;

#[derive(Debug)]
pub struct Setup {
    config: Config,
    decompilers: Vec<DecompilerStatus>,
    tools: Vec<ToolStatus>,
    /// Index into `decompilers`, or [`NONE`].
    chosen: usize,
    selected: usize,
    quit: Option<Outcome>,
}

/// The rows the wizard can put the cursor on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Row {
    Decompiler(usize),
    None,
    DecompileOnOpen,
    ShowBytes,
}

impl Setup {
    #[must_use]
    pub fn new(config: Config) -> Self {
        let decompilers = redbg_engine::decompiler_survey();
        // An existing choice wins; failing that the best tool actually installed starts
        // under the cursor, so accepting it is one key. Preselected is not chosen — nothing
        // is recorded until the user says so, which is what keeps this a selection rather
        // than the silent fallback Law 9 rules out.
        let chosen = decompilers
            .iter()
            .position(|d| d.name == config.external.decompiler)
            .or_else(|| decompilers.iter().position(DecompilerStatus::is_usable))
            .unwrap_or(NONE);
        Self {
            selected: if chosen == NONE { 0 } else { chosen },
            chosen,
            config,
            decompilers,
            tools: redbg_engine::survey_tools(),
            quit: None,
        }
    }

    fn rows(&self) -> Vec<Row> {
        let mut rows: Vec<Row> = (0..self.decompilers.len()).map(Row::Decompiler).collect();
        rows.push(Row::None);
        rows.push(Row::DecompileOnOpen);
        rows.push(Row::ShowBytes);
        rows
    }

    fn move_selection(&mut self, delta: i64) {
        let count = i64::try_from(self.rows().len()).unwrap_or(1);
        let here = i64::try_from(self.selected).unwrap_or(0);
        self.selected = usize::try_from((here + delta).rem_euclid(count)).unwrap_or(0);
    }

    /// Space and Enter act on the row under the cursor.
    fn activate(&mut self) {
        match self.rows().get(self.selected).copied() {
            Some(Row::Decompiler(i)) => {
                // A tool redbg cannot drive is shown, because "found, and still unusable"
                // is the answer a Binary Ninja user needs, but it cannot be picked.
                if self
                    .decompilers
                    .get(i)
                    .is_some_and(DecompilerStatus::is_usable)
                {
                    self.chosen = i;
                }
            }
            Some(Row::None) => self.chosen = NONE,
            Some(Row::DecompileOnOpen) => {
                self.config.external.decompile_on_open = !self.config.external.decompile_on_open;
            }
            Some(Row::ShowBytes) => self.config.ui.bytes.show = !self.config.ui.bytes.show,
            None => {}
        }
    }

    /// The configuration the wizard would write.
    ///
    /// The install directory is recorded alongside the name, so a later run uses the
    /// installation the user was looking at when they chose rather than searching again.
    #[must_use]
    fn resolved(&self) -> Config {
        let mut config = self.config.clone();
        config.external.decompiler = String::new();
        config.external.ida_dir = None;
        config.external.ghidra_dir = None;
        if let Some(chosen) = self.decompilers.get(self.chosen) {
            config.external.decompiler = chosen.name.to_string();
            match chosen.name {
                "ida" => config.external.ida_dir.clone_from(&chosen.install),
                "ghidra" => config.external.ghidra_dir.clone_from(&chosen.install),
                _ => {}
            }
        }
        config
    }

    fn key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Char(' ') | KeyCode::Enter | KeyCode::Right | KeyCode::Left => self.activate(),
            KeyCode::Char('s') => self.quit = Some(Outcome::Saved(Box::new(self.resolved()))),
            KeyCode::Char('q') | KeyCode::Esc => self.quit = Some(Outcome::Skipped),
            _ => {}
        }
    }

    fn render(&self, frame: &mut ratatui::Frame, theme: &Theme) {
        let area = frame.area();
        let width = area.width.saturating_sub(4).min(76);
        let height = area.height.saturating_sub(2).min(26);
        let rect = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 2,
            width,
            height,
        };
        frame.render_widget(Clear, rect);
        let block = Block::default()
            .borders(Borders::ALL)
            .title(" redbg setup ")
            .border_style(theme.border(true))
            .style(Style::default().bg(theme.bg));
        let inner = block.inner(rect);
        frame.render_widget(block, rect);

        let [body, footer] = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(1), Constraint::Length(1)])
            .areas(inner);

        frame.render_widget(
            Paragraph::new(self.lines(theme, usize::from(body.width))),
            body,
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "  ↑↓ move   space choose   s save   q skip",
                Style::default().fg(theme.chrome),
            ))),
            footer,
        );
    }

    fn lines(&self, theme: &Theme, width: usize) -> Vec<Line<'static>> {
        let dim = Style::default().fg(theme.comment_auto);
        let mut lines = vec![
            Line::from(Span::styled("  Nothing is saved until you press s.", dim)),
            Line::from(""),
            Line::from(Span::styled(
                "  Pseudocode from",
                Style::default()
                    .fg(theme.chrome_focus)
                    .add_modifier(Modifier::BOLD),
            )),
        ];

        let rows = self.rows();
        for (i, row) in rows.iter().enumerate() {
            let selected = i == self.selected;
            // The toggles are a different kind of question from the picker above them.
            if matches!(*row, Row::DecompileOnOpen) {
                lines.push(Line::from(""));
            }
            lines.push(match *row {
                Row::Decompiler(d) => self.decompiler_line(d, selected, theme, width),
                Row::None => Self::choice_line(
                    "none",
                    self.chosen == NONE,
                    selected,
                    "no pseudocode; everything else still works",
                    theme,
                ),
                Row::DecompileOnOpen => Self::toggle_line(
                    "Decompile on open",
                    self.config.external.decompile_on_open,
                    selected,
                    theme,
                ),
                Row::ShowBytes => Self::toggle_line(
                    "Show instruction bytes",
                    self.config.ui.bytes.show,
                    selected,
                    theme,
                ),
            });
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("  Also found", dim)));
        // The decompilers have their own section above; this is everything else redbg can
        // drive, so a user learns that carving and unpacking are there without asking.
        let found: Vec<&str> = self
            .tools
            .iter()
            .filter(|t| t.available && !redbg_engine::DECOMPILERS.contains(&t.name.as_str()))
            .map(|t| t.name.as_str())
            .collect();
        lines.push(Line::from(Span::styled(
            format!(
                "    {}",
                if found.is_empty() {
                    "nothing else redbg can use".to_string()
                } else {
                    found.join(", ")
                }
            ),
            dim,
        )));
        lines
    }

    fn decompiler_line(
        &self,
        index: usize,
        selected: bool,
        theme: &Theme,
        width: usize,
    ) -> Line<'static> {
        let Some(row) = self.decompilers.get(index) else {
            return Line::from("");
        };
        let note = if !row.supported {
            "redbg cannot drive it yet".to_string()
        } else if let Some(install) = &row.install {
            let version = row.version.clone().unwrap_or_default();
            let path = install.display().to_string();
            // The path is the point — it is what gets written into the config — so it gets
            // whatever the name column and the version leave, and only gives way below that.
            let room = width.saturating_sub(CHOICE_INDENT + version.len() + 2);
            format!("{version} {}", elide(&path, room.max(12)))
        } else {
            "not installed".to_string()
        };
        Self::choice_line(row.name, self.chosen == index, selected, &note, theme)
    }

    fn choice_line(
        name: &str,
        chosen: bool,
        selected: bool,
        note: &str,
        theme: &Theme,
    ) -> Line<'static> {
        let style = if selected {
            Style::default().fg(theme.addr_cursor).bg(theme.cursor_bg)
        } else {
            Style::default().fg(theme.status)
        };
        Line::from(vec![
            Span::styled(
                format!("    {} {name:<13}", if chosen { "●" } else { "○" }),
                style,
            ),
            Span::styled(note.to_string(), Style::default().fg(theme.comment_auto)),
        ])
    }

    fn toggle_line(label: &str, on: bool, selected: bool, theme: &Theme) -> Line<'static> {
        let style = if selected {
            Style::default().fg(theme.addr_cursor).bg(theme.cursor_bg)
        } else {
            Style::default().fg(theme.status)
        };
        Line::from(vec![
            Span::styled(format!("  {label:<26}"), style),
            Span::styled(
                if on { "on" } else { "off" }.to_string(),
                Style::default().fg(theme.chrome_focus),
            ),
        ])
    }
}

/// Keep the tail of a path when it will not fit: the last components identify it.
fn elide(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let tail: String = text
        .chars()
        .skip(count.saturating_sub(max.max(1) - 1))
        .collect();
    format!("…{tail}")
}

/// Show the wizard, and return what the user decided.
///
/// Saving writes the user's own config file, never a project one: this is the default that
/// later sessions inherit, and a `.redbg.toml` beside a particular binary overrides it.
pub fn run(config: Config) -> Result<Outcome> {
    let mut setup = Setup::new(config);
    let theme = Theme::dark();
    let mut guard = TerminalGuard::enter(false)?;
    let backend = CrosstermBackend::new(std::io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let outcome = loop {
        terminal.draw(|frame| setup.render(frame, &theme))?;
        if let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            setup.key(key);
        }
        if let Some(outcome) = setup.quit.take() {
            break outcome;
        }
    };
    guard.leave();

    if let Outcome::Saved(config) = &outcome
        && let Some(path) = Config::default_path()
    {
        config.save(&path)?;
        println!("redbg: settings written to {}", path.display());
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn press(setup: &mut Setup, code: KeyCode) {
        setup.key(KeyEvent::new(code, crossterm::event::KeyModifiers::NONE));
    }

    #[test]
    fn the_best_installed_decompiler_starts_under_the_cursor() {
        let setup = Setup::new(Config::default());
        let usable = setup
            .decompilers
            .iter()
            .position(DecompilerStatus::is_usable);
        assert_eq!(
            setup.chosen,
            usable.unwrap_or(NONE),
            "the first usable one is preselected, or none is"
        );
    }

    #[test]
    fn a_decompiler_redbg_cannot_drive_cannot_be_chosen() {
        let mut setup = Setup::new(Config::default());
        let before = setup.chosen;
        let Some(unsupported) = setup.decompilers.iter().position(|d| !d.supported) else {
            return;
        };
        setup.selected = unsupported;
        press(&mut setup, KeyCode::Char(' '));
        assert_eq!(
            setup.chosen, before,
            "Binary Ninja being installed does not make it selectable"
        );
    }

    #[test]
    fn skipping_records_nothing() {
        let mut setup = Setup::new(Config::default());
        press(&mut setup, KeyCode::Char('q'));
        assert!(matches!(setup.quit, Some(Outcome::Skipped)));
    }

    #[test]
    fn saving_records_the_choice_and_where_it_was_found() {
        let mut setup = Setup::new(Config::default());
        press(&mut setup, KeyCode::Char('s'));
        let Some(Outcome::Saved(config)) = setup.quit else {
            unreachable!("s saves")
        };
        match setup.decompilers.get(setup.chosen) {
            Some(row) => {
                assert_eq!(config.external.decompiler, row.name);
                // The path is recorded with the name so a later run uses this install.
                let recorded = match row.name {
                    "ida" => &config.external.ida_dir,
                    "ghidra" => &config.external.ghidra_dir,
                    _ => &None,
                };
                if matches!(row.name, "ida" | "ghidra") {
                    assert_eq!(recorded, &row.install);
                }
            }
            // No decompiler on this machine: the setting stays empty rather than guessing.
            None => assert!(config.external.decompiler.is_empty()),
        }
    }

    #[test]
    fn choosing_none_turns_pseudocode_off_rather_than_leaving_it_undecided() {
        let mut setup = Setup::new(Config::default());
        setup.selected = setup.decompilers.len(); // the `none` row
        press(&mut setup, KeyCode::Char(' '));
        assert_eq!(setup.chosen, NONE);
        assert!(setup.resolved().external.decompiler.is_empty());
    }

    #[test]
    fn the_cursor_wraps_both_ways() {
        let mut setup = Setup::new(Config::default());
        let rows = setup.rows().len();
        setup.selected = 0;
        press(&mut setup, KeyCode::Up);
        assert_eq!(setup.selected, rows - 1);
        press(&mut setup, KeyCode::Down);
        assert_eq!(setup.selected, 0);
    }

    #[test]
    fn toggles_flip_the_config_they_name() {
        let mut setup = Setup::new(Config::default());
        let before = setup.config.external.decompile_on_open;
        setup.selected = setup.decompilers.len() + 1;
        press(&mut setup, KeyCode::Char(' '));
        assert_eq!(setup.config.external.decompile_on_open, !before);
    }

    /// The wizard as a reader sees it, with the escape sequences resolved.
    pub(super) fn screen(setup: &Setup) -> String {
        let backend = ratatui::backend::TestBackend::new(80, 26);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| setup.render(frame, &Theme::dark()))
            .unwrap();
        let buffer = terminal.backend().buffer().clone();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| {
                        buffer
                            .cell((x, y))
                            .map_or(" ", ratatui::buffer::Cell::symbol)
                    })
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn every_decompiler_is_shown_with_what_is_known_about_it() {
        let setup = Setup::new(Config::default());
        let screen = screen(&setup);
        for name in redbg_engine::DECOMPILERS {
            assert!(screen.contains(name), "{name} is missing from:\n{screen}");
        }
        // The three questions the wizard exists to answer, all on screen at once.
        assert!(screen.contains("Pseudocode from"));
        assert!(screen.contains("none"));
        assert!(screen.contains("Decompile on open"));
        assert!(screen.contains("s save"), "the only way to record anything");
        assert!(screen.contains("Nothing is saved until you press s."));
    }

    #[test]
    fn an_unsupported_decompiler_says_why_it_cannot_be_picked() {
        let setup = Setup::new(Config::default());
        let Some(row) = setup.decompilers.iter().find(|d| !d.supported) else {
            return;
        };
        let screen = screen(&setup);
        assert!(
            screen.contains("redbg cannot drive it yet"),
            "{} is offered with no explanation:\n{screen}",
            row.name
        );
    }

    #[test]
    fn the_chosen_decompiler_is_marked_on_screen() {
        let setup = Setup::new(Config::default());
        let screen = screen(&setup);
        // Law 9 asks that the tool in use is never in doubt, and this is the first place
        // the user is told which one it will be.
        assert_eq!(
            screen.matches('●').count(),
            1,
            "exactly one choice is marked:\n{screen}"
        );
    }

    #[test]
    fn long_paths_keep_the_end_that_identifies_them() {
        assert_eq!(elide("/short", 20), "/short");
        let elided = elide("/Applications/IDA Professional 9.1.app", 20);
        assert_eq!(elided.chars().count(), 20);
        assert!(elided.starts_with('…') && elided.ends_with("9.1.app"));
    }
}

#[cfg(test)]
mod render_preview {
    #[test]
    #[ignore = "prints the wizard for eyeballing: cargo test -p redbg-tui preview -- --ignored --nocapture"]
    fn preview() {
        let setup = super::Setup::new(redbg_engine::Config::default());
        println!("{}", super::tests::screen(&setup));
    }
}
