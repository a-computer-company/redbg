//! The settings dialog.
//!
//! Three tabs: what the listing shows, which external tools redbg found and where, and
//! which of them generates pseudocode. The dependencies tab is deliberately read-only and
//! blunt: it lists what is installed, what is missing, and what each missing tool costs, so
//! "why is there no pseudocode" has an answer inside the tool rather than in a README.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use crate::theme::Theme;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SettingsTab {
    Display,
    Dependencies,
    Decompiler,
}

impl SettingsTab {
    const ALL: [Self; 3] = [Self::Display, Self::Dependencies, Self::Decompiler];
    const fn title(self) -> &'static str {
        match self {
            Self::Display => "Display",
            Self::Dependencies => "Dependencies",
            Self::Decompiler => "Decompiler",
        }
    }
}

/// The values the dialog edits. Owned by the app; the dialog only mutates what it is given.
///
/// A settings struct is where independent booleans belong; collapsing them would only make
/// the call sites harder to read.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct Settings {
    pub show_bytes: bool,
    pub bytes_width: usize,
    pub show_xrefs: bool,
    pub show_comments: bool,
    pub show_panel: bool,
    /// Whether choosing a row in the side panel hands focus to the listing.
    ///
    /// Off by default: the jump happens either way, and keeping focus where it was lets a
    /// list be walked entry by entry without pressing Tab back into it each time.
    pub panel_focuses_listing: bool,
    /// Index into [`crate::theme::THEMES`].
    pub theme: usize,
    /// Index into the available decompiler list.
    pub decompiler: usize,
    /// Run the decompiler as soon as a binary is opened.
    pub decompile_on_open: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            show_bytes: true,
            bytes_width: crate::listing::DEFAULT_BYTES_SHOWN,
            show_xrefs: true,
            show_comments: true,
            show_panel: true,
            panel_focuses_listing: false,
            theme: 0,
            decompiler: 0,
            decompile_on_open: false,
        }
    }
}

impl Settings {
    /// Take the starting values from the user's configuration file.
    ///
    /// Only the settings that have a home in both places. The dialog then edits them for
    /// the session; writing them back is Phase 8's job, and until then the config file is
    /// where a preference goes to survive a restart.
    #[must_use]
    pub fn from_config(config: &redbg_engine::Config) -> Self {
        // Unset, or a name this build does not know, lands on `none` rather than on
        // whichever tool happens to be first in the list.
        let decompiler = DECOMPILERS
            .iter()
            .position(|name| *name == config.external.decompiler)
            .unwrap_or(0);
        // An unrecognised theme name falls back to the default rather than to whatever sits
        // at index zero by accident — which is the same thing here, but says so on purpose.
        let theme = crate::theme::THEMES
            .iter()
            .position(|name| *name == config.ui.theme)
            .unwrap_or(0);
        Self {
            theme,
            show_bytes: config.ui.bytes.show,
            bytes_width: usize::from(config.ui.bytes.width).clamp(1, 24),
            show_panel: config.ui.side_panel_ratio > 0.0,
            panel_focuses_listing: config.ui.panel_selection_focuses_listing,
            decompiler,
            decompile_on_open: config.external.decompile_on_open,
            ..Self::default()
        }
    }
}

/// What the decompiler setting can be, in the order they are offered.
///
/// `none` first, and the fallback for anything unrecognised: until `redbg setup` has been
/// run there is no chosen decompiler, and reading an unset setting as a particular tool is
/// exactly the guess Law 9 forbids.
pub const DECOMPILERS: [&str; 3] = ["none", "ida", "ghidra"];

/// One editable row.
enum Field {
    Toggle(&'static str, bool),
    Number(&'static str, usize, usize, usize),
    Choice(&'static str, usize, &'static [&'static str]),
    Note(&'static str),
}

#[derive(Clone, Debug)]
pub struct SettingsDialog {
    tab: usize,
    selected: usize,
}

impl SettingsDialog {
    pub const fn new() -> Self {
        Self {
            tab: 0,
            selected: 0,
        }
    }

    pub fn tab(&self) -> SettingsTab {
        SettingsTab::ALL
            .get(self.tab)
            .copied()
            .unwrap_or(SettingsTab::Display)
    }

    pub fn next_tab(&mut self, delta: i64) {
        let count = i64::try_from(SettingsTab::ALL.len()).unwrap_or(1);
        let here = i64::try_from(self.tab).unwrap_or(0);
        self.tab = usize::try_from((here + delta).rem_euclid(count)).unwrap_or(0);
        self.selected = 0;
    }

    pub fn move_selection(&mut self, settings: &Settings, tools: &[ToolRow], delta: i64) {
        let len = self.fields(settings, tools).len();
        if len == 0 {
            return;
        }
        let last = i64::try_from(len - 1).unwrap_or(0);
        let here = i64::try_from(self.selected).unwrap_or(0);
        self.selected = usize::try_from((here + delta).clamp(0, last)).unwrap_or(0);
    }

    /// Change the selected setting. `delta` is -1 or +1; Enter passes +1.
    pub fn adjust(&self, settings: &mut Settings, tools: &[ToolRow], delta: i64) {
        let fields = self.fields(settings, tools);
        let Some(field) = fields.get(self.selected) else {
            return;
        };
        match field {
            Field::Toggle(label, _) => match *label {
                "Show instruction bytes" => settings.show_bytes = !settings.show_bytes,
                "Show cross-references" => settings.show_xrefs = !settings.show_xrefs,
                "Show comments" => settings.show_comments = !settings.show_comments,
                "Show side panel" => settings.show_panel = !settings.show_panel,
                "Selection focuses the listing" => {
                    settings.panel_focuses_listing = !settings.panel_focuses_listing;
                }
                "Decompile on open" => {
                    settings.decompile_on_open = !settings.decompile_on_open;
                }
                _ => {}
            },
            Field::Number(_, _, min, max) => {
                let next = i64::try_from(settings.bytes_width).unwrap_or(8) + delta;
                let lo = i64::try_from(*min).unwrap_or(1);
                let hi = i64::try_from(*max).unwrap_or(24);
                settings.bytes_width = usize::try_from(next.clamp(lo, hi)).unwrap_or(8);
            }
            // More than one choice row exists now, so the label says which it is; a
            // hardcoded field here would have moved the decompiler when the theme was
            // adjusted.
            Field::Choice(label, _, options) => {
                let slot = match *label {
                    "Theme" => &mut settings.theme,
                    "Pseudocode from" => &mut settings.decompiler,
                    _ => return,
                };
                let count = i64::try_from(options.len()).unwrap_or(1);
                let here = i64::try_from(*slot).unwrap_or(0);
                *slot = usize::try_from((here + delta).rem_euclid(count)).unwrap_or(0);
            }
            Field::Note(_) => {}
        }
    }

    fn fields(&self, settings: &Settings, tools: &[ToolRow]) -> Vec<Field> {
        match self.tab() {
            SettingsTab::Display => vec![
                Field::Choice("Theme", settings.theme, &crate::theme::THEMES),
                Field::Toggle("Show instruction bytes", settings.show_bytes),
                Field::Number("Bytes per line", settings.bytes_width, 1, 24),
                Field::Toggle("Show cross-references", settings.show_xrefs),
                Field::Toggle("Show comments", settings.show_comments),
                Field::Toggle("Show side panel", settings.show_panel),
                Field::Toggle(
                    "Selection focuses the listing",
                    settings.panel_focuses_listing,
                ),
                Field::Note("Choosing a panel row goes to it either way; this is"),
                Field::Note("only about whether the keyboard follows."),
            ],
            SettingsTab::Dependencies => {
                if tools.is_empty() {
                    vec![Field::Note("no tool survey available")]
                } else {
                    tools.iter().map(|_| Field::Note("")).collect()
                }
            }
            SettingsTab::Decompiler => vec![
                Field::Choice("Pseudocode from", settings.decompiler, &DECOMPILERS),
                Field::Toggle("Decompile on open", settings.decompile_on_open),
                Field::Note(""),
                Field::Note("The chosen tool is used, or an error is shown."),
                Field::Note("redbg never silently substitutes another one."),
                Field::Note("`redbg setup` sets the default for every session."),
            ],
        }
    }

    pub fn render(
        &self,
        frame: &mut ratatui::Frame,
        area: Rect,
        theme: &Theme,
        settings: &Settings,
        tools: &[ToolRow],
    ) {
        let width = area.width.saturating_sub(8).min(78);
        let height = area.height.saturating_sub(4).min(22);
        let rect = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 2,
            width,
            height,
        };
        frame.render_widget(Clear, rect);

        let block = Block::default()
            .borders(Borders::ALL)
            .title(" Settings ")
            .border_style(theme.border(true))
            .style(Style::default().bg(theme.bg));
        let inner = block.inner(rect);
        frame.render_widget(block, rect);

        let [strip, body, footer] = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Min(1),
                Constraint::Length(1),
            ])
            .areas(inner);

        let tabs: Vec<Span> = SettingsTab::ALL
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let style = if i == self.tab {
                    Style::default()
                        .fg(theme.chrome_focus)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(theme.chrome)
                };
                Span::styled(format!("  {}", t.title()), style)
            })
            .collect();
        frame.render_widget(Paragraph::new(Line::from(tabs)), strip);

        let lines = match self.tab() {
            SettingsTab::Dependencies => Self::tool_lines(tools, theme, self.selected),
            _ => self.setting_lines(settings, tools, theme),
        };
        frame.render_widget(Paragraph::new(lines), body);

        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "  ←→ change   ↑↓ move   Tab section   Esc close",
                Style::default().fg(theme.chrome),
            ))),
            footer,
        );
    }

    fn setting_lines(
        &self,
        settings: &Settings,
        tools: &[ToolRow],
        theme: &Theme,
    ) -> Vec<Line<'static>> {
        self.fields(settings, tools)
            .iter()
            .enumerate()
            .map(|(i, field)| {
                let selected = i == self.selected;
                let (label, value) = match field {
                    Field::Toggle(label, on) => (
                        (*label).to_string(),
                        if *on { "on".into() } else { "off".into() },
                    ),
                    Field::Number(label, v, _, _) => ((*label).to_string(), v.to_string()),
                    Field::Choice(label, v, options) => (
                        (*label).to_string(),
                        (*options).get(*v).copied().unwrap_or("?").to_string(),
                    ),
                    Field::Note(text) => (String::new(), (*text).to_string()),
                };
                if label.is_empty() {
                    return Line::from(Span::styled(
                        format!("   {value}"),
                        Style::default().fg(theme.comment_auto),
                    ));
                }
                let style = if selected {
                    Style::default().fg(theme.addr_cursor).bg(theme.cursor_bg)
                } else {
                    Style::default().fg(theme.status)
                };
                Line::from(vec![
                    Span::styled(format!("  {label:<28}"), style),
                    Span::styled(
                        format!("{value:<12}"),
                        Style::default().fg(theme.chrome_focus),
                    ),
                ])
            })
            .collect()
    }

    fn tool_lines(tools: &[ToolRow], theme: &Theme, selected: usize) -> Vec<Line<'static>> {
        if tools.is_empty() {
            return vec![Line::from(Span::styled(
                "  no tool survey available",
                Style::default().fg(theme.comment_auto),
            ))];
        }
        tools
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let (glyph, colour) = if t.available {
                    ("\u{2713}", theme.symbol)
                } else {
                    ("\u{25cb}", theme.warn)
                };
                let detail = if t.available {
                    t.path.clone()
                } else {
                    format!("missing — {}", t.hint)
                };
                let style = if i == selected {
                    Style::default().bg(theme.cursor_bg)
                } else {
                    Style::default()
                };
                Line::from(vec![
                    Span::styled(format!("  {glyph} "), Style::default().fg(colour)),
                    Span::styled(format!("{:<10}", t.name), Style::default().fg(theme.status)),
                    // Version strings vary wildly in length — java's is a whole sentence —
                    // so both columns are clipped rather than allowed to shove the next one
                    // off the dialog.
                    Span::styled(
                        format!("{:<20}", clip(&t.version, 19)),
                        Style::default().fg(theme.comment_auto),
                    ),
                    Span::styled(clip(&detail, 40), Style::default().fg(theme.chrome)),
                ])
                .style(style)
            })
            .collect()
    }
}

/// Clip to `max` display columns, marking that something was cut.
fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    format!(
        "{}…",
        text.chars().take(max.saturating_sub(1)).collect::<String>()
    )
}

/// One row of the dependencies tab.
#[derive(Clone, Debug)]
pub struct ToolRow {
    pub name: String,
    pub available: bool,
    pub version: String,
    pub path: String,
    pub hint: String,
}

impl Default for SettingsDialog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn toggles_flip() {
        let mut s = Settings::default();
        let mut d = SettingsDialog::new();
        d.selected = 1; // Show instruction bytes, below the Theme row
        assert!(s.show_bytes);
        d.adjust(&mut s, &[], 1);
        assert!(!s.show_bytes);
        d.adjust(&mut s, &[], 1);
        assert!(s.show_bytes);
    }

    #[test]
    fn byte_width_is_clamped_to_a_usable_range() {
        let mut s = Settings::default();
        let mut d = SettingsDialog::new();
        d.selected = 2; // Bytes per line
        for _ in 0..50 {
            d.adjust(&mut s, &[], 1);
        }
        assert_eq!(s.bytes_width, 24, "must not grow past the column's maximum");
        for _ in 0..50 {
            d.adjust(&mut s, &[], -1);
        }
        assert_eq!(
            s.bytes_width, 1,
            "and must not reach zero, which would show nothing"
        );
    }

    #[test]
    fn the_theme_row_moves_the_theme_and_not_the_decompiler() {
        // Two choice rows exist; adjusting one must not move the other.
        let mut s = Settings::default();
        let mut d = SettingsDialog::new();
        d.tab = 0; // Display, where Theme is the first row
        d.selected = 0;
        let decompiler_before = s.decompiler;
        d.adjust(&mut s, &[], 1);
        assert_eq!(s.theme, 1, "the theme moved");
        assert_eq!(s.decompiler, decompiler_before, "the decompiler did not");
    }

    #[test]
    fn the_theme_choice_wraps_through_every_theme() {
        let mut s = Settings::default();
        let mut d = SettingsDialog::new();
        d.tab = 0;
        d.selected = 0;
        assert_eq!(crate::theme::THEMES.get(s.theme), Some(&"dark"));
        d.adjust(&mut s, &[], -1);
        assert_eq!(s.theme, crate::theme::THEMES.len() - 1, "wraps backwards");
        d.adjust(&mut s, &[], 1);
        assert_eq!(s.theme, 0);
    }

    #[test]
    fn a_configured_theme_name_selects_it() {
        let mut config = redbg_engine::Config::default();
        config.ui.theme = "monokai".into();
        assert_eq!(
            crate::theme::THEMES.get(Settings::from_config(&config).theme),
            Some(&"monokai")
        );
        // `mono` is a preference like any other; NO_COLOR no longer writes it into config,
        // it overrides at render time.
        config.ui.theme = "mono".into();
        assert_eq!(
            crate::theme::THEMES.get(Settings::from_config(&config).theme),
            Some(&"mono")
        );
        // Something unrecognised falls back to the default rather than to a random palette.
        config.ui.theme = "nonesuch".into();
        assert_eq!(
            crate::theme::THEMES.get(Settings::from_config(&config).theme),
            Some(&"dark")
        );
    }

    #[test]
    fn decompiler_choice_wraps() {
        let mut s = Settings::default();
        let mut d = SettingsDialog::new();
        d.tab = 2;
        assert_eq!(DECOMPILERS.get(s.decompiler), Some(&"none"));
        d.adjust(&mut s, &[], -1);
        assert_eq!(s.decompiler, DECOMPILERS.len() - 1, "wraps backwards");
        d.adjust(&mut s, &[], 1);
        assert_eq!(s.decompiler, 0);
    }

    #[test]
    fn tabs_cycle_both_ways() {
        let mut d = SettingsDialog::new();
        d.next_tab(-1);
        assert_eq!(d.tab(), SettingsTab::Decompiler);
        d.next_tab(1);
        assert_eq!(d.tab(), SettingsTab::Display);
    }

    #[test]
    fn long_values_are_clipped_not_allowed_to_overflow() {
        assert_eq!(clip("short", 10), "short");
        let long = clip("java version \"21.0.8\" 2025-07-15 LTS", 19);
        assert_eq!(long.chars().count(), 19);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn notes_are_not_editable() {
        let mut s = Settings::default();
        let mut d = SettingsDialog::new();
        d.tab = 2;
        d.selected = 2; // a Note row
        let before = s.decompiler;
        d.adjust(&mut s, &[], 1);
        assert_eq!(
            s.decompiler, before,
            "explanatory text must not change anything"
        );
    }
}

#[cfg(test)]
mod display_preview {
    #![allow(clippy::unwrap_used)]
    use super::{Settings, SettingsDialog};
    use crate::theme::Theme;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    #[ignore = "prints the Display tab: cargo test -p redbg-tui display_tab_preview -- --ignored --nocapture"]
    fn display_tab_preview() {
        let settings = Settings {
            theme: 1, // monokai
            ..Settings::default()
        };
        let dialog = SettingsDialog::new();
        let backend = TestBackend::new(80, 18);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(|f| {
            let area = f.area();
            dialog.render(f, area, &Theme::dark(), &settings, &[]);
        })
        .unwrap();
        let buf = term.backend().buffer().clone();
        for y in 0..buf.area.height {
            let line: String = (0..buf.area.width)
                .map(|x| buf.cell((x, y)).map_or(" ", ratatui::buffer::Cell::symbol))
                .collect();
            println!("{}", line.trim_end());
        }
    }
}
