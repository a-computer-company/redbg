//! The command palette: the TUI's window onto the shared command registry.
//!
//! Press `:` and every command redbg has is one fuzzy filter away, from the same catalogue
//! the CLI answers to. It runs the ones the TUI can perform directly and,
//! for those that need arguments a keystroke cannot supply, shows the exact `redbg` command
//! line — so nothing in the registry is a dead end here.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use redbg_engine::CommandSpec;

use crate::theme::Theme;

#[derive(Clone, Debug, Default)]
pub struct CommandPalette {
    filter: String,
    selected: usize,
    /// Set once a command is chosen: the arguments still being collected for it.
    pending: Option<Pending>,
}

/// A chosen command, part-way through having its arguments filled in.
#[derive(Clone, Debug)]
pub struct Pending {
    pub spec: &'static CommandSpec,
    /// Which of `spec.args` is being asked for.
    pub index: usize,
    pub input: String,
    pub collected: redbg_engine::Args,
}

impl Pending {
    /// The argument being asked for, if there is still one.
    #[must_use]
    pub fn current(&self) -> Option<&'static redbg_engine::ArgSpec> {
        self.spec.args.get(self.index)
    }

    /// The prompt line: `type_apply · name (typename)`.
    #[must_use]
    pub fn label(&self) -> String {
        self.current().map_or_else(
            || self.spec.id.to_string(),
            |a| {
                let optional = if a.required { "" } else { " (optional)" };
                format!("{} · {}{optional}", self.spec.id, a.name)
            },
        )
    }
}

impl CommandPalette {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The registry commands matching the current filter, in registry order.
    ///
    /// The filter matches the id, the title, and the summary, so both "runtime" and
    /// "metadata" find the runtime command — a palette that only matched the id would make
    /// the user already know the name they came to look up.
    #[must_use]
    pub fn matches(&self) -> Vec<&'static CommandSpec> {
        let needle = self.filter.to_lowercase();
        redbg_engine::registry::commands()
            .into_iter()
            .filter(|c| {
                needle.is_empty()
                    || c.id.to_lowercase().contains(&needle)
                    || c.title.to_lowercase().contains(&needle)
                    || c.summary.to_lowercase().contains(&needle)
            })
            .collect()
    }

    /// The command under the cursor, if the filtered list is non-empty.
    #[must_use]
    pub fn selected(&self) -> Option<&'static CommandSpec> {
        let matches = self.matches();
        matches.get(self.clamped(matches.len())).copied()
    }

    fn clamped(&self, len: usize) -> usize {
        if len == 0 {
            0
        } else {
            self.selected.min(len - 1)
        }
    }

    /// The command whose arguments are being collected, if any.
    #[must_use]
    pub const fn pending(&self) -> Option<&Pending> {
        self.pending.as_ref()
    }

    pub fn push(&mut self, c: char) {
        if let Some(p) = self.pending.as_mut() {
            p.input.push(c);
            return;
        }
        self.filter.push(c);
        self.selected = 0;
    }

    pub fn backspace(&mut self) {
        if let Some(p) = self.pending.as_mut() {
            p.input.pop();
            return;
        }
        self.filter.pop();
        self.selected = 0;
    }

    /// Begin collecting arguments for the selected command.
    ///
    /// A command with no arguments is ready at once; one with arguments asks for them in the
    /// order the registry declares, which is what makes any command runnable from here
    /// without the palette knowing anything about it.
    pub fn choose(&mut self) -> Option<&'static CommandSpec> {
        let spec = self.selected()?;
        self.pending = Some(Pending {
            spec,
            index: 0,
            input: String::new(),
            collected: redbg_engine::Args::new(),
        });
        Some(spec)
    }

    /// Accept the current argument and move to the next.
    ///
    /// Returns the finished argument set once every declared argument has been offered. An
    /// empty answer to an optional argument simply leaves it out.
    pub fn accept(&mut self) -> Option<(&'static CommandSpec, redbg_engine::Args)> {
        let pending = self.pending.as_mut()?;
        if let Some(arg) = pending.current() {
            let value = pending.input.trim().to_string();
            if !value.is_empty() {
                pending.collected.insert(arg.name.to_string(), value);
            }
            pending.input.clear();
            pending.index += 1;
        }
        if pending.current().is_some() {
            return None;
        }
        let done = self.pending.take()?;
        Some((done.spec, done.collected))
    }

    /// Abandon argument collection, returning to the command list.
    ///
    /// Returns whether there was anything to cancel, so the caller knows whether `Esc` should
    /// close the palette instead.
    pub fn cancel_pending(&mut self) -> bool {
        self.pending.take().is_some()
    }

    pub fn move_selection(&mut self, delta: i64) {
        let len = self.matches().len();
        if len == 0 {
            return;
        }
        let here = i64::try_from(self.clamped(len)).unwrap_or(0);
        let count = i64::try_from(len).unwrap_or(1);
        self.selected = usize::try_from((here + delta).rem_euclid(count)).unwrap_or(0);
    }

    pub fn render(&self, frame: &mut ratatui::Frame, theme: &Theme) {
        let area = frame.area();
        let width = area.width.saturating_sub(6).min(72);
        let height = area.height.saturating_sub(4).min(20);
        let rect = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 3,
            width,
            height,
        };
        frame.render_widget(Clear, rect);
        let block = Block::default()
            .borders(Borders::ALL)
            .title(" commands ")
            .border_style(theme.border(true))
            .style(Style::default().bg(theme.bg));
        let inner = block.inner(rect);
        frame.render_widget(block, rect);

        let [input, list] = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .areas(inner);

        let (prefix, typed) = self.pending.as_ref().map_or_else(
            || ("› ".to_string(), self.filter.clone()),
            |p| (format!("{}: ", p.label()), p.input.clone()),
        );
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(prefix, Style::default().fg(theme.chrome_focus)),
                Span::styled(typed, Style::default().fg(theme.status)),
                Span::styled("▏", Style::default().fg(theme.chrome)),
            ])),
            input,
        );

        // While collecting arguments the list is replaced by what the command will receive.
        if let Some(p) = &self.pending {
            let mut lines = vec![Line::from(Span::styled(
                format!("  {}", p.spec.summary),
                Style::default().fg(theme.comment_auto),
            ))];
            for (name, value) in &p.collected {
                lines.push(Line::from(Span::styled(
                    format!("  {name} = {value}"),
                    Style::default().fg(theme.status),
                )));
            }
            frame.render_widget(Paragraph::new(lines), list);
            return;
        }

        let matches = self.matches();
        let cursor = self.clamped(matches.len());
        let rows = usize::from(list.height);
        // Keep the selection in view when the list is longer than the pane.
        let first = cursor.saturating_sub(rows.saturating_sub(1));
        let lines: Vec<Line> = matches
            .iter()
            .enumerate()
            .skip(first)
            .take(rows)
            .map(|(i, c)| {
                let style = if i == cursor {
                    Style::default().fg(theme.addr_cursor).bg(theme.cursor_bg)
                } else {
                    Style::default().fg(theme.status)
                };
                Line::from(vec![
                    Span::styled(
                        format!("  {:<16}", c.id),
                        style.add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        c.summary.to_string(),
                        Style::default().fg(theme.comment_auto),
                    ),
                ])
            })
            .collect();
        frame.render_widget(Paragraph::new(lines), list);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn an_empty_filter_lists_every_command() {
        let p = CommandPalette::new();
        assert_eq!(p.matches().len(), redbg_engine::registry::commands().len());
    }

    #[test]
    fn filtering_matches_id_title_and_summary() {
        let mut p = CommandPalette::new();
        p.push('g');
        p.push('o'); // "go" appears in the runtime summary ("… Go …")
        assert!(p.matches().iter().any(|c| c.id == "runtime"));

        let mut p = CommandPalette::new();
        for c in "struct".chars() {
            p.push(c);
        }
        // "struct" is in type_add's summary.
        assert!(p.matches().iter().any(|c| c.id == "type_add"));
    }

    #[test]
    fn a_command_with_no_arguments_is_ready_at_once() {
        let mut p = CommandPalette::new();
        for c in "info".chars() {
            p.push(c);
        }
        assert!(p.choose().is_some());
        let (spec, args) = p.accept().expect("no arguments to collect");
        assert_eq!(spec.id, "info");
        assert!(args.is_empty());
        assert!(p.pending().is_none());
    }

    #[test]
    fn arguments_are_collected_in_the_order_the_registry_declares() {
        let mut p = CommandPalette::new();
        for c in "type_apply".chars() {
            p.push(c);
        }
        let spec = p.choose().expect("type_apply is registered");
        assert_eq!(spec.args.len(), 2, "name then at");

        // First argument.
        assert_eq!(
            p.pending().map(Pending::label),
            Some("type_apply · name".into())
        );
        for c in "Task".chars() {
            p.push(c);
        }
        assert!(p.accept().is_none(), "still one argument to go");

        // Second argument completes it.
        for c in "0x1000".chars() {
            p.push(c);
        }
        let (spec, args) = p.accept().expect("both arguments collected");
        assert_eq!(spec.id, "type_apply");
        assert_eq!(args.get("name").map(String::as_str), Some("Task"));
        assert_eq!(args.get("at").map(String::as_str), Some("0x1000"));
    }

    #[test]
    fn an_empty_answer_leaves_an_optional_argument_out() {
        let mut p = CommandPalette::new();
        for c in "functions".chars() {
            p.push(c);
        }
        p.choose().expect("functions is registered");
        // `filter` is optional; answering nothing omits it rather than passing "".
        let (_, args) = p.accept().expect("one optional argument");
        assert!(args.is_empty());
    }

    #[test]
    fn escape_backs_out_of_arguments_before_closing() {
        let mut p = CommandPalette::new();
        for c in "type_apply".chars() {
            p.push(c);
        }
        p.choose();
        assert!(p.cancel_pending(), "there was collection to cancel");
        assert!(!p.cancel_pending(), "and now there is not");
    }

    #[test]
    fn selection_wraps_and_survives_filtering() {
        let mut p = CommandPalette::new();
        p.move_selection(-1);
        assert!(p.selected().is_some());
        // Narrow to nothing: no selection, and no panic.
        for c in "zzzznope".chars() {
            p.push(c);
        }
        assert!(p.matches().is_empty());
        assert!(p.selected().is_none());
        p.move_selection(1);
    }
}

#[cfg(test)]
mod preview {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    #[test]
    #[ignore = "prints the palette: cargo test -p redbg-tui palette_preview -- --ignored --nocapture"]
    fn palette_preview() {
        use ratatui::{Terminal, backend::TestBackend};
        let mut p = super::CommandPalette::new();
        for c in "type_apply".chars() {
            p.push(c);
        }
        p.choose();
        for c in "Task".chars() {
            p.push(c);
        }
        p.accept();
        let backend = TestBackend::new(76, 14);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(|f| p.render(f, &crate::theme::Theme::dark()))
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
