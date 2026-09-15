//! The instruction edit dialog.
//!
//! Space on an instruction opens it. The input starts as the instruction redbg is showing,
//! coloured the way the listing colours it, and what is typed is assembled — or read as raw
//! hex — and previewed as disassembly *before* anything is written. Seeing the bytes you are
//! about to commit, disassembled back, is the only honest way to edit a binary by hand.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use redbg_model::Va;

use crate::theme::Theme;

/// What the user typed, and what it came out as.
#[derive(Clone, Debug)]
pub struct PatchDialog {
    pub va: Va,
    pub input: String,
    /// Where in `input` typing goes, counted in characters.
    ///
    /// An edit box that can only append is one you have to retype a line in to fix a typo
    /// near its start.
    cursor: usize,
    /// The instruction as it was, for the comment the patch leaves behind.
    pub original: String,
    /// How many bytes there is room for.
    pub room: usize,
}

/// What the typed text assembles to, if anything.
#[derive(Clone, Debug)]
pub enum Preview {
    /// Bytes, and the disassembly they came back as.
    Ready(Vec<u8>, String),
    Empty,
    Bad(String),
}

impl PatchDialog {
    #[must_use]
    pub fn new(va: Va, text: &str, room: usize) -> Self {
        Self {
            va,
            cursor: text.chars().count(),
            input: text.to_string(),
            original: text.to_string(),
            room,
        }
    }

    /// Insert at the cursor, rather than at the end.
    pub fn insert(&mut self, c: char) {
        let at = self.byte_at(self.cursor);
        self.input.insert(at, c);
        self.cursor += 1;
    }

    /// Delete the character before the cursor.
    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.cursor -= 1;
        let at = self.byte_at(self.cursor);
        self.input.remove(at);
    }

    /// Delete the character under the cursor.
    pub fn delete(&mut self) {
        if self.cursor >= self.input.chars().count() {
            return;
        }
        let at = self.byte_at(self.cursor);
        self.input.remove(at);
    }

    pub fn move_cursor(&mut self, delta: i64) {
        let last = i64::try_from(self.input.chars().count()).unwrap_or(0);
        let next = i64::try_from(self.cursor)
            .unwrap_or(0)
            .saturating_add(delta);
        self.cursor = usize::try_from(next.clamp(0, last)).unwrap_or(0);
    }

    pub fn move_to_start(&mut self) {
        self.cursor = 0;
    }

    pub fn move_to_end(&mut self) {
        self.cursor = self.input.chars().count();
    }

    /// The byte offset of character `index`. Characters, not bytes, because a user counts
    /// what they can see and an operand can carry a multi-byte character.
    fn byte_at(&self, index: usize) -> usize {
        self.input
            .char_indices()
            .nth(index)
            .map_or(self.input.len(), |(at, _)| at)
    }

    pub fn render(&self, frame: &mut ratatui::Frame, area: Rect, theme: &Theme, preview: &Preview) {
        let width = area.width.saturating_sub(8).clamp(30, 96);
        let height = 9u16.min(area.height);
        let rect = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 2,
            width,
            height,
        };
        frame.render_widget(Clear, rect);
        let block = Block::default()
            .borders(Borders::ALL)
            .title(format!(" edit {} ", self.va))
            .border_style(theme.border(true))
            .style(Style::default().bg(theme.bg));
        let inner = block.inner(rect);
        frame.render_widget(block, rect);

        let dim = Style::default().fg(theme.comment_auto);
        let mut lines = vec![
            Line::from(vec![
                Span::styled("  was  ", dim),
                Span::styled(self.original.clone(), Style::default().fg(theme.operand)),
            ]),
            Line::from(Span::raw("")),
        ];

        // The input in the listing's own colours, so what is being typed reads as the
        // instruction it will become rather than as a line of text.
        let mut typed = vec![Span::styled("  \u{203a}    ", dim)];
        let at = self.byte_at(self.cursor);
        let (before, after) = self.input.split_at(at);
        typed.extend(crate::syntax::highlight_asm(before, theme));
        // The cursor is a cell, drawn over whatever character it sits on, so it shows where
        // typing will land rather than only that the box has focus.
        let mut tail = after.chars();
        let under = tail.next();
        typed.push(Span::styled(
            under.map_or_else(|| " ".to_string(), |c| c.to_string()),
            Style::default()
                .fg(theme.cursor_bg)
                .bg(theme.chrome_focus)
                .add_modifier(Modifier::BOLD),
        ));
        if under.is_some() {
            typed.extend(crate::syntax::highlight_asm(tail.as_str(), theme));
        }
        lines.push(Line::from(typed));
        lines.push(Line::from(Span::raw("")));

        match preview {
            Preview::Ready(bytes, text) => {
                let hex = bytes.iter().fold(String::new(), |mut acc, b| {
                    use std::fmt::Write as _;
                    let _ = write!(acc, "{b:02x} ");
                    acc
                });
                lines.push(Line::from(vec![
                    Span::styled("  \u{2713}    ", Style::default().fg(theme.symbol)),
                    Span::styled(hex, Style::default().fg(theme.bytes)),
                    Span::styled(text.clone(), Style::default().fg(theme.operand)),
                ]));
            }
            Preview::Empty => lines.push(Line::from(Span::styled(
                format!("       {} bytes to fill", self.room),
                dim,
            ))),
            Preview::Bad(why) => lines.push(Line::from(vec![
                Span::styled("  \u{2717}    ", Style::default().fg(theme.error)),
                Span::styled(why.clone(), Style::default().fg(theme.error)),
            ])),
        }
        lines.push(Line::from(Span::raw("")));
        lines.push(Line::from(Span::styled(
            "  Enter writes it \u{b7} Esc leaves it alone \u{b7} hex works too",
            dim.add_modifier(Modifier::ITALIC),
        )));
        frame.render_widget(Paragraph::new(lines), inner);
    }
}
