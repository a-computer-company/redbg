//! The carve dialog: what binwalk found inside this binary.
//!
//! A dialog rather than a side tab. Carving answers a question you ask once about a whole
//! file — "is there something else in here?" — and its answer wants width: a name, a size,
//! an entropy graph and a description that is usually a sentence. Squeezing that into a
//! third of the window made the description a marquee of four words at a time.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use redbg_engine::{CarveState, Document, Finding};

use crate::theme::Theme;

/// Columns in the entropy graph.
const GRAPH_WIDTH: usize = 12;

/// Draw a series of 0–255 values as a line graph.
///
/// One column per value, its height the value — a sparkline. The previous horizontal bar
/// showed a single averaged number, which is a meter rather than a graph and says almost
/// nothing about a region: the interesting thing is the shape.
fn sparkline(values: &[u8]) -> String {
    const STEPS: [char; 8] = [
        '\u{2581}', '\u{2582}', '\u{2583}', '\u{2584}', '\u{2585}', '\u{2586}', '\u{2587}',
        '\u{2588}',
    ];
    if values.is_empty() {
        return " ".repeat(GRAPH_WIDTH);
    }
    let mut out: String = values
        .iter()
        .map(|v| {
            // Map 0–255 onto the eight heights. Even zero gets the shortest bar rather than
            // a blank, so the graph reads as a continuous line instead of gaps.
            let step = usize::from(*v) * (STEPS.len() - 1) / 255;
            STEPS.get(step).copied().unwrap_or(' ')
        })
        .collect();
    for _ in values.len()..GRAPH_WIDTH {
        out.push(' ');
    }
    out
}

/// A window onto `text` that scrolls when the text does not fit.
///
/// The gap of spaces before it repeats is deliberate: without it a looping line reads as
/// gibberish, because there is no visual cue that it has started over.
fn marquee_text(text: &str, width: usize, tick: usize) -> String {
    /// Blank columns before the text repeats, so the loop is visible.
    const GAP: usize = 8;

    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= width {
        return text.to_string();
    }
    let period = chars.len() + GAP;
    let start = tick % period;
    (0..width)
        .map(|i| {
            let at = (start + i) % period;
            chars.get(at).copied().unwrap_or(' ')
        })
        .collect()
}

/// Clip to `width` columns, marking that something was cut.
fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    format!(
        "{}…",
        text.chars()
            .take(width.saturating_sub(1))
            .collect::<String>()
    )
}

/// The dialog's own state: which finding is selected.
#[derive(Clone, Copy, Debug, Default)]
pub struct CarveDialog {
    selected: usize,
    /// Findings last drawn, so the arrow keys know how far the list goes.
    len: usize,
}

impl CarveDialog {
    pub const fn new() -> Self {
        Self {
            selected: 0,
            len: 0,
        }
    }

    pub fn move_selection(&mut self, delta: i64) {
        if self.len == 0 {
            return;
        }
        let last = i64::try_from(self.len.saturating_sub(1)).unwrap_or(0);
        let here = i64::try_from(self.selected).unwrap_or(0);
        self.selected = usize::try_from(here.saturating_add(delta).clamp(0, last)).unwrap_or(0);
    }

    /// The address of the selected finding, for `Enter`.
    ///
    /// Carve offsets are file offsets; the listing wants an address.
    pub fn selected_address(&self, doc: &Document, findings: Option<&[Finding]>) -> Option<u64> {
        findings?
            .get(self.selected)
            .map(|f| doc.image().image_base.raw().saturating_add(f.offset))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &mut self,
        frame: &mut ratatui::Frame,
        area: Rect,
        doc: &Document,
        theme: &Theme,
        state: &CarveState,
        findings: Option<&[Finding]>,
        marquee: usize,
    ) {
        let width = area.width.saturating_sub(8).clamp(20, 120);
        let height = area.height.saturating_sub(6).clamp(6, 28);
        let rect = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 2,
            width,
            height,
        };
        frame.render_widget(Clear, rect);
        let block = Block::default()
            .borders(Borders::ALL)
            .title(" binwalk ")
            .border_style(theme.border(true))
            .style(Style::default().bg(theme.bg));
        let inner = block.inner(rect);
        frame.render_widget(block, rect);

        let lines = self.lines(doc, theme, state, findings, marquee, inner.width);
        let height = usize::from(inner.height).max(1);
        let start = self
            .selected
            .saturating_sub(height / 2)
            .min(lines.len().saturating_sub(height.min(lines.len())));
        let shown: Vec<Line> = lines.into_iter().skip(start).take(height).collect();
        frame.render_widget(Paragraph::new(shown), inner);
    }

    fn lines(
        &mut self,
        doc: &Document,
        theme: &Theme,
        state: &CarveState,
        findings: Option<&[Finding]>,
        marquee: usize,
        width: u16,
    ) -> Vec<Line<'static>> {
        let note = |text: String, colour| {
            vec![Line::from(Span::styled(
                format!("  {text}"),
                Style::default().fg(colour),
            ))]
        };
        match state {
            CarveState::Idle => {
                self.len = 0;
                return note("scanning\u{2026}".into(), theme.comment_auto);
            }
            CarveState::Running { seconds } => {
                self.len = 0;
                return note(
                    format!("scanning\u{2026} {seconds}s \u{2014} Esc to carry on elsewhere"),
                    theme.comment_auto,
                );
            }
            CarveState::Failed { message, hint } => {
                self.len = 0;
                let mut out = note(message.clone(), theme.error);
                if let Some(hint) = hint {
                    out.extend(note(hint.clone(), theme.comment_auto));
                }
                return out;
            }
            CarveState::Ready { .. } => {}
        }
        let Some(found) = findings else {
            self.len = 0;
            return note("nothing scanned yet".into(), theme.comment_auto);
        };
        self.len = found.len();
        if found.is_empty() {
            return note("binwalk found nothing embedded".into(), theme.comment_auto);
        }
        self.selected = self.selected.min(found.len().saturating_sub(1));

        let mut lines = vec![Line::from(Span::styled(
            format!(
                " {:>9}  {:<14} {:>10}  {:<width$}  description",
                "offset",
                "type",
                "size",
                "entropy",
                width = GRAPH_WIDTH
            ),
            Style::default()
                .fg(theme.chrome)
                .add_modifier(Modifier::UNDERLINED),
        ))];
        for (i, f) in found.iter().enumerate() {
            let size = f
                .size
                .map_or_else(|| "?".to_string(), |s| format!("{s:#x}"));
            // Sampled at the finding's own scale, so a small one is not a flat line.
            let graph = sparkline(&doc.entropy_graph(f.offset, f.size.unwrap_or(256), GRAPH_WIDTH));
            // The description gets whatever is left, and scrolls when it does not fit.
            let used = 11 + 15 + 12 + GRAPH_WIDTH + 2;
            let room = usize::from(width).saturating_sub(used).max(8);
            let text = if i == self.selected {
                marquee_text(&f.description, room, marquee)
            } else {
                clip(&f.description, room)
            };
            let mut line = Line::from(vec![
                Span::styled(
                    format!(" {:>9} ", format!("{:x}", f.offset)),
                    Style::default().fg(theme.addr),
                ),
                Span::styled(
                    format!("{:<14} ", crate::panel::truncate(&f.name, 14)),
                    Style::default().fg(theme.symbol),
                ),
                Span::styled(
                    format!("{size:>10}  "),
                    Style::default().fg(theme.comment_auto),
                ),
                Span::styled(graph, Style::default().fg(theme.string_text)),
                Span::styled(format!("  {text}"), Style::default().fg(theme.comment_auto)),
            ]);
            if i == self.selected {
                line = line.style(Style::default().bg(theme.cursor_bg));
            }
            lines.push(line);
        }
        lines
    }
}
