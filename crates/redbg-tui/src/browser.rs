//! The start screen: pick a binary when redbg was given none.
//!
//! `redbg` with no argument used to print its help and exit, which is the right answer for
//! a command that takes an argument and the wrong one for a program you are about to spend
//! an hour in. This is what it shows instead — the directory it was started in as a tree,
//! and the binaries opened recently beside it.
//!
//! A modal loop of its own, like the first-run setup, rather than a mode inside [`App`]:
//! there is no document yet, and every question the app answers is a question about one.
//!
//! [`App`]: crate::app::App

use std::collections::BTreeSet;
use std::io::Stdout;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::theme::Theme;

/// Directories with more entries than this are truncated. A node modules tree would
/// otherwise make the list unusable and the redraw slow.
const MAX_ENTRIES: usize = 2000;

/// One line of the tree.
#[derive(Clone, Debug)]
struct Row {
    path: PathBuf,
    depth: usize,
    is_dir: bool,
    /// The `..` row, which moves the root rather than expanding a node.
    is_parent: bool,
}

impl Row {
    fn label(&self) -> String {
        if self.is_parent {
            return "..".to_string();
        }
        self.path.file_name().map_or_else(
            || self.path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    }
}

/// Which list the keys are driving.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Tree,
    Recent,
}

#[derive(Debug)]
pub struct Browser {
    root: PathBuf,
    rows: Vec<Row>,
    expanded: BTreeSet<PathBuf>,
    selected: usize,
    scroll: usize,
    recent: Vec<PathBuf>,
    recent_selected: usize,
    side: Side,
    error: Option<String>,
}

impl Browser {
    #[must_use]
    pub fn new(root: PathBuf, recent: Vec<PathBuf>) -> Self {
        let mut browser = Self {
            root,
            rows: Vec::new(),
            expanded: BTreeSet::new(),
            selected: 0,
            scroll: 0,
            recent,
            recent_selected: 0,
            side: Side::Tree,
            error: None,
        };
        browser.rebuild();
        browser
    }

    /// Flatten the tree under `root`, following whichever directories are expanded.
    fn rebuild(&mut self) {
        let mut rows = vec![Row {
            path: self.root.parent().unwrap_or(&self.root).to_path_buf(),
            depth: 0,
            is_dir: true,
            is_parent: true,
        }];
        push_children(&self.root, 0, &self.expanded, &mut rows);
        self.rows = rows;
        self.selected = self.selected.min(self.rows.len().saturating_sub(1));
    }

    fn selected_row(&self) -> Option<&Row> {
        self.rows.get(self.selected)
    }

    fn move_selection(&mut self, delta: i64) {
        let (count, cursor) = match self.side {
            Side::Tree => (self.rows.len(), &mut self.selected),
            Side::Recent => (self.recent.len(), &mut self.recent_selected),
        };
        if count == 0 {
            return;
        }
        let last = i64::try_from(count - 1).unwrap_or(0);
        let here = i64::try_from(*cursor).unwrap_or(0);
        *cursor = usize::try_from((here + delta).clamp(0, last)).unwrap_or(0);
    }

    /// Right: step into a directory, or do nothing on a file.
    fn expand(&mut self) {
        let Some(row) = self.selected_row() else {
            return;
        };
        if row.is_parent {
            self.go_up();
            return;
        }
        if !row.is_dir {
            return;
        }
        let path = row.path.clone();
        self.expanded.insert(path);
        self.rebuild();
    }

    /// Left: collapse this directory, or jump to the parent that contains it.
    fn collapse(&mut self) {
        let Some(row) = self.selected_row().cloned() else {
            return;
        };
        if row.is_dir && self.expanded.remove(&row.path) {
            self.rebuild();
            return;
        }
        // Not expanded, so the useful move is up a level: to the directory this row is in,
        // or out of the root entirely when it is already at the top.
        let Some(parent) = row.path.parent().map(Path::to_path_buf) else {
            return;
        };
        if parent == self.root {
            self.go_up();
            return;
        }
        self.expanded.remove(&parent);
        self.rebuild();
        if let Some(i) = self.rows.iter().position(|r| r.path == parent) {
            self.selected = i;
        }
    }

    /// Move the root to its parent, keeping the directory we came from selected.
    fn go_up(&mut self) {
        let Some(parent) = self.root.parent().map(Path::to_path_buf) else {
            return;
        };
        let was = std::mem::replace(&mut self.root, parent);
        self.expanded.clear();
        self.rebuild();
        self.selected = self.rows.iter().position(|r| r.path == was).unwrap_or(0);
    }

    /// Enter: a directory expands, a file is the answer.
    fn activate(&mut self) -> Option<PathBuf> {
        if self.side == Side::Recent {
            return self.recent.get(self.recent_selected).cloned();
        }
        let row = self.selected_row()?;
        if row.is_dir || row.is_parent {
            self.expand();
            return None;
        }
        Some(row.path.clone())
    }
}

/// Everything under `dir`, directories first, recursing into the expanded ones.
fn push_children(dir: &Path, depth: usize, expanded: &BTreeSet<PathBuf>, out: &mut Vec<Row>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<(bool, PathBuf)> = entries
        .flatten()
        .take(MAX_ENTRIES)
        .map(|e| (e.path().is_dir(), e.path()))
        .filter(|(_, p)| {
            // Dot files are noise in a directory you are browsing for a binary, and `.git`
            // in particular is thousands of rows of nothing.
            p.file_name()
                .is_none_or(|n| !n.to_string_lossy().starts_with('.'))
        })
        .collect();
    children.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    for (is_dir, path) in children {
        out.push(Row {
            path: path.clone(),
            depth: depth + 1,
            is_dir,
            is_parent: false,
        });
        if is_dir && expanded.contains(&path) {
            push_children(&path, depth + 1, expanded, out);
        }
    }
}

/// Show the picker until a binary is chosen or the user quits.
///
/// `None` means quit: the caller should leave rather than open anything.
/// `problem` is whatever went wrong last time, shown until the next keystroke — a file the
/// loader rejected is a reason to pick again, and the user has to be told which one.
pub fn run(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    theme: &Theme,
    root: PathBuf,
    recent: Vec<PathBuf>,
    problem: Option<String>,
) -> Result<Option<PathBuf>> {
    let mut browser = Browser::new(root, recent);
    browser.error = problem;
    loop {
        terminal.draw(|frame| draw(frame, &mut browser, theme))?;
        if !event::poll(Duration::from_millis(200))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        match handle(&mut browser, key) {
            Outcome::Continue => {}
            Outcome::Quit => return Ok(None),
            Outcome::Open(path) => return Ok(Some(path)),
        }
    }
}

enum Outcome {
    Continue,
    Quit,
    Open(PathBuf),
}

fn handle(browser: &mut Browser, key: KeyEvent) -> Outcome {
    let key = crate::app::page_alias(key);
    browser.error = None;
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => return Outcome::Quit,
        KeyCode::Up | KeyCode::Char('k') => browser.move_selection(-1),
        KeyCode::Down | KeyCode::Char('j') => browser.move_selection(1),
        KeyCode::PageUp => browser.move_selection(-10),
        KeyCode::PageDown => browser.move_selection(10),
        KeyCode::Home => browser.move_selection(i64::MIN / 2),
        KeyCode::End => browser.move_selection(i64::MAX / 2),
        KeyCode::Tab | KeyCode::BackTab => {
            browser.side = match browser.side {
                Side::Tree if !browser.recent.is_empty() => Side::Recent,
                _ => Side::Tree,
            };
        }
        KeyCode::Right | KeyCode::Char('l') if browser.side == Side::Tree => browser.expand(),
        KeyCode::Left | KeyCode::Char('h') if browser.side == Side::Tree => browser.collapse(),
        KeyCode::Enter => {
            if let Some(path) = browser.activate() {
                if path.is_file() {
                    return Outcome::Open(path);
                }
                browser.error = Some(format!("{} is not a file", path.display()));
            }
        }
        _ => {}
    }
    Outcome::Continue
}

fn draw(frame: &mut ratatui::Frame<'_>, browser: &mut Browser, theme: &Theme) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(theme.bg)), area);

    let [header, body, footer] = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(1),
        ])
        .areas(area);

    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                "  redbg",
                Style::default()
                    .fg(theme.symbol)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                format!("  {}", browser.root.display()),
                Style::default().fg(theme.comment_auto),
            )),
        ]),
        header,
    );

    // The recent list only earns its column when there is something in it.
    let panes = if browser.recent.is_empty() {
        vec![body]
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
            .split(body)
            .to_vec()
    };

    if let Some(tree) = panes.first() {
        draw_tree(frame, browser, theme, *tree);
    }
    if let Some(recent) = panes.get(1) {
        draw_recent(frame, browser, theme, *recent);
    }

    let hint = match &browser.error {
        Some(error) => format!("  {error}"),
        None => "  ↑↓ move   → open   ← up   ⏎ load   Tab recent   q quit".to_string(),
    };
    let style = if browser.error.is_some() {
        Style::default().fg(theme.error)
    } else {
        Style::default().fg(theme.comment_auto)
    };
    frame.render_widget(Paragraph::new(Span::styled(hint, style)), footer);
}

fn draw_tree(frame: &mut ratatui::Frame<'_>, browser: &mut Browser, theme: &Theme, area: Rect) {
    let title = if browser.side == Side::Tree {
        " files "
    } else {
        " files (Tab) "
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border(browser.side == Side::Tree))
        .title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let height = usize::from(inner.height);
    browser.scroll = scroll_to(browser.selected, browser.scroll, height);

    let lines: Vec<Line<'_>> = browser
        .rows
        .iter()
        .enumerate()
        .skip(browser.scroll)
        .take(height)
        .map(|(i, row)| {
            let marker = if row.is_parent {
                "↑ "
            } else if row.is_dir {
                if browser.expanded.contains(&row.path) {
                    "▾ "
                } else {
                    "▸ "
                }
            } else {
                "  "
            };
            let indent = "  ".repeat(row.depth.saturating_sub(usize::from(!row.is_parent)));
            let text = format!(" {indent}{marker}{}", row.label());
            let style = match (
                i == browser.selected && browser.side == Side::Tree,
                row.is_dir,
            ) {
                (true, _) => Style::default().fg(theme.bg).bg(theme.cursor_bg),
                (false, true) => Style::default().fg(theme.symbol),
                (false, false) => Style::default().fg(theme.addr_cursor),
            };
            Line::from(Span::styled(text, style))
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_recent(frame: &mut ratatui::Frame<'_>, browser: &Browser, theme: &Theme, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border(browser.side == Side::Recent))
        .title(" recent ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines: Vec<Line<'_>> = browser
        .recent
        .iter()
        .enumerate()
        .take(usize::from(inner.height))
        .map(|(i, path)| {
            let name = path.file_name().map_or_else(
                || path.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            let selected = i == browser.recent_selected && browser.side == Side::Recent;
            let style = if selected {
                Style::default().fg(theme.bg).bg(theme.cursor_bg)
            } else {
                Style::default().fg(theme.addr_cursor)
            };
            Line::from(vec![
                Span::styled(format!(" {name}"), style),
                Span::styled(
                    format!("  {}", path.parent().unwrap_or(path).display()),
                    Style::default().fg(theme.comment_auto),
                ),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

/// Keep `selected` on screen with the least scrolling that achieves it.
const fn scroll_to(selected: usize, scroll: usize, height: usize) -> usize {
    if height == 0 {
        return 0;
    }
    if selected < scroll {
        return selected;
    }
    if selected >= scroll + height {
        return selected + 1 - height;
    }
    scroll
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A scratch tree that cleans itself up. Hand-rolled rather than pulling in a
    /// temporary-directory crate for five lines.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("redbg-browser-{tag}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            std::fs::write(dir.join("sub/inner.bin"), b"x").unwrap();
            std::fs::write(dir.join("a.bin"), b"x").unwrap();
            std::fs::write(dir.join(".hidden"), b"x").unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_first_row_is_the_parent_directory() {
        let dir = Fixture::new("0");
        let browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        let first = browser.rows.first().unwrap();
        assert!(first.is_parent);
        assert_eq!(first.label(), "..");
    }

    #[test]
    fn directories_sort_before_files_and_dot_files_are_hidden() {
        let dir = Fixture::new("1");
        let browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        let labels: Vec<String> = browser.rows.iter().map(Row::label).collect();
        assert_eq!(labels, vec!["..", "sub", "a.bin"], "{labels:?}");
    }

    #[test]
    fn expanding_a_directory_shows_what_is_in_it() {
        let dir = Fixture::new("2");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.selected = 1; // "sub"
        browser.expand();
        let labels: Vec<String> = browser.rows.iter().map(Row::label).collect();
        assert_eq!(
            labels,
            vec!["..", "sub", "inner.bin", "a.bin"],
            "{labels:?}"
        );
        browser.collapse();
        assert_eq!(browser.rows.len(), 3);
    }

    #[test]
    fn enter_on_a_file_is_the_answer_and_on_a_directory_opens_it() {
        let dir = Fixture::new("3");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.selected = 1; // "sub"
        assert!(browser.activate().is_none(), "a directory only expands");
        browser.selected = 3; // "a.bin", after "inner.bin" appeared
        assert_eq!(browser.activate(), Some(dir.path().join("a.bin")));
    }

    #[test]
    fn going_up_keeps_the_directory_we_came_from_selected() {
        let dir = Fixture::new("4");
        let mut browser = Browser::new(dir.path().join("sub"), Vec::new());
        browser.go_up();
        assert_eq!(browser.root, dir.path());
        assert_eq!(browser.selected_row().map(Row::label), Some("sub".into()));
    }

    #[test]
    fn scrolling_follows_the_selection_in_both_directions() {
        assert_eq!(scroll_to(0, 0, 10), 0);
        assert_eq!(scroll_to(12, 0, 10), 3);
        assert_eq!(scroll_to(2, 5, 10), 2);
        assert_eq!(scroll_to(0, 0, 0), 0);
    }
}
