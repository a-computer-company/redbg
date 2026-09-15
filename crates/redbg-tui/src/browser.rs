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
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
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

/// Which part of the screen the keys are driving.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Tree,
    Recent,
    /// The path above the tree, being typed into. Reached by pressing `\u{2191}` off the top
    /// of the tree, because somewhere you already know the path to is not somewhere you
    /// should have to walk to a level at a time.
    Path,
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
    /// The path being typed, and where the caret is in it, in characters.
    path_input: String,
    path_caret: usize,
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
            path_input: String::new(),
            path_caret: 0,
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
            Side::Path => return,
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

    /// Begin typing the path, seeded with the directory on show.
    ///
    /// Seeded rather than blank: the common edit is to the tail of a path you can already
    /// see, and retyping the whole thing to change the last component is no improvement on
    /// walking there.
    fn edit_path(&mut self) {
        self.path_input = self.root.display().to_string();
        self.path_caret = self.path_input.chars().count();
        self.side = Side::Path;
    }

    fn leave_path(&mut self) {
        self.side = Side::Tree;
    }

    fn caret_byte(&self) -> usize {
        self.path_input
            .char_indices()
            .nth(self.path_caret)
            .map_or(self.path_input.len(), |(i, _)| i)
    }

    fn path_insert(&mut self, c: char) {
        let at = self.caret_byte();
        self.path_input.insert(at, c);
        self.path_caret += 1;
    }

    /// Backspace: remove the character before the caret.
    fn path_backspace(&mut self) {
        let Some(prev) = self.path_caret.checked_sub(1) else {
            return;
        };
        if let Some((at, _)) = self.path_input.char_indices().nth(prev) {
            self.path_input.remove(at);
            self.path_caret = prev;
        }
    }

    /// Delete: remove the character under the caret.
    fn path_delete(&mut self) {
        let at = self.caret_byte();
        if at < self.path_input.len() {
            self.path_input.remove(at);
        }
    }

    /// Insert pasted text at the caret, first line only — the field holds one path, and a
    /// path copied with its newline should fill the box rather than submit it.
    fn paste(&mut self, text: &str) {
        if self.side != Side::Path {
            return;
        }
        for c in text
            .lines()
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
        {
            self.path_insert(c);
        }
    }

    fn path_move(&mut self, delta: i64) {
        let last = i64::try_from(self.path_input.chars().count()).unwrap_or(0);
        let here = i64::try_from(self.path_caret).unwrap_or(0);
        self.path_caret = usize::try_from((here + delta).clamp(0, last)).unwrap_or(0);
    }

    /// Enter on the path: go there, or say why not.
    ///
    /// A file is opened rather than refused. Someone who typed a path to a binary has
    /// already said what they want, and making them press \u{2193} and Enter again to confirm
    /// it would be pedantry.
    fn go_to_typed_path(&mut self) -> Option<PathBuf> {
        let typed = expand_home(self.path_input.trim());
        if typed.as_os_str().is_empty() {
            self.error = Some("type a path to go to".to_string());
            return None;
        }
        if typed.is_file() {
            return Some(typed);
        }
        if !typed.is_dir() {
            self.error = Some(format!("{} does not exist", typed.display()));
            return None;
        }
        self.root = typed;
        self.expanded.clear();
        self.rebuild();
        self.selected = 0;
        self.scroll = 0;
        self.side = Side::Tree;
        None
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
        let key = match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => key,
            // The terminal's own paste, which is how a path gets in here without being
            // retyped. Anywhere but the path field there is nothing to paste into.
            Event::Paste(text) => {
                browser.paste(&text);
                continue;
            }
            _ => continue,
        };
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

/// Keys while the path is being typed.
///
/// Every printable character is text, including `q` and `j`: a field that quits when you
/// type a directory called `qt` is not a field.
fn handle_path(browser: &mut Browser, key: KeyEvent) -> Outcome {
    browser.error = None;
    match key.code {
        KeyCode::Esc | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab => browser.leave_path(),
        KeyCode::Left => browser.path_move(-1),
        KeyCode::Right => browser.path_move(1),
        KeyCode::Home => browser.path_move(i64::MIN / 2),
        KeyCode::End => browser.path_move(i64::MAX / 2),
        KeyCode::Backspace => browser.path_backspace(),
        KeyCode::Delete => browser.path_delete(),
        // The field opens seeded with the directory on show, so replacing it outright is at
        // least as common as editing it. Ctrl-U is what a shell line does.
        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            browser.path_input.clear();
            browser.path_caret = 0;
        }
        // For terminals that hand the chord over rather than pasting themselves.
        KeyCode::Char('v') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            match crate::clipboard::paste() {
                Ok(text) => browser.paste(&text),
                Err(e) => browser.error = Some(format!("paste: {e}")),
            }
        }
        KeyCode::Char(c) => browser.path_insert(c),
        KeyCode::Enter => {
            if let Some(path) = browser.go_to_typed_path() {
                return Outcome::Open(path);
            }
        }
        _ => {}
    }
    Outcome::Continue
}

/// `~` and `~/thing` against the home directory. Left alone when there is no home to
/// resolve it against, so the failure is "no such directory" rather than a silent guess.
fn expand_home(text: &str) -> PathBuf {
    let Some(rest) = text.strip_prefix('~') else {
        return PathBuf::from(text);
    };
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return PathBuf::from(text);
    };
    match rest.strip_prefix('/') {
        Some(tail) => home.join(tail),
        None if rest.is_empty() => home,
        None => PathBuf::from(text),
    }
}

fn handle(browser: &mut Browser, key: KeyEvent) -> Outcome {
    // The path field is a text field, so it is answered before anything that reads a bare
    // letter as a movement — otherwise `/usr/local` would page around instead of typing.
    if browser.side == Side::Path {
        return handle_path(browser, key);
    }
    let key = crate::app::page_alias(key);
    browser.error = None;
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => return Outcome::Quit,
        // Off the top of the tree is the path above it, which is the one thing on this
        // screen that is neither a file nor a directory but leads to both.
        KeyCode::Up | KeyCode::Char('k') if browser.side == Side::Tree && browser.selected == 0 => {
            browser.edit_path();
        }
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
            path_line(browser, theme, header.width),
        ]),
        header,
    );

    // Recent on the left, the tree on the right. The recent list only earns its column when
    // there is something in it, and the tree takes the whole width when it does not.
    let (recent_area, tree_area) = if browser.recent.is_empty() {
        (None, body)
    } else {
        let [recent, tree] = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
            .areas(body);
        (Some(recent), tree)
    };
    if let Some(recent) = recent_area {
        draw_recent(frame, browser, theme, recent);
    }
    draw_tree(frame, browser, theme, tree_area);

    let hint = match (&browser.error, browser.side) {
        (Some(error), _) => format!("  {error}"),
        (None, Side::Path) => {
            "  type a path   ←→ move   ⌫ delete   Ctrl-U clear   ⏎ go there   Esc back".to_string()
        }
        (None, _) => {
            "  ↑↓ move   → open   ← up   ⏎ load   ↑ at the top edits the path   Tab recent   q quit"
                .to_string()
        }
    };
    let style = if browser.error.is_some() {
        Style::default().fg(theme.error)
    } else {
        Style::default().fg(theme.comment_auto)
    };
    frame.render_widget(Paragraph::new(Span::styled(hint, style)), footer);
}

/// The directory on show, as a line of text or as the field being typed into.
///
/// `width` is the room the line has, because a path is routinely longer than the terminal
/// and the field scrolls to keep the caret in view. Typing the tail of a path whose caret
/// has run off the right edge is typing blind.
fn path_line(browser: &Browser, theme: &Theme, width: u16) -> Line<'static> {
    if browser.side != Side::Path {
        return Line::from(Span::styled(
            format!("  {}", browser.root.display()),
            Style::default().fg(theme.comment_auto),
        ));
    }
    let chars: Vec<char> = browser.path_input.chars().collect();
    // Two for the indent, one for the caret itself.
    let room = usize::from(width).saturating_sub(3).max(8);
    // The window ends at the caret, so the newest character typed is always the last one
    // shown. `…` marks the head that scrolled off, so a truncated path never reads as a
    // shorter one.
    let start = (browser.path_caret + 1).saturating_sub(room);
    let elided = start > 0;
    let visible = chars.get(start..).unwrap_or(&[]);
    let split = browser.path_caret.saturating_sub(start);
    let before: String = visible.iter().take(split).collect();
    let after: String = visible.iter().skip(split).take(room - split).collect();

    let typed = Style::default().fg(theme.symbol);
    let mut spans = vec![Span::styled(
        if elided { " \u{2026}" } else { "  " },
        Style::default().fg(theme.comment_auto),
    )];
    spans.push(Span::styled(before, typed));
    spans.push(Span::styled(
        "\u{2588}",
        Style::default().fg(theme.cursor_bg),
    ));
    spans.push(Span::styled(after, typed));
    Line::from(spans)
}

fn draw_tree(frame: &mut ratatui::Frame<'_>, browser: &mut Browser, theme: &Theme, area: Rect) {
    let title = match browser.side {
        Side::Tree => " files ",
        _ => " files (Tab) ",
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

    /// Up off the top of the tree is how the path is reached, and it must arrive seeded and
    /// with the caret at the end rather than empty.
    #[test]
    fn arrowing_up_off_the_top_of_the_tree_edits_the_path() {
        let dir = Fixture::new("5");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        assert_eq!(browser.selected, 0, "starts on the `..` row");

        let up = KeyEvent::from(KeyCode::Up);
        assert!(matches!(handle(&mut browser, up), Outcome::Continue));
        assert_eq!(browser.side, Side::Path);
        assert_eq!(browser.path_input, dir.path().display().to_string());
        assert_eq!(browser.path_caret, browser.path_input.chars().count());

        // And Esc puts it back without moving anything.
        handle(&mut browser, KeyEvent::from(KeyCode::Esc));
        assert_eq!(browser.side, Side::Tree);
        assert_eq!(browser.root, dir.path());
    }

    /// Ctrl-U clears the seeded path, so replacing it outright is one key rather than forty
    /// backspaces.
    #[test]
    fn ctrl_u_clears_the_field() {
        let dir = Fixture::new("11");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.edit_path();
        assert!(!browser.path_input.is_empty(), "seeded with the root");

        let ctrl_u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
        handle(&mut browser, ctrl_u);
        assert_eq!(browser.path_input, "");
        assert_eq!(browser.path_caret, 0);
        // A plain `u` is still text.
        handle(&mut browser, KeyEvent::from(KeyCode::Char('u')));
        assert_eq!(browser.path_input, "u");
    }

    /// Letters that are movements everywhere else on this screen are text here.
    #[test]
    fn the_path_field_takes_every_character_including_q_and_j() {
        let dir = Fixture::new("6");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.edit_path();
        browser.path_input.clear();
        browser.path_caret = 0;

        for c in "qjkhl".chars() {
            let out = handle(&mut browser, KeyEvent::from(KeyCode::Char(c)));
            assert!(matches!(out, Outcome::Continue), "{c} must not quit");
        }
        assert_eq!(browser.path_input, "qjkhl");
        assert_eq!(browser.side, Side::Path, "still editing");
    }

    #[test]
    fn the_caret_moves_and_deletes_where_it_is() {
        let dir = Fixture::new("7");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.edit_path();
        browser.path_input = "/usr/local".to_string();
        browser.path_caret = 10;

        handle(&mut browser, KeyEvent::from(KeyCode::Backspace));
        assert_eq!(browser.path_input, "/usr/loca");

        handle(&mut browser, KeyEvent::from(KeyCode::Home));
        assert_eq!(browser.path_caret, 0);
        handle(&mut browser, KeyEvent::from(KeyCode::Delete));
        assert_eq!(
            browser.path_input, "usr/loca",
            "delete takes what is under it"
        );

        handle(&mut browser, KeyEvent::from(KeyCode::Right));
        handle(&mut browser, KeyEvent::from(KeyCode::Char('X')));
        assert_eq!(browser.path_input, "uXsr/loca", "insert lands at the caret");

        // Backspace at the start has nothing to take and must not panic.
        handle(&mut browser, KeyEvent::from(KeyCode::Home));
        handle(&mut browser, KeyEvent::from(KeyCode::Backspace));
        assert_eq!(browser.path_input, "uXsr/loca");
    }

    /// Enter is the whole point: a typed directory becomes the root.
    #[test]
    fn a_typed_directory_is_where_the_tree_goes() {
        let dir = Fixture::new("8");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.edit_path();
        browser.path_input = dir.path().join("sub").display().to_string();

        assert!(matches!(
            handle(&mut browser, KeyEvent::from(KeyCode::Enter)),
            Outcome::Continue
        ));
        assert_eq!(browser.root, dir.path().join("sub"));
        assert_eq!(browser.side, Side::Tree, "and hands the keys back");
        let labels: Vec<String> = browser.rows.iter().map(Row::label).collect();
        assert_eq!(labels, vec!["..", "inner.bin"], "{labels:?}");
    }

    /// A typed path to a binary is an answer, not a detour through its directory.
    #[test]
    fn a_typed_file_opens_it() {
        let dir = Fixture::new("9");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.edit_path();
        browser.path_input = dir.path().join("a.bin").display().to_string();
        let opened = match handle(&mut browser, KeyEvent::from(KeyCode::Enter)) {
            Outcome::Open(p) => Some(p),
            Outcome::Continue | Outcome::Quit => None,
        };
        assert_eq!(opened, Some(dir.path().join("a.bin")));
    }

    /// A path that is not there has to say so rather than silently staying put.
    #[test]
    fn a_path_that_does_not_exist_says_so_and_changes_nothing() {
        let dir = Fixture::new("10");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.edit_path();
        browser.path_input = dir.path().join("nowhere").display().to_string();
        handle(&mut browser, KeyEvent::from(KeyCode::Enter));
        assert!(browser.error.is_some(), "no complaint about a bad path");
        assert_eq!(browser.root, dir.path(), "and the tree stayed put");
        assert_eq!(browser.side, Side::Path, "still editing, to fix the typo");
    }

    /// A path longer than the terminal has to scroll, or the field is unusable for exactly
    /// the paths someone would rather type than walk to.
    #[test]
    fn a_long_path_scrolls_to_keep_the_caret_in_view() {
        let dir = Fixture::new("12");
        let mut browser = Browser::new(dir.path().to_path_buf(), Vec::new());
        browser.edit_path();
        browser.path_input = "/a/very/long/path/that/will/not/fit/in/the/window".to_string();
        browser.path_caret = browser.path_input.chars().count();

        let text: String = path_line(&browser, &Theme::dark(), 24)
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert!(text.chars().count() <= 24, "overflows the line: {text:?}");
        assert!(
            text.ends_with('\u{2588}'),
            "the caret must be visible: {text:?}"
        );
        assert!(
            text.contains("window"),
            "shows the tail being typed: {text:?}"
        );
        assert!(text.starts_with(" \u{2026}"), "says it was cut: {text:?}");

        // Back at the start, the head is shown and nothing is elided.
        browser.path_caret = 0;
        let text: String = path_line(&browser, &Theme::dark(), 24)
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert!(text.starts_with("  \u{2588}/a/very"), "{text:?}");
        assert!(text.chars().count() <= 24, "{text:?}");
    }

    #[test]
    fn a_leading_tilde_resolves_against_home() {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let Some(home) = home else { return };
        assert_eq!(expand_home("~"), home);
        assert_eq!(expand_home("~/src"), home.join("src"));
        assert_eq!(expand_home("/etc"), PathBuf::from("/etc"));
        // Not a home reference, so it is left exactly as typed.
        assert_eq!(expand_home("~user/x"), PathBuf::from("~user/x"));
    }

    #[test]
    #[ignore = "prints the picker: cargo test -p redbg-tui browser_preview -- --ignored --nocapture"]
    fn browser_preview() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        let dir = Fixture::new("preview");
        let recent = vec![
            PathBuf::from("/usr/local/bin/redbg"),
            PathBuf::from("/tmp/gobin/gobin"),
        ];
        for editing in [false, true] {
            let mut browser = Browser::new(dir.path().to_path_buf(), recent.clone());
            if editing {
                browser.edit_path();
            }
            let mut term = Terminal::new(TestBackend::new(96, 14)).unwrap();
            let theme = Theme::dark();
            term.draw(|f| draw(f, &mut browser, &theme)).unwrap();
            let buf = term.backend().buffer().clone();
            println!("--- editing: {editing} ---");
            for y in 0..buf.area.height {
                let row: String = (0..buf.area.width)
                    .map(|x| buf.cell((x, y)).map_or(" ", ratatui::buffer::Cell::symbol))
                    .collect();
                println!("|{}|", row.trim_end());
            }
            println!();
        }
    }

    #[test]
    fn scrolling_follows_the_selection_in_both_directions() {
        assert_eq!(scroll_to(0, 0, 10), 0);
        assert_eq!(scroll_to(12, 0, 10), 3);
        assert_eq!(scroll_to(2, 5, 10), 2);
        assert_eq!(scroll_to(0, 0, 0), 0);
    }
}
