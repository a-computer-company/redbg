//! The menu bar.
//!
//! A full-width bar across the top with drop-down menus. Terminal UIs usually skip this,
//! and usually should not: it is the one part of an interface that answers "what can this
//! thing do" without the user already knowing. The keyboard shortcuts remain the fast path —
//! every menu item shows its key — so the menu teaches rather than replaces them.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use crate::theme::Theme;

/// What a menu item does when chosen. The app interprets these; the menu itself has no
/// idea what any of them mean.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Open,
    OpenRecent(usize),
    Carve,
    SaveSession,
    Close,
    Settings,
    Quit,
    ToggleBytes,
    ToggleXrefs,
    ToggleComments,
    ShowPanel(usize),
    TogglePanel,
    Help,
    About,
}

/// Shortcut labels for the tab keys, so the menu can name them without allocating.
const DIGITS: [&str; 9] = ["1", "2", "3", "4", "5", "6", "7", "8", "9"];

#[derive(Debug)]
pub struct Item {
    pub label: String,
    /// The keyboard shortcut, shown right-aligned. Empty when there is none.
    pub key: &'static str,
    pub action: Action,
    /// `Some` when the item is a checkbox, carrying its current state.
    pub checked: Option<bool>,
}

impl Item {
    fn plain(label: impl Into<String>, key: &'static str, action: Action) -> Self {
        Self {
            label: label.into(),
            key,
            action,
            checked: None,
        }
    }
    fn check(label: impl Into<String>, key: &'static str, action: Action, on: bool) -> Self {
        Self {
            label: label.into(),
            key,
            action,
            checked: Some(on),
        }
    }
}

/// What the menu needs to know about the app to draw its checkboxes.
///
/// Four independent on/off switches is exactly what this is; grouping them into flags would
/// obscure the call sites for no gain.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug)]
pub struct MenuState<'a> {
    /// Binaries opened recently, newest first. Borrowed rather than owned so the menu can
    /// name them without the app copying the list on every frame.
    pub recent: &'a [String],
    pub show_bytes: bool,
    pub show_xrefs: bool,
    pub show_comments: bool,
    pub show_panel: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MenuBar {
    /// Which menu is open, if any.
    open: Option<usize>,
    selected: usize,
}

const MENUS: [&str; 4] = ["File", "View", "Settings", "Help"];

impl MenuBar {
    pub const fn new() -> Self {
        Self {
            open: None,
            selected: 0,
        }
    }

    pub const fn is_open(&self) -> bool {
        self.open.is_some()
    }

    pub const fn close(&mut self) {
        self.open = None;
        self.selected = 0;
    }

    pub const fn open_first(&mut self) {
        self.open = Some(0);
        self.selected = 0;
    }

    pub fn next_menu(&mut self, delta: i64) {
        let count = MENUS.len();
        let here = i64::try_from(self.open.unwrap_or(0)).unwrap_or(0);
        let next = (here + delta).rem_euclid(i64::try_from(count).unwrap_or(1));
        self.open = usize::try_from(next).ok();
        self.selected = 0;
    }

    pub fn move_selection(&mut self, state: MenuState<'_>, delta: i64) {
        let Some(open) = self.open else { return };
        let len = Self::items(open, state).len();
        if len == 0 {
            return;
        }
        let last = i64::try_from(len - 1).unwrap_or(0);
        let here = i64::try_from(self.selected).unwrap_or(0);
        self.selected = usize::try_from((here + delta).clamp(0, last)).unwrap_or(0);
    }

    /// The action under the cursor, and close the menu.
    pub fn activate(&mut self, state: MenuState<'_>) -> Option<Action> {
        let open = self.open?;
        let action = Self::items(open, state)
            .get(self.selected)
            .map(|i| i.action);
        self.close();
        action
    }

    /// Menu titles are clickable: returns the menu a column falls in.
    pub fn menu_at_column(column: u16) -> Option<usize> {
        let mut x = 1u16;
        for (i, title) in MENUS.iter().enumerate() {
            let width = u16::try_from(title.len() + 2).unwrap_or(0);
            if column >= x && column < x + width {
                return Some(i);
            }
            x += width;
        }
        None
    }

    pub fn open_menu(&mut self, index: usize) {
        self.open = (index < MENUS.len()).then_some(index);
        self.selected = 0;
    }

    fn items(menu: usize, state: MenuState<'_>) -> Vec<Item> {
        match menu {
            0 => {
                let mut items = vec![Item::plain("Open…", "o", Action::Open)];
                if state.recent.is_empty() {
                    items.push(Item::plain("Recent (none yet)", "", Action::Open));
                } else {
                    items.push(Item::plain("Recent", "", Action::Open));
                    // Indented under the heading rather than behind a submenu: a
                    // drop-down inside a drop-down buys nothing for a list this short.
                    items.extend(state.recent.iter().enumerate().map(|(i, path)| {
                        Item::plain(format!("  {path}"), "", Action::OpenRecent(i))
                    }));
                }
                items.push(Item::plain("Save session", "Ctrl-S", Action::SaveSession));
                items.push(Item::plain("Close", "Ctrl-W", Action::Close));
                items.push(Item::plain("Settings…", "F12", Action::Settings));
                items.push(Item::plain("Exit", "q", Action::Quit));
                items
            }
            1 => vec![
                Item::check(
                    "Instruction bytes",
                    "",
                    Action::ToggleBytes,
                    state.show_bytes,
                ),
                Item::check(
                    "Cross-references",
                    "",
                    Action::ToggleXrefs,
                    state.show_xrefs,
                ),
                Item::check("Comments", "", Action::ToggleComments, state.show_comments),
                Item::check("Side panel", "\\", Action::TogglePanel, state.show_panel),
                Item::plain("Carve\u{2026}", "Ctrl-B", Action::Carve),
            ]
            .into_iter()
            // Built from the tabs themselves. Listing them by hand meant the menu went on
            // offering tabs that had been renamed, moved or removed.
            .chain(crate::panel::Tab::ALL.iter().enumerate().map(|(i, tab)| {
                Item::plain(
                    tab.title(),
                    DIGITS.get(i).copied().unwrap_or(""),
                    Action::ShowPanel(i),
                )
            }))
            .collect(),
            2 => vec![Item::plain("Open settings…", "F12", Action::Settings)],
            _ => vec![
                Item::plain("Keys", "?", Action::Help),
                Item::plain("About redbg", "", Action::About),
            ],
        }
    }

    /// Draw the bar, and the open menu's drop-down over whatever is below it.
    pub fn render(
        &self,
        frame: &mut ratatui::Frame,
        area: Rect,
        theme: &Theme,
        state: MenuState<'_>,
    ) {
        let mut spans = Vec::new();
        let mut x = 1u16;
        for (i, title) in MENUS.iter().enumerate() {
            let active = self.open == Some(i);
            let style = if active {
                Style::default()
                    .fg(theme.cursor_bg)
                    .bg(theme.chrome_focus)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.status)
            };
            spans.push(Span::styled(format!(" {title} "), style));
            x += u16::try_from(title.len() + 2).unwrap_or(0);
        }
        let _ = x;
        frame.render_widget(
            Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.bar_bg)),
            area,
        );

        if let Some(open) = self.open {
            self.render_dropdown(frame, area, theme, open, state);
        }
    }

    fn render_dropdown(
        &self,
        frame: &mut ratatui::Frame,
        bar: Rect,
        theme: &Theme,
        menu: usize,
        state: MenuState<'_>,
    ) {
        let items = Self::items(menu, state);
        if items.is_empty() {
            return;
        }
        let label_width = items.iter().map(|i| i.label.len()).max().unwrap_or(8);
        let key_width = items.iter().map(|i| i.key.len()).max().unwrap_or(0);
        // 1 leading space + 4 checkbox + label + 2 padding + key + 1 trailing + 2 borders.
        let width = u16::try_from(label_width + key_width + 10).unwrap_or(26);
        let height = u16::try_from(items.len() + 2).unwrap_or(4);

        let mut x = 1u16;
        for title in MENUS.iter().take(menu) {
            x += u16::try_from(title.len() + 2).unwrap_or(0);
        }
        let rect = Rect {
            x: x.min(bar.width.saturating_sub(width)),
            y: bar.y + 1,
            width: width.min(bar.width),
            height,
        };
        frame.render_widget(Clear, rect);

        let lines: Vec<Line> = items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let mark = match item.checked {
                    Some(true) => "[x] ",
                    Some(false) => "[ ] ",
                    None => "    ",
                };
                let pad = " ".repeat(label_width.saturating_sub(item.label.len()) + 2);
                let style = if i == self.selected {
                    Style::default().fg(theme.addr_cursor).bg(theme.cursor_bg)
                } else {
                    Style::default().fg(theme.status)
                };
                Line::from(vec![
                    Span::styled(format!(" {mark}{}{pad}", item.label), style),
                    Span::styled(
                        format!("{:>width$} ", item.key, width = key_width),
                        Style::default().fg(theme.chrome),
                    ),
                ])
            })
            .collect();

        frame.render_widget(
            Paragraph::new(lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(theme.border(true)),
            ),
            rect,
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    const STATE: MenuState<'static> = MenuState {
        recent: &[],
        show_bytes: true,
        show_xrefs: true,
        show_comments: true,
        show_panel: true,
    };

    #[test]
    fn menu_columns_map_to_titles() {
        // " File  View  Settings  Help "
        assert_eq!(MenuBar::menu_at_column(1), Some(0));
        assert_eq!(MenuBar::menu_at_column(5), Some(0));
        assert_eq!(MenuBar::menu_at_column(7), Some(1));
        assert_eq!(
            MenuBar::menu_at_column(0),
            None,
            "the leading pad belongs to nothing"
        );
        assert_eq!(MenuBar::menu_at_column(200), None);
    }

    #[test]
    fn selection_is_clamped_to_the_menu() {
        let mut bar = MenuBar::new();
        bar.open_menu(0);
        bar.move_selection(STATE, -5);
        assert_eq!(bar.selected, 0);
        bar.move_selection(STATE, 100);
        assert_eq!(bar.selected, MenuBar::items(0, STATE).len() - 1);
    }

    #[test]
    fn activating_closes_the_menu() {
        let mut bar = MenuBar::new();
        bar.open_menu(0);
        assert!(bar.is_open());
        let action = bar.activate(STATE);
        assert_eq!(action, Some(Action::Open));
        assert!(!bar.is_open(), "a menu must not stay open after a choice");
    }

    #[test]
    fn cycling_wraps_in_both_directions() {
        let mut bar = MenuBar::new();
        bar.open_menu(0);
        bar.next_menu(-1);
        assert_eq!(bar.open, Some(MENUS.len() - 1));
        bar.next_menu(1);
        assert_eq!(bar.open, Some(0));
    }

    #[test]
    fn view_menu_reflects_current_state() {
        let off = MenuState {
            recent: &[],
            show_bytes: false,
            ..STATE
        };
        let items = MenuBar::items(1, off);
        let bytes = items
            .iter()
            .find(|i| i.action == Action::ToggleBytes)
            .unwrap();
        assert_eq!(
            bytes.checked,
            Some(false),
            "checkbox must show the real state"
        );
    }
}
