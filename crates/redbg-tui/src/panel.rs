//! The side panel.
//!
//! Tabs are selected with the number keys, never with `Tab` — `Tab` belongs to the listing,
//! where it walks the cross-references of the current line.

use std::fmt::Write as _;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use redbg_engine::Document;
use redbg_model::{MemorySource, Va};

use crate::theme::Theme;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Pseudocode,
    Strings,
    Functions,
    Bytes,
    /// How the binary is put together and what it reaches out to: its sections, and the
    /// symbols it imports and exports. Two halves of one question, and neither is worth a
    /// tab on its own.
    Image,
    Marks,
}

/// The Image tab holds several different lists; this is which one is showing.
///
/// Each answers a different question and has different columns, so they are sub-tabs
/// rather than one scrolling wall — `←` and `→` move between them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ImageTab {
    #[default]
    Sections,
    /// What the loader maps, which is not the section list: on PE the file headers are a
    /// segment no section covers, which is why "where is the PE header" has no answer in
    /// the sections view.
    Segments,
    Imports,
    Exports,
    /// Every header the format declares, whatever it declares, plus a whole-file scan for
    /// magic bytes and whatever code signature the file carries.
    Signature,
}

impl ImageTab {
    pub const ALL: [Self; 5] = [
        Self::Sections,
        Self::Segments,
        Self::Imports,
        Self::Exports,
        Self::Signature,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Sections => "Sections",
            Self::Segments => "Segments",
            Self::Imports => "Imports",
            Self::Exports => "Exports",
            Self::Signature => "Signature",
        }
    }

    /// What the strip says when the full names do not fit the panel.
    pub const fn short_title(self) -> &'static str {
        match self {
            Self::Sections => "Sec",
            Self::Segments => "Seg",
            Self::Imports => "Imp",
            Self::Exports => "Exp",
            Self::Signature => "Sig",
        }
    }

    /// The next sub-tab in either direction, wrapping.
    #[must_use]
    pub fn step(self, delta: i64) -> Self {
        let count = i64::try_from(Self::ALL.len()).unwrap_or(1);
        let here = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        let next = (i64::try_from(here).unwrap_or(0) + delta).rem_euclid(count);
        Self::ALL
            .get(usize::try_from(next).unwrap_or(0))
            .copied()
            .unwrap_or(Self::Sections)
    }
}

impl Tab {
    pub const COUNT: usize = 6;

    pub const ALL: [Self; Self::COUNT] = [
        Self::Pseudocode,
        Self::Strings,
        Self::Functions,
        Self::Bytes,
        Self::Image,
        Self::Marks,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Pseudocode => "Pseudo",
            Self::Strings => "Strings",
            Self::Functions => "Functions",
            Self::Bytes => "Bytes",
            Self::Image => "Image",
            Self::Marks => "Marks",
        }
    }

    /// How wide the one stretchy column is, given the space the panel has.
    ///
    /// Every tab has a handful of fixed numeric columns and one column of text — a name, a
    /// string, a note — that should take whatever is left. Sizing that column to a
    /// constant is what left a third of a wide panel empty.
    fn flex_width(self, width: u16) -> usize {
        let fixed = match self {
            // address(12) + size(6) + in(4) + out(4) + two separators
            Self::Functions => 28,
            // address(12) + len(5) + refs(4) + three spaces
            Self::Strings => 23,
            // glyph(3) + address(11)
            Self::Marks => 14,
            _ => 12,
        };
        usize::from(width).saturating_sub(fixed).max(8)
    }

    /// Column headings, so a column of numbers is not a guessing game.
    fn columns(self, width: u16) -> Option<String> {
        let flex = self.flex_width(width);
        match self {
            // `calls`, not `←out`: this column counts the calls the body makes, which is a
            // different number from the outgoing references `xrefs --from` lists — those
            // include jumps and data. Two columns both labelled "out" that disagree is worse
            // than either name alone.
            Self::Functions => Some(format!("   address  {:<flex$}  size  →in calls", "name")),
            Self::Strings => Some(format!("   address    len  →in  {:<flex$}", "text")),
            Self::Bytes => Some(format!(
                "   address  {:<w$} ascii",
                "bytes",
                w = Self::byte_columns(width) * 3
            )),
            Self::Marks => Some(format!("    address     {:<flex$}", "note")),
            // The Image tab holds two lists with different columns, so its headings are
            // rows inside it rather than one heading over the whole thing.
            Self::Image | Self::Pseudocode => None,
        }
    }

    /// Bytes per row of the hex view, chosen so the two halves fill the pane.
    ///
    /// Each byte costs three columns in hex and one in ASCII; the address column and the
    /// gap between the halves take the rest. Rounded down to a multiple of four, because a
    /// hex dump whose rows do not divide evenly is much harder to read down a column.
    fn byte_columns(width: u16) -> usize {
        let room = usize::from(width).saturating_sub(14) / 4;
        (room / 4 * 4).clamp(4, 32)
    }
}

/// The rendering context, grouped so `render` does not take eight positional arguments.
#[derive(Clone, Debug)]
pub struct PanelView<'a> {
    pub theme: &'a Theme,
    /// Animation counter for scrolling long text.
    pub marquee: usize,
    pub focused: bool,
    /// The filter input has keyboard focus, as opposed to the list of results.
    pub filter_editing: bool,
    /// The listing's cross-reference cursor: which address's references it is in, and
    /// which one of them. The pseudocode pane mirrors it so the same reference is lit in
    /// both panes.
    pub xref_focus: Option<(Va, usize)>,
    pub decomp: &'a redbg_engine::Decompilations,
}

/// What the arrow keys mean on a given row.
///
/// The Image tab's sub-tab strip is itself a row, so `←` and `→` can belong to the row
/// under the cursor instead of to the tab as a whole: on the strip they move between the
/// lists, and inside one they open and close what the cursor is on.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum RowAction {
    #[default]
    None,
    SubTabs,
    /// A collapsible group, by its index in the document's header list.
    Group(usize),
}

/// One row in whatever the panel is showing.
struct Row {
    /// Where `Enter` goes, and what a filtered list selects. `None` for a row that is only
    /// text: a heading, a message, a line of C that came from no instruction.
    va: Option<Va>,
    /// What `←` and `→` do on this row. Carried on the row rather than derived from its
    /// index so that a filtered list still knows which of its rows is which.
    action: RowAction,
    spans: Vec<Span<'static>>,
}

impl Row {
    /// Everything the row says, for the filter to test.
    fn key(&self) -> String {
        self.spans.iter().map(|s| s.content.as_ref()).collect()
    }
}

/// What a filter left of one of the long lists, kept between frames.
///
/// Testing a hundred thousand strings against a query is cheap once and ruinous sixty
/// times a second, so the result is held until something it was derived from moves. The
/// entries are indices into the tab's own list, so the rows themselves are still only built
/// for the part of the window on screen.
#[derive(Clone, Debug)]
struct Narrowed {
    tab: usize,
    text: String,
    /// List length, column width and marks revision: everything the keys were built from.
    stamp: (usize, usize, u64),
    kept: Vec<u32>,
    /// A query that would not parse, reported on the row instead of thrown away — half
    /// typed `re:[` is the normal state of a filter being typed.
    error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Panel {
    tab: usize,
    /// Lines of pseudocode last rendered, and the address the selected one came from —
    /// the same arrangement as carve, and for the same reason: `count` and
    /// `selected_address` have no decompiler to ask.
    pseudo_len: usize,
    pseudo_selection: Option<u64>,
    /// The function whose cross-references the pseudocode pane is showing, and how many it
    /// has. Kept so the listing and this pane can agree on which reference is which.
    /// One entry per row of the Image tab: the address it goes to, or `None` for a
    /// heading. Both the length and the headings matter, so a `Vec` rather than a count.
    image_addrs: Vec<Option<Va>>,
    /// Which of the Image tab's lists is showing.
    image_tab: ImageTab,
    /// One entry per row of the Image tab: what its arrow keys do.
    image_actions: Vec<RowAction>,
    /// Which Signature groups are open. Collapsed by default: the whole point of the view
    /// is that four hundred header fields fit on one screen as a dozen summaries.
    expanded: std::collections::BTreeSet<usize>,
    /// Rows the hex view has to offer from the cursor, and the address of the selected
    /// one. Same arrangement as the other tabs whose contents `count` cannot ask for.
    byte_len: usize,
    byte_addr: Option<Va>,
    pseudo_fn: Option<Va>,
    pseudo_xrefs: usize,
    /// Which of those references has the selection, if the selection is on one at all.
    /// `None` means the selection is on a line of C, exactly as `Part::Xref` works in the
    /// listing.
    pseudo_xref: Option<usize>,
    /// The listing cursor this pane last took its selection from.
    ///
    /// "Whichever pane has focus leads" is not quite the whole rule: the listing has
    /// also led whenever its cursor has moved since, whoever holds focus. Without that,
    /// coming back to this tab after scrolling elsewhere showed a highlight left over
    /// from before — focus was on the panel, so the panel was asked to lead, and it had
    /// nothing new to say.
    pseudo_synced_at: Option<Va>,
    /// The rendered row to highlight and scroll to, when it is not simply `selected`.
    /// Cross-reference rows sit above the code, so the two stop coinciding.
    highlight_row: Option<usize>,
    /// Panel width last frame, for sizing the description column.
    width: u16,
    /// Where the cursor was in each tab, so switching away and back resumes rather than
    /// restarting. Losing your place in a list of ninety thousand functions because you
    /// glanced at the listing is the kind of small cruelty that adds up.
    selected: [usize; Tab::COUNT],
    /// The filter typed into each tab. Per-tab and sticky, so narrowing the function list
    /// and going to look at a string does not throw the narrowing away; `Esc` clears it.
    filters: [String; Tab::COUNT],
    /// Rows the filter left, and the address of the selected one — the numbers `count` and
    /// `selected_address` need, which only the render knows.
    filtered_len: usize,
    filtered_addr: Option<Va>,
    filtered_action: RowAction,
    /// What the filter left of the long list on show, cached across frames.
    narrowed: Option<Narrowed>,
    /// Rows visible last frame, so paging can move by a screen.
    pub rows: u16,
}

impl Panel {
    pub fn new() -> Self {
        Self {
            tab: 0,
            pseudo_len: 0,
            pseudo_selection: None,
            image_addrs: Vec::new(),
            image_tab: ImageTab::default(),
            image_actions: Vec::new(),
            expanded: std::collections::BTreeSet::new(),
            byte_len: 0,
            byte_addr: None,
            pseudo_fn: None,
            pseudo_xrefs: 0,
            pseudo_xref: None,
            pseudo_synced_at: None,
            highlight_row: None,
            width: 40,
            selected: [0; Tab::COUNT],
            filters: [const { String::new() }; Tab::COUNT],
            filtered_len: 0,
            filtered_addr: None,
            filtered_action: RowAction::None,
            narrowed: None,
            rows: 20,
        }
    }

    /// The filter text for the tab on show.
    pub fn filter(&self) -> &str {
        self.filters.get(self.tab).map_or("", String::as_str)
    }

    /// Whether this tab's rows can usefully be filtered.
    ///
    /// The hex view is a window onto memory rather than a list of results, so filtering it
    /// would hide rows of a scrolling view and mean nothing. Saying so beats an input box
    /// that appears to do nothing.
    pub fn filterable(&self) -> bool {
        self.tab() != Tab::Bytes
    }

    pub fn set_filter(&mut self, text: impl Into<String>) {
        let tab = self.tab;
        if let Some(slot) = self.filters.get_mut(tab) {
            *slot = text.into();
        }
        // A narrowed list is a different list; keeping the old index would land the
        // selection on whatever happens to be in that position now.
        self.set_selected(0);
    }

    pub fn clear_filter(&mut self) {
        self.set_filter(String::new());
    }

    pub fn tab(&self) -> Tab {
        Tab::ALL.get(self.tab).copied().unwrap_or(Tab::Functions)
    }

    /// Show a named tab.
    ///
    /// By name rather than by index: the indices shift whenever a tab is added, and a
    /// hard-coded one silently starts selecting the wrong pane rather than failing.
    /// Which of the Image tab's lists is showing.
    pub const fn image_tab(&self) -> ImageTab {
        self.image_tab
    }

    /// What `←` and `→` mean on the selected row.
    fn selected_action(&self) -> RowAction {
        if self.filter().is_empty() {
            self.image_actions
                .get(self.selected())
                .copied()
                .unwrap_or_default()
        } else {
            self.filtered_action
        }
    }

    /// `→` and `←` on the Image tab, acting on whatever the cursor is on.
    ///
    /// On the sub-tab strip they move between the lists; on a collapsible group they open
    /// and close it. A row that is neither ignores them, which is what keeps the list from
    /// changing out from under a cursor that is inside one.
    pub fn arrow(&mut self, delta: i64) {
        match self.selected_action() {
            RowAction::SubTabs => self.step_image_tab(delta),
            RowAction::Group(group) => {
                if delta > 0 {
                    self.expanded.insert(group);
                } else {
                    self.expanded.remove(&group);
                }
            }
            RowAction::None => {}
        }
    }

    /// `Enter` on a collapsible group, for the groups that have no address to jump to.
    ///
    /// The universal header sits at file offset zero, which belongs to no slice and so has
    /// no address at all. Opening it is the only thing `Enter` there can mean.
    pub fn toggle_selected_group(&mut self) -> bool {
        let RowAction::Group(group) = self.selected_action() else {
            return false;
        };
        if !self.expanded.insert(group) {
            self.expanded.remove(&group);
        }
        true
    }

    /// Move between the Image tab's lists. The selection restarts, because row three of the
    /// sections list means nothing in the imports list.
    pub fn step_image_tab(&mut self, delta: i64) {
        self.image_tab = self.image_tab.step(delta);
        if let Some(slot) = self.selected.get_mut(Tab::Image as usize) {
            *slot = 0;
        }
    }

    pub fn show(&mut self, tab: Tab) {
        if let Some(i) = Tab::ALL.iter().position(|t| *t == tab) {
            self.tab = i;
        }
    }

    /// Select a tab. Selecting the tab that is already showing returns it to the top,
    /// which gives the number keys a second, obvious job rather than doing nothing.
    pub fn select(&mut self, index: usize) {
        if index >= Tab::ALL.len() {
            return;
        }
        if self.tab == index {
            self.set_selected(0);
        }
        self.tab = index;
    }

    pub(crate) fn selected(&self) -> usize {
        // Indexing is bounded by construction; the fallback keeps the lint honest.
        match self.selected.get(self.tab) {
            Some(i) => *i,
            None => 0,
        }
    }

    fn set_selected(&mut self, value: usize) {
        if let Some(slot) = self.selected.get_mut(self.tab) {
            *slot = value;
        }
    }

    pub fn next_tab(&mut self) {
        self.tab = (self.tab + 1) % Tab::ALL.len();
    }

    pub fn prev_tab(&mut self) {
        self.tab = (self.tab + Tab::ALL.len() - 1) % Tab::ALL.len();
    }

    fn count(&self, doc: &Document, _cursor: Va) -> usize {
        if !self.filter().is_empty() {
            return self.filtered_len;
        }
        match self.tab() {
            Tab::Functions => doc.functions().len(),
            Tab::Strings => doc.strings().len(),
            Tab::Image => self.image_addrs.len(),
            Tab::Marks => doc.marks().len(),
            // The hex view's rows are addresses rather than entries, so its length is
            // however many rows the mapped range affords from the cursor.
            Tab::Bytes => self.byte_len,
            Tab::Pseudocode => self.pseudo_len,
        }
    }

    pub fn move_selection(&mut self, doc: &Document, cursor: Va, delta: i64) {
        // Inside a reference block the arrows belong to the references, exactly as they do
        // in the listing.
        if self.pseudo_xref.is_some() {
            self.move_xref(delta);
            return;
        }
        let len = self.count(doc, cursor);
        if len == 0 {
            return;
        }
        let last = i64::try_from(len.saturating_sub(1)).unwrap_or(i64::MAX);
        let here = i64::try_from(self.selected()).unwrap_or(0);
        let next = usize::try_from(here.saturating_add(delta).clamp(0, last)).unwrap_or(0);
        self.set_selected(next);
    }

    /// Note that this pane moved the listing itself, so the next render does not read
    /// that move as the listing leading and undo it.
    pub const fn mark_synced(&mut self, cursor: Va) {
        self.pseudo_synced_at = Some(cursor);
    }

    /// Step into the cross-references of the function on show, landing on the bottom-most
    /// one — the one trailing the signature, which is where the eye already is.
    pub fn enter_xrefs(&mut self) -> bool {
        if self.tab() != Tab::Pseudocode || self.pseudo_xrefs == 0 {
            return false;
        }
        self.pseudo_xref = Some(self.pseudo_xrefs - 1);
        true
    }

    /// Step back out to the code.
    pub fn leave_xrefs(&mut self) -> bool {
        if self.pseudo_xref.is_none() {
            return false;
        }
        self.pseudo_xref = None;
        true
    }

    /// Which reference the selection is on, if it is on one.
    pub const fn xref_selection(&self) -> Option<usize> {
        self.pseudo_xref
    }

    /// The function whose references this pane is showing.
    pub const fn xref_subject(&self) -> Option<Va> {
        self.pseudo_fn
    }

    /// Move between references rather than between lines.
    fn move_xref(&mut self, delta: i64) {
        let Some(here) = self.pseudo_xref else { return };
        let last = i64::try_from(self.pseudo_xrefs.saturating_sub(1)).unwrap_or(0);
        let next = i64::try_from(here).unwrap_or(0).saturating_add(delta);
        self.pseudo_xref = usize::try_from(next.clamp(0, last)).ok();
    }

    /// The mark selected in the Marks panel, for deleting it.
    pub fn selected_mark(&self, doc: &Document) -> Option<(Va, redbg_model::MarkKind)> {
        if self.tab() != Tab::Marks {
            return None;
        }
        doc.marks()
            .all()
            .get(self.selected())
            .map(|m| (m.va, m.kind))
    }

    /// Address of the selected row, for `Enter`.
    pub fn selected_address(&self, doc: &Document, _cursor: Va) -> Option<Va> {
        if !self.filter().is_empty() {
            return self.filtered_addr;
        }
        match self.tab() {
            Tab::Functions => doc.functions().get(self.selected()).map(|f| f.va),
            Tab::Strings => doc.strings().records().get(self.selected()).map(|r| r.va),
            Tab::Marks => doc.marks().all().get(self.selected()).map(|m| m.va),
            Tab::Image => self.image_addrs.get(self.selected()).copied().flatten(),
            Tab::Pseudocode => self.pseudo_selection.map(Va),
            Tab::Bytes => self.byte_addr,
        }
    }

    pub fn render(
        &mut self,
        frame: &mut ratatui::Frame,
        area: Rect,
        doc: &Document,
        cursor: Va,
        view: &PanelView<'_>,
    ) {
        let (theme, focused) = (view.theme, view.focused);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border(focused));
        let inner = block.inner(area);
        frame.render_widget(block, area);

        // The columns are sized against the body, which is the pane inside its border.
        let body_width = inner.width;
        let header_rows = u16::from(self.tab().columns(body_width).is_some());
        // The filter keeps its own line rather than covering the last row of the list:
        // hiding a result behind the box used to find it is its own small betrayal.
        let filter_rows = u16::from(view.filter_editing || !self.filter().is_empty());
        let [strip, headings, body, filter] = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(header_rows),
                Constraint::Min(1),
                Constraint::Length(filter_rows),
            ])
            .areas(inner);
        self.rows = body.height;
        self.width = body.width;

        let mut tabs = Vec::new();
        for (i, tab) in Tab::ALL.iter().enumerate() {
            let active = i == self.tab;
            let style = if active {
                Style::default()
                    .fg(theme.chrome_focus)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.chrome)
            };
            tabs.push(Span::styled(format!(" {}{}", i + 1, tab.title()), style));
        }
        frame.render_widget(Paragraph::new(Line::from(tabs)), strip);

        if let Some(columns) = self.tab().columns(body_width) {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    columns,
                    Style::default()
                        .fg(theme.chrome)
                        .add_modifier(Modifier::UNDERLINED),
                ))),
                headings,
            );
        }

        self.highlight_row = None;
        let flex = self.tab().flex_width(self.width);
        let height = usize::from(body.height).max(1);

        // The long views are windowed: only the rows the body can show are built, so a Go
        // binary's hundred thousand strings, or the hex view's four thousand rows, cost one
        // screen of work per frame rather than the whole list. The short ones are built
        // whole, because their builders also record the per-row state the pane reads back.
        let (rows, start) = match self.tab() {
            Tab::Functions | Tab::Strings | Tab::Marks => {
                self.list_window(doc, theme, flex, height)
            }
            Tab::Bytes => self.byte_rows(doc, cursor, theme, height),
            _ => {
                let rows = match self.tab() {
                    Tab::Image => self.image_rows(doc, theme),
                    _ => self.pseudocode_rows(doc, cursor, view),
                };
                // Narrowing happens after the rows are built rather than inside each
                // builder: one rule, applied the same way to every tab, and a row that
                // survives still carries the address it had before.
                let rows = self.apply_filter(rows, theme);
                if !self.filter().is_empty() {
                    // Filtering reorders the rows, so the builder's row number no longer
                    // means anything; the ordinary "selected row of what is left" takes
                    // over.
                    self.highlight_row = None;
                }
                let anchor = self.highlight_row.unwrap_or_else(|| self.selected());
                let start = anchor
                    .saturating_sub(height / 2)
                    .min(rows.len().saturating_sub(height.min(rows.len())));
                let shown = rows.into_iter().skip(start).take(height).collect();
                (shown, start)
            }
        };

        // An empty list renders one explanatory line, which is not a row to select.
        let selects = self.count(doc, cursor) > 0;
        // Usually the selected row *is* row `selected`; in the pseudocode pane the
        // reference rows above the signature push the two apart, and the builder says
        // which row it meant.
        let anchor = self.highlight_row.unwrap_or_else(|| self.selected());
        let lines: Vec<Line> = rows
            .into_iter()
            .enumerate()
            .map(|(i, row)| {
                let mut line = Line::from(row.spans);
                if i + start == anchor && selects {
                    line = line.style(Style::default().bg(theme.cursor_bg));
                }
                line
            })
            .collect();
        frame.render_widget(Paragraph::new(lines), body);

        if filter_rows > 0 {
            self.render_filter(frame, filter, theme, view.filter_editing);
        }
    }

    /// The filter line, under the list it is narrowing.
    ///
    /// It stays on screen after the input loses focus, because a narrowed list with no
    /// visible reason for being narrowed is indistinguishable from a broken one. The
    /// cursor block is what says whether typing goes here or moves through the results.
    fn render_filter(&self, frame: &mut ratatui::Frame, area: Rect, theme: &Theme, editing: bool) {
        let (cursor, hint, colour) = if editing {
            (
                "\u{2588}",
                " · ↑↓ to the results · Esc clears",
                theme.symbol,
            )
        } else {
            ("", " · Ctrl-F to edit · Esc clears", theme.comment_auto)
        };
        let typed = format!(" filter: {}{cursor}", self.filter());
        // The hint is the first thing to go when the pane is narrow; the input never is.
        let text = if typed.chars().count() + hint.chars().count() <= usize::from(area.width) {
            format!("{typed}{hint}")
        } else {
            typed
        };
        frame.render_widget(
            Paragraph::new(text).style(Style::default().fg(colour)),
            area,
        );
    }

    /// Keep the rows this tab's filter matches, and record what that leaves.
    ///
    /// A filter that will not parse is reported on the row rather than thrown away, because
    /// half-typed `re:[` is the normal state of a filter being typed.
    fn apply_filter(&mut self, rows: Vec<Row>, theme: &Theme) -> Vec<Row> {
        let text = self.filter().to_string();
        if text.is_empty() {
            self.filtered_len = 0;
            self.filtered_addr = None;
            self.filtered_action = RowAction::None;
            return rows;
        }
        let kept = match redbg_engine::Query::parse(&text) {
            Ok(query) => rows
                .into_iter()
                .filter(|row| query.matches(&row.key()))
                .collect::<Vec<_>>(),
            Err(e) => {
                self.filtered_len = 0;
                self.filtered_addr = None;
                self.filtered_action = RowAction::None;
                return Self::empty(theme, &format!("{text}: {}", e.message()));
            }
        };
        self.filtered_len = kept.len();
        self.filtered_addr = kept.get(self.selected()).and_then(|r| r.va);
        self.filtered_action = kept
            .get(self.selected())
            .map_or(RowAction::None, |r| r.action);
        if kept.is_empty() {
            return Self::empty(theme, &format!("nothing matches {text:?}"));
        }
        kept
    }

    fn empty(theme: &Theme, text: &str) -> Vec<Row> {
        vec![Row {
            va: None,
            action: RowAction::None,
            spans: vec![Span::styled(
                format!("  {text}"),
                Style::default().fg(theme.comment_auto),
            )],
        }]
    }

    /// How many entries the long list on show holds.
    fn list_len(tab: Tab, doc: &Document) -> usize {
        match tab {
            Tab::Functions => doc.functions().len(),
            Tab::Strings => doc.strings().len(),
            _ => doc.marks().len(),
        }
    }

    /// What the list would say if nothing is in it.
    const fn list_empty_text(tab: Tab) -> &'static str {
        match tab {
            Tab::Functions => "no functions found",
            Tab::Strings => "no strings found",
            _ => "nothing saved yet — b bookmarks, ; comments",
        }
    }

    /// Where entry `i` of the list on show goes.
    fn list_addr(tab: Tab, doc: &Document, i: usize) -> Option<Va> {
        match tab {
            Tab::Functions => doc.functions().get(i).map(|f| f.va),
            Tab::Strings => doc.strings().records().get(i).map(|r| r.va),
            _ => doc.marks().all().get(i).map(|m| m.va),
        }
    }

    /// One row of the long list on show.
    ///
    /// Built one at a time rather than all at once, because only the rows the body can
    /// show are ever built. [`Self::list_key`] must say the same words this does, or a
    /// filter would test text the row never displays.
    fn list_row(tab: Tab, doc: &Document, theme: &Theme, flex: usize, i: usize) -> Option<Row> {
        match tab {
            // Functions, with the reference counts that make the list scannable.
            Tab::Functions => {
                let f = doc.functions().get(i)?;
                let incoming = doc.xrefs().counts_to(f.va);
                // A rename has to reach every pane, or one list says `sub_100000960` while
                // the one beside it says what the user called it.
                let renamed = doc.marks().name(f.va);
                let name = renamed.unwrap_or(&f.name);
                // Discovered names are dimmer than declared ones, so it is always obvious
                // which are ground truth and which redbg inferred. A name the user typed
                // is as declared as it gets.
                let name_style = if f.is_named || renamed.is_some() {
                    Style::default().fg(theme.symbol)
                } else {
                    Style::default().fg(theme.symbol_heuristic)
                };
                Some(Row {
                    va: Some(f.va),
                    action: RowAction::None,
                    spans: vec![
                        Span::styled(
                            format!(" {:>10} ", format!("{:x}", f.va.raw())),
                            Style::default().fg(theme.addr),
                        ),
                        Span::styled(format!("{:<flex$}", truncate(name, flex)), name_style),
                        Span::styled(
                            format!(
                                "{:>6} {:>4} {:>4}",
                                size_text(f.size),
                                incoming.total(),
                                f.calls_out
                            ),
                            Style::default().fg(theme.comment_auto),
                        ),
                    ],
                })
            }
            Tab::Strings => {
                let table = doc.strings();
                let rec = table.records().get(i)?;
                let text = table.text(rec);
                let refs = doc.xrefs().counts_to(rec.va).total();
                Some(Row {
                    va: Some(rec.va),
                    action: RowAction::None,
                    spans: vec![
                        Span::styled(
                            format!(" {:>10} ", format!("{:x}", rec.va.raw())),
                            Style::default().fg(theme.addr),
                        ),
                        // Length and reference count as real columns: a long string with
                        // forty references is a very different thing from a four-character
                        // one nothing points at, and the list should say so at a glance.
                        Span::styled(
                            format!("{:>5} {refs:>4}  ", text.chars().count()),
                            Style::default().fg(theme.comment_auto),
                        ),
                        Span::styled(
                            truncate(&text.replace(['\n', '\r', '\t'], " "), flex),
                            Style::default().fg(theme.string_text),
                        ),
                    ],
                })
            }
            // Bookmarks and comments together, which is the point of one type for both.
            _ => {
                let m = doc.marks().all().get(i)?;
                let colour = match m.kind {
                    redbg_model::MarkKind::Bookmark => theme.bookmark,
                    redbg_model::MarkKind::Comment => theme.comment_user,
                    redbg_model::MarkKind::Name => theme.symbol,
                    redbg_model::MarkKind::Format => theme.arith,
                    redbg_model::MarkKind::Patch => theme.warn,
                };
                Some(Row {
                    va: Some(m.va),
                    action: RowAction::None,
                    spans: vec![
                        Span::styled(format!(" {} ", m.kind.glyph()), Style::default().fg(colour)),
                        Span::styled(
                            format!("{:>10} ", format!("{:x}", m.va.raw())),
                            Style::default().fg(theme.addr),
                        ),
                        Span::styled(
                            truncate(&m.text.replace(['\n', '\r'], " "), flex),
                            Style::default().fg(colour),
                        ),
                    ],
                })
            }
        }
    }

    /// The text of entry `i`, written into `buf` for the filter to test.
    ///
    /// The same words [`Self::list_row`] renders, and deliberately so — the filter narrows
    /// what is on the screen, not some other rendering of it. It writes into a buffer the
    /// caller reuses because narrowing a Go binary's string table allocating five times per
    /// entry is most of what made typing into the filter box stutter.
    fn list_key(tab: Tab, doc: &Document, flex: usize, i: usize, buf: &mut String) {
        buf.clear();
        match tab {
            Tab::Functions => {
                let Some(f) = doc.functions().get(i) else {
                    return;
                };
                let name = doc.marks().name(f.va).unwrap_or(&f.name);
                let _ = write!(
                    buf,
                    " {:>10} {:<flex$}{:>6} {:>4} {:>4}",
                    format!("{:x}", f.va.raw()),
                    truncate(name, flex),
                    size_text(f.size),
                    doc.xrefs().counts_to(f.va).total(),
                    f.calls_out
                );
            }
            Tab::Strings => {
                let table = doc.strings();
                let Some(rec) = table.records().get(i) else {
                    return;
                };
                let text = table.text(rec);
                let _ = write!(
                    buf,
                    " {:>10} {:>5} {:>4}  {}",
                    format!("{:x}", rec.va.raw()),
                    text.chars().count(),
                    doc.xrefs().counts_to(rec.va).total(),
                    truncate(&text.replace(['\n', '\r', '\t'], " "), flex)
                );
            }
            _ => {
                let Some(m) = doc.marks().all().get(i) else {
                    return;
                };
                let _ = write!(
                    buf,
                    " {} {:>10} {}",
                    m.kind.glyph(),
                    format!("{:x}", m.va.raw()),
                    truncate(&m.text.replace(['\n', '\r'], " "), flex)
                );
            }
        }
    }

    /// The rows of a long list that the body can actually show, and where they start.
    ///
    /// This is the whole reason the Strings tab scrolls: everything above builds indices,
    /// and only the last step turns `height` of them into rendered rows.
    fn list_window(
        &mut self,
        doc: &Document,
        theme: &Theme,
        flex: usize,
        height: usize,
    ) -> (Vec<Row>, usize) {
        let tab = self.tab();
        let total = Self::list_len(tab, doc);
        self.refresh_narrowing(doc, tab, flex, total);

        let filtered = !self.filter().is_empty();
        let (len, error) = match self.narrowed.as_ref() {
            Some(n) => (n.kept.len(), n.error.clone()),
            None => (total, None),
        };

        self.filtered_len = if filtered { len } else { 0 };
        self.filtered_action = RowAction::None;
        self.filtered_addr = self
            .narrowed
            .as_ref()
            .and_then(|n| n.kept.get(self.selected()).copied())
            .and_then(|i| Self::list_addr(tab, doc, i as usize));

        if let Some(message) = error {
            return (Self::empty(theme, &message), 0);
        }
        if len == 0 {
            let text = if filtered {
                format!("nothing matches {:?}", self.filter())
            } else {
                Self::list_empty_text(tab).to_string()
            };
            return (Self::empty(theme, &text), 0);
        }

        // Keep the selection centred the way the whole-list path did, then take the screen
        // around it.
        let anchor = self.selected().min(len - 1);
        let start = anchor
            .saturating_sub(height / 2)
            .min(len.saturating_sub(height.min(len)));
        let rows = (start..len.min(start.saturating_add(height)))
            .filter_map(|row| {
                let entry = match self.narrowed.as_ref() {
                    Some(n) => *n.kept.get(row)? as usize,
                    None => row,
                };
                Self::list_row(tab, doc, theme, flex, entry)
            })
            .collect();
        (rows, start)
    }

    /// Re-narrow the list, but only when something it was derived from has moved.
    fn refresh_narrowing(&mut self, doc: &Document, tab: Tab, flex: usize, total: usize) {
        let text = self.filter();
        if text.is_empty() {
            self.narrowed = None;
            return;
        }
        // Renames reach the Functions and Marks lists, so the marks revision belongs in the
        // stamp alongside the length — otherwise a rename would leave a stale narrowing.
        // The column width is in it too, since it decides where a long row is truncated and
        // so what there is left to match.
        let stamp = (total, flex, doc.marks().revision());
        if self
            .narrowed
            .as_ref()
            .is_some_and(|n| n.tab == self.tab && n.text == text && n.stamp == stamp)
        {
            return;
        }

        let text = text.to_string();
        let (kept, error) = match redbg_engine::Query::parse(&text) {
            Ok(query) => {
                let mut buf = String::new();
                let mut kept = Vec::new();
                for i in 0..total {
                    Self::list_key(tab, doc, flex, i, &mut buf);
                    if query.matches(&buf) {
                        kept.push(u32::try_from(i).unwrap_or(u32::MAX));
                    }
                }
                (kept, None)
            }
            Err(e) => (Vec::new(), Some(format!("{text}: {}", e.message()))),
        };
        self.narrowed = Some(Narrowed {
            tab: self.tab,
            text,
            stamp,
            kept,
            error,
        });
    }

    /// Decompiled C for the function under the cursor.
    fn pseudocode_rows(&mut self, doc: &Document, cursor: Va, view: &PanelView<'_>) -> Vec<Row> {
        use redbg_engine::DecompState;
        let (theme, decomp, focused) = (view.theme, view.decomp, view.focused);
        let xref_focus = view.xref_focus;
        self.pseudo_len = 0;
        self.pseudo_selection = None;
        self.pseudo_fn = None;
        self.pseudo_xrefs = 0;
        // A run reports function by function, so "still running" and "nothing to show" are
        // different things: the function being read is usually ready long before the rest of
        // the binary, and waiting for the last one to finish before drawing the first is the
        // whole ninety seconds.
        let (provider, status, progress) = match decomp.state() {
            DecompState::Idle => {
                return Self::empty(theme, "press p to decompile with the configured tool");
            }
            DecompState::Failed {
                provider,
                message,
                hint,
            } => {
                return Self::failure_rows(
                    theme,
                    &format!("{provider}: {message}"),
                    hint.as_deref(),
                );
            }
            // Say how far it has got. Waiting is fine; waiting blind is not.
            DecompState::Running {
                provider,
                done,
                total,
                ..
            } => (provider, String::new(), Some((done, total))),
            DecompState::Ready {
                provider,
                functions,
            } => (provider, format!("{functions} functions"), None),
        };
        let Some(result) = decomp.covering(cursor.raw()) else {
            // Nothing for this function yet. While a run is going that is a matter of
            // waiting, and the bar says so on its own — a sentence would only be read once
            // and be in the way every frame after.
            if let Some(progress) = progress {
                return vec![Row {
                    va: None,
                    action: RowAction::None,
                    spans: heading("", provider, self.width, Some(progress), theme),
                }];
            }
            let missing = doc.function_at(cursor).map_or_else(
                || "the cursor is not inside a function".to_string(),
                |f| format!("{} was not decompiled", f.name),
            );
            return Self::empty(theme, &format!("{provider}: {status} · {missing}"));
        };
        // Rewrite the decompiler's generated names into redbg's, including any
        // rename the user has made, so the two panes agree and a name read in one
        // can be searched for in the other.
        let code =
            redbg_engine::rewrite_names(&result.code, &|addr| doc.label_at(redbg_model::Va(addr)));
        // `selected` counts lines of C, with row 0 the heading, so it stays a
        // 1-based line number even once reference rows are interleaved.
        self.pseudo_len = code.lines().count().saturating_add(1);

        // The references belong to the function, and to redbg's address for it
        // rather than the decompiler's, so both panes are talking about the same
        // entry and index the same list.
        let fn_va = doc
            .function_at(redbg_model::Va(result.va))
            .map_or(redbg_model::Va(result.va), |f| f.va);
        let refs = doc.references(fn_va, crate::listing::MAX_XREF_LINES);
        self.pseudo_fn = Some(fn_va);
        self.pseudo_xrefs = refs.len();

        // Whichever pane has focus leads and the other follows. Without that rule
        // the two would chase each other: the listing would move the highlight,
        // which would move the listing.
        let moved = self.pseudo_synced_at != Some(cursor);
        self.pseudo_synced_at = Some(cursor);
        if !focused || moved {
            // Including which *reference* the listing is on, so walking references
            // in one pane walks them in the other.
            self.pseudo_xref = xref_focus.filter(|(va, _)| *va == fn_va).map(|(_, i)| i);
            if self.pseudo_xref.is_none()
                && let Some(line) = result.line_for(cursor.raw())
            {
                self.set_selected(usize::try_from(line).unwrap_or(1));
            }
        }
        if self.pseudo_xref.is_some_and(|i| i >= refs.len()) {
            self.pseudo_xref = None;
        }
        if self.selected() == 0 && self.pseudo_len > 1 {
            self.set_selected(1); // the heading is not a line of code
        }
        self.pseudo_selection = match self.pseudo_xref {
            Some(i) => refs.get(i).map(|r| r.addr.raw()),
            None => u32::try_from(self.selected())
                .ok()
                .and_then(|line| result.addrs_for(line).first().copied()),
        };

        let title = doc
            .name_at(redbg_model::Va(result.va))
            .unwrap_or(&result.name);
        let mut rows = vec![Row {
            va: None,
            action: RowAction::None,
            spans: heading(title, provider, self.width, progress, theme),
        }];

        self.code_rows(doc, &code, &refs, result, theme, &mut rows);
        rows
    }

    /// What went wrong, and the hint that goes with it when there is one.
    fn failure_rows(theme: &Theme, message: &str, hint: Option<&str>) -> Vec<Row> {
        let mut rows = vec![Row {
            va: None,
            action: RowAction::None,
            spans: vec![Span::styled(
                format!("  {message}"),
                Style::default().fg(theme.error),
            )],
        }];
        if let Some(hint) = hint {
            rows.push(Row {
                va: None,
                action: RowAction::None,
                spans: vec![Span::styled(
                    format!("  {hint}"),
                    Style::default().fg(theme.comment_auto),
                )],
            });
        }
        rows
    }

    /// The lines of C, with the function's cross-references hung above the signature.
    ///
    /// They go to the right and upwards, the way the listing hangs them above a function
    /// header — all but the last on lines of their own, the last trailing the signature
    /// itself. That last one is what the right arrow lands on, in both panes.
    fn code_rows(
        &mut self,
        doc: &Document,
        code: &str,
        refs: &[redbg_engine::Reference],
        result: &redbg_engine::Decompilation,
        theme: &Theme,
        rows: &mut Vec<Row>,
    ) {
        // References hang above the signature and to the right, the way the
        // listing hangs them above a function header — all but the last on lines
        // of their own, the last trailing the signature itself. That last one is
        // what the right arrow lands on, in both panes.
        let signature = code.lines().position(|l| !l.trim().is_empty()).unwrap_or(0);
        self.highlight_row = None;
        // A block comment opened on one line is still open on the next, so the state has
        // to walk down the function with the lines.
        let mut in_block = false;
        for (i, line) in code.lines().enumerate() {
            if i == signature {
                for (k, r) in refs.iter().enumerate().take(refs.len().saturating_sub(1)) {
                    let selected = self.pseudo_xref == Some(k);
                    if selected {
                        self.highlight_row = Some(rows.len());
                    }
                    rows.push(Row {
                        va: Some(r.addr),
                        action: RowAction::None,
                        spans: vec![self.xref_span(doc, r, theme, 0, selected)],
                    });
                }
            }
            let mut spans = vec![Span::raw("  ")];
            spans.extend(crate::syntax::highlight(line, theme, &mut in_block));
            if i == signature
                && let Some(r) = refs.last()
            {
                // The last reference trails the signature rather than taking a line of its
                // own, so it is marked by weight and colour alone — a row background here
                // would light the signature with it. Same as the listing.
                let selected = self.pseudo_xref == Some(refs.len().saturating_sub(1));
                let used: usize = spans.iter().map(|s| s.content.chars().count()).sum();
                spans.push(self.xref_span(doc, r, theme, used, selected));
            }
            if self.pseudo_xref.is_none() && self.selected() == i + 1 {
                self.highlight_row = Some(rows.len());
            }
            rows.push(Row {
                // A line of C carries the address it was built from, so a filtered
                // list still knows where each surviving row goes.
                va: u32::try_from(i + 1)
                    .ok()
                    .and_then(|n| result.addrs_for(n).first().copied())
                    .map(redbg_model::Va),
                action: RowAction::None,
                spans,
            });
        }
    }

    /// One cross-reference, right-aligned in the pane past `used` columns already spoken
    /// for.
    ///
    /// The text and the colours come from the listing, so one reference reads the same in
    /// both panes; only the width it is aligned against differs.
    fn xref_span(
        &self,
        doc: &Document,
        r: &redbg_engine::Reference,
        theme: &Theme,
        used: usize,
        selected: bool,
    ) -> Span<'static> {
        let body = format!("XREF: {} ", crate::listing::Listing::xref_text(r, doc));
        let pad = usize::from(self.width)
            .saturating_sub(used)
            .saturating_sub(body.chars().count());
        Span::styled(
            format!("{}{body}", " ".repeat(pad)),
            crate::listing::Listing::xref_style(selected, r.direction, theme),
        )
    }

    /// What the binary calls out to and what it offers: imports and exports.
    ///
    /// These are the system surface — every libc call, every framework entry point — and
    /// they are often the fastest read on what a program actually does. They are not in the
    /// Functions list because they are not functions in this binary: an import is a promise
    /// that something else provides one.
    /// Sections and imports together: what the binary is made of, and what it reaches out
    /// to. Each half keeps its own column headings, since they are answering different
    /// questions and forcing them into one row shape would serve neither.
    fn image_rows(&mut self, doc: &Document, theme: &Theme) -> Vec<Row> {
        // address(12) + kind(8) + size(6) + refs(5) + a separator
        let import_flex = usize::from(self.width).saturating_sub(32).max(8);
        // address(12) + size(9) + perm(3) + separators
        let section_flex = usize::from(self.width).saturating_sub(26).max(8);
        // the same, plus the file offset the segment is read from
        let segment_flex = usize::from(self.width).saturating_sub(37).max(8);

        let mut rows = vec![self.image_tab_strip(theme)];
        match self.image_tab {
            ImageTab::Sections => {
                rows.extend(Self::group(
                    theme,
                    "sections",
                    &format!("   address  {:<section_flex$} size  perm", "name"),
                ));
                rows.extend(Self::section_rows(doc, theme, section_flex));
            }
            ImageTab::Segments => {
                rows.extend(Self::group(
                    theme,
                    "segments",
                    &format!(
                        "   address  {:<segment_flex$}     file      size  perm",
                        "name"
                    ),
                ));
                rows.extend(Self::segment_rows(doc, theme, segment_flex));
            }
            ImageTab::Imports | ImageTab::Exports => {
                let imports = self.image_tab == ImageTab::Imports;
                rows.extend(Self::group(
                    theme,
                    if imports { "imports" } else { "exports" },
                    &format!("   address  {:<import_flex$}  size  refs", "name"),
                ));
                rows.extend(Self::linked_rows(doc, theme, import_flex, imports));
            }
            ImageTab::Signature => rows.extend(self.signature_rows(doc, theme)),
        }
        self.image_addrs = rows.iter().map(|r| r.va).collect();
        self.image_actions = rows.iter().map(|r| r.action).collect();
        rows
    }

    /// Every header the format declares, collapsed to one line each until it is opened.
    ///
    /// One list rather than a tab apiece: "what does this file say about itself" is a
    /// single question, and the answer is a dozen summaries that fit on one screen — the
    /// four hundred fields behind them do not, which is what the `+` is for.
    fn signature_rows(&self, doc: &Document, theme: &Theme) -> Vec<Row> {
        let groups = doc.headers();
        if groups.is_empty() {
            return Self::empty(theme, "this binary declares no headers");
        }
        // Name and value share the pane down the middle, wide enough for `dll
        // characteristics` where there is room and never so wide the value vanishes.
        let label = (usize::from(self.width) / 2).clamp(10, 26);
        let value_width = usize::from(self.width).saturating_sub(label + 6).max(8);

        let mut rows = Vec::new();
        for (i, group) in groups.iter().enumerate() {
            let open = self.expanded.contains(&i);
            let mut spans = vec![
                Span::styled(
                    if open { " - " } else { " + " },
                    Style::default().fg(theme.chrome),
                ),
                Span::styled(
                    format!("{:<label$}", truncate(&group.name, label)),
                    Style::default()
                        .fg(theme.chrome_focus)
                        .add_modifier(Modifier::BOLD),
                ),
            ];
            if !group.summary.is_empty() {
                spans.push(Span::styled(
                    format!("  {}", truncate(&group.summary, value_width)),
                    Style::default().fg(theme.comment_auto),
                ));
            }
            rows.push(Row {
                // `Enter` goes to the header itself where it is mapped — the DOS header is
                // at the image base, and a signature found mid-file is a place in the
                // listing. `←`/`→` are what open and close it.
                va: group.va,
                action: RowAction::Group(i),
                spans,
            });
            if !open {
                continue;
            }
            for field in &group.fields {
                rows.push(Row {
                    va: field.va,
                    action: RowAction::None,
                    spans: vec![
                        Span::styled(
                            format!("     {:<label$}", truncate(&field.name, label)),
                            Style::default().fg(theme.symbol),
                        ),
                        Span::styled(
                            format!("  {}", truncate(&field.value, value_width)),
                            Style::default().fg(if field.va.is_some() {
                                theme.addr
                            } else {
                                theme.comment_auto
                            }),
                        ),
                    ],
                });
            }
        }
        rows
    }

    /// The `Sections · Segments · Imports · Exports · Signature` strip at the top of the
    /// Image tab, abbreviated when the panel is too narrow to spell it out.
    fn image_tab_strip(&self, theme: &Theme) -> Row {
        let full: usize = ImageTab::ALL.iter().map(|t| t.title().len() + 3).sum();
        let long = full <= usize::from(self.width);
        let mut spans = vec![Span::raw(" ")];
        for (i, tab) in ImageTab::ALL.iter().enumerate() {
            if i > 0 {
                spans.push(Span::styled(" · ", Style::default().fg(theme.chrome)));
            }
            let style = if *tab == self.image_tab {
                Style::default()
                    .fg(theme.chrome_focus)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.chrome)
            };
            spans.push(Span::styled(
                if long { tab.title() } else { tab.short_title() },
                style,
            ));
        }
        Row {
            va: None,
            action: RowAction::SubTabs,
            spans,
        }
    }

    /// A group label and its column headings, for a tab that holds more than one list.
    fn group(theme: &Theme, label: &str, columns: &str) -> Vec<Row> {
        vec![
            Row {
                va: None,
                action: RowAction::None,
                spans: vec![Span::styled(
                    format!(" {label}"),
                    Style::default()
                        .fg(theme.chrome_focus)
                        .add_modifier(Modifier::BOLD),
                )],
            },
            Row {
                va: None,
                action: RowAction::None,
                spans: vec![Span::styled(
                    columns.to_string(),
                    Style::default()
                        .fg(theme.chrome)
                        .add_modifier(Modifier::UNDERLINED),
                )],
            },
        ]
    }

    /// The imports or the exports, as one list. They share every column, so they share the
    /// renderer and differ only in which half of `linked_symbols` they keep.
    fn linked_rows(doc: &Document, theme: &Theme, flex: usize, imports: bool) -> Vec<Row> {
        let symbols: Vec<_> = doc
            .linked_symbols()
            .filter(|s| s.is_import == imports)
            .collect();
        if symbols.is_empty() {
            return Self::empty(
                theme,
                if imports {
                    "this binary imports nothing"
                } else {
                    "this binary exports nothing"
                },
            );
        }
        symbols
            .iter()
            .map(|s| {
                let colour = if s.is_import {
                    theme.symbol_heuristic
                } else {
                    theme.symbol
                };
                let renamed = doc.marks().name(s.va);
                let name = renamed.unwrap_or_else(|| s.display_name());
                let colour = if renamed.is_some() {
                    theme.symbol
                } else {
                    colour
                };
                // An import bound to its stub has a real address; one the indirect symbol
                // table did not name has none, and a bare zero would read as an address.
                let bound = s.va.raw() != 0;
                let address = if bound {
                    format!("{:x}", s.va.raw())
                } else {
                    String::new()
                };
                let refs = if bound {
                    doc.xrefs().counts_to(s.va).total().to_string()
                } else {
                    "-".to_string()
                };
                Row {
                    va: bound.then_some(s.va),
                    action: RowAction::None,
                    spans: vec![
                        Span::styled(format!(" {address:>10} "), Style::default().fg(theme.addr)),
                        Span::styled(
                            format!("{:<flex$}", truncate(name, flex)),
                            Style::default().fg(colour),
                        ),
                        Span::styled(
                            format!("{:>6} {refs:>5}", size_text(s.size)),
                            Style::default().fg(theme.comment_auto),
                        ),
                    ],
                }
            })
            .collect()
    }

    fn section_rows(doc: &Document, theme: &Theme, flex: usize) -> Vec<Row> {
        doc.sections()
            .iter()
            .map(|s| Row {
                va: Some(s.va),
                action: RowAction::None,
                spans: vec![
                    Span::styled(
                        format!(" {:>10} ", format!("{:x}", s.va.raw())),
                        Style::default().fg(theme.addr),
                    ),
                    Span::styled(
                        // Only an explicit rename, not `name_at`: a symbol that happens to
                        // sit on a section's first byte is not the section's name.
                        format!(
                            "{:<flex$}",
                            truncate(doc.marks().name(s.va).unwrap_or(&s.name), flex)
                        ),
                        Style::default().fg(theme.symbol),
                    ),
                    Span::styled(
                        format!("{:>9}  {}", s.size, s.perms.as_str()),
                        Style::default().fg(theme.comment_auto),
                    ),
                ],
            })
            .collect()
    }

    /// What the loader maps, file offset included — the translation the sections list
    /// cannot make, and the only view in which the file headers appear at all.
    fn segment_rows(doc: &Document, theme: &Theme, flex: usize) -> Vec<Row> {
        let segments = doc.segments();
        if segments.is_empty() {
            return Self::empty(theme, "this binary declares no segments");
        }
        segments
            .iter()
            .map(|s| Row {
                va: Some(s.va),
                action: RowAction::None,
                spans: vec![
                    Span::styled(
                        format!(" {:>10} ", format!("{:x}", s.va.raw())),
                        Style::default().fg(theme.addr),
                    ),
                    Span::styled(
                        format!(
                            "{:<flex$}",
                            truncate(doc.marks().name(s.va).unwrap_or(&s.name), flex)
                        ),
                        Style::default().fg(theme.symbol),
                    ),
                    Span::styled(
                        format!(
                            "{:>9} {:>9}  {}",
                            format!("{:x}", s.file_off.raw()),
                            s.size,
                            s.perms.as_str()
                        ),
                        Style::default().fg(theme.comment_auto),
                    ),
                ],
            })
            .collect()
    }

    /// A hex view following the listing cursor.
    /// How many rows the hex view can scroll through from the cursor.
    const BYTE_ROWS: usize = 4096;

    fn byte_rows(
        &mut self,
        doc: &Document,
        cursor: Va,
        theme: &Theme,
        window: usize,
    ) -> (Vec<Row>, usize) {
        // As many bytes as the pane can hold, so a wide panel shows a wide dump.
        let per_row = Tab::byte_columns(self.width);
        self.byte_addr = None;
        self.byte_len = 0;
        // Every row from the cursor to the end of what is readable, so the selection moves
        // through rows the way it does in every other tab and the window follows it. The
        // view used to scroll by moving its own start address, which left it as the one
        // tab with no highlighted row.
        let readable = usize::try_from(doc.image().readable_from(cursor)).unwrap_or(usize::MAX);
        let want = readable.min(Self::BYTE_ROWS * per_row);
        let start = cursor;
        let Ok(bytes) = doc.image().read_slice(start, want) else {
            return (Self::empty(theme, "unreadable at the cursor"), 0);
        };
        self.byte_len = bytes.len().div_ceil(per_row);
        self.byte_addr =
            Some(start.offset(u64::try_from(self.selected().saturating_mul(per_row)).unwrap_or(0)));

        // Only the rows the body can show are formatted. The view offers four thousand of
        // them so the selection can travel, and formatting all four thousand to display
        // forty cost more per frame than everything else in the pane put together.
        let first = self.selected().min(self.byte_len.saturating_sub(1));
        let from = first
            .saturating_sub(window / 2)
            .min(self.byte_len.saturating_sub(window.min(self.byte_len)));
        let rows = bytes
            .chunks(per_row)
            .enumerate()
            .skip(from)
            .take(window)
            .map(|(row, chunk)| {
                let va = start.offset(u64::try_from(row * per_row).unwrap_or(0));
                let mut hex = String::with_capacity(per_row * 3);
                let mut ascii = String::with_capacity(per_row);
                for (i, b) in chunk.iter().enumerate() {
                    if i > 0 {
                        hex.push(' ');
                    }
                    let _ = write!(hex, "{b:02x}");
                    ascii.push(if b.is_ascii_graphic() {
                        *b as char
                    } else {
                        '.'
                    });
                }
                Row {
                    va: Some(va),
                    action: RowAction::None,
                    spans: vec![
                        Span::styled(
                            format!(" {:>10} ", format!("{:x}", va.raw())),
                            Style::default().fg(theme.addr),
                        ),
                        Span::styled(
                            format!("{hex:<w$} ", w = per_row * 3),
                            Style::default().fg(theme.bytes),
                        ),
                        Span::styled(ascii, Style::default().fg(theme.operand)),
                    ],
                }
            })
            .collect();
        (rows, from)
    }
}

/// The pseudocode pane's heading: what is on show, and how far the run has got.
///
/// The bar sits at the far right of the same line. A sentence there would be read once and
/// then be in the way on every frame after; a bar is glanceable and says the same thing.
fn heading(
    title: &str,
    provider: &str,
    width: u16,
    progress: Option<(usize, Option<usize>)>,
    theme: &Theme,
) -> Vec<Span<'static>> {
    let style = Style::default()
        .fg(theme.symbol)
        .add_modifier(Modifier::BOLD);
    let Some((done, total)) = progress else {
        return vec![Span::styled(format!("  {title} · {provider}"), style)];
    };
    // The bar keeps its place at the right edge whatever the title is, so the text gives
    // way rather than pushing it off the end.
    let room = usize::from(width).saturating_sub(WORKING_BAR + 1).max(8);
    let text = truncate(&format!("  {title} · {provider}"), room);
    let pad = usize::from(width)
        .saturating_sub(text.chars().count())
        .saturating_sub(WORKING_BAR);
    vec![
        Span::styled(text, style),
        Span::raw(" ".repeat(pad)),
        working_bar(done, total, theme),
    ]
}

/// Columns the progress bar occupies.
const WORKING_BAR: usize = 12;

/// How far a run has got, as a bar.
///
/// Drawn with horizontal rules rather than block shading: a bar made of `\u{2593}` is as tall as the
/// text beside it and reads as a wall, where this reads as a rule.
///
/// The denominator comes from the decompiler itself, which counted the functions before it
/// started. Until it has said so the bar is empty rather than guessed at — redbg's own
/// function count is a different number arrived at differently, and a bar that invents a
/// denominator is worse than one that admits it cannot fill yet.
fn working_bar(done: usize, total: Option<usize>, theme: &Theme) -> Span<'static> {
    let filled = match total {
        Some(total) if total > 0 => (done * WORKING_BAR).div_ceil(total).min(WORKING_BAR),
        _ => 0,
    };
    let mut bar = String::with_capacity(WORKING_BAR);
    for i in 0..WORKING_BAR {
        bar.push(if i < filled { '\u{2501}' } else { '\u{2500}' });
    }
    Span::styled(bar, Style::default().fg(theme.addr))
}

/// A byte count for a column, or a dash when analysis could not establish one. An empty
/// cell would read as zero bytes, which is a different claim from "not known".
fn size_text(size: Option<u64>) -> String {
    size.map_or_else(|| "-".to_string(), |n| n.to_string())
}

pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!(
            "{}…",
            s.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    }
}

impl Default for Panel {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod image_tabs {
    use super::ImageTab;

    #[test]
    fn the_sub_tabs_cycle_both_ways() {
        assert_eq!(ImageTab::Sections.step(1), ImageTab::Segments);
        assert_eq!(ImageTab::Segments.step(1), ImageTab::Imports);
        assert_eq!(ImageTab::Exports.step(1), ImageTab::Signature);
        // And wrap at both ends, so neither arrow ever dead-ends.
        assert_eq!(ImageTab::Signature.step(1), ImageTab::Sections);
        assert_eq!(ImageTab::Sections.step(-1), ImageTab::Signature);
    }

    #[test]
    fn sections_is_where_the_image_tab_opens() {
        assert_eq!(ImageTab::default(), ImageTab::Sections);
        assert_eq!(ImageTab::ALL.len(), 5);
    }

    #[test]
    fn switching_sub_tabs_restarts_the_selection() {
        // Row three of the sections list means nothing in the imports list.
        let mut panel = super::Panel::new();
        panel.show(super::Tab::Image);
        panel.set_selected(5);
        assert_eq!(panel.selected(), 5);
        panel.step_image_tab(1);
        assert_eq!(panel.image_tab(), ImageTab::Segments);
        assert_eq!(panel.selected(), 0);
    }
}

#[cfg(test)]
mod image_preview {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{ImageTab, Panel, PanelView, Tab};
    use crate::theme::Theme;
    use ratatui::{Terminal, backend::TestBackend};

    fn open(fixture: &str) -> redbg_engine::Document {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(fixture);
        redbg_engine::Document::open(
            &path,
            &redbg_engine::LoadOptions {
                arch: None,
                raw: None,
            },
        )
        .unwrap()
    }

    fn on_tab(tab: ImageTab) -> Panel {
        let mut panel = Panel::new();
        panel.show(Tab::Image);
        while panel.image_tab() != tab {
            panel.step_image_tab(1);
        }
        panel
    }

    fn render_of(fixture: &str, tab: ImageTab) -> String {
        let doc = open(fixture);
        let mut panel = on_tab(tab);
        draw(&mut panel, &doc)
    }

    /// One frame, as the characters that reached the screen.
    fn draw(panel: &mut Panel, doc: &redbg_engine::Document) -> String {
        let theme = Theme::dark();
        let decomp = redbg_engine::Decompilations::default();
        let backend = TestBackend::new(64, 12);
        let mut term = Terminal::new(backend).unwrap();
        term.draw(|f| {
            let area = f.area();
            panel.render(
                f,
                area,
                doc,
                doc.start_address().unwrap_or(redbg_model::Va::ZERO),
                &PanelView {
                    theme: &theme,
                    marquee: 0,
                    focused: true,
                    filter_editing: false,
                    xref_focus: None,
                    decomp: &decomp,
                },
            );
        })
        .unwrap();
        let buf = term.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf.cell((x, y)).map_or(" ", ratatui::buffer::Cell::symbol))
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn render(tab: ImageTab) -> String {
        render_of("macho-x86_64", tab)
    }

    #[test]
    fn each_sub_tab_shows_its_own_list_and_marks_itself_active() {
        for tab in ImageTab::ALL {
            let screen = render(tab);
            // The strip is always there, naming every sub-tab.
            for name in ImageTab::ALL.map(ImageTab::title) {
                assert!(screen.contains(name), "{name} missing from:\n{screen}");
            }
            // And the body is the chosen list, not the others.
            let body = screen.to_lowercase();
            match tab {
                ImageTab::Sections => assert!(body.contains("perm"), "sections columns:\n{screen}"),
                ImageTab::Imports => {
                    assert!(body.contains("imports"), "imports heading:\n{screen}");
                }
                ImageTab::Exports => {
                    assert!(body.contains("exports"), "exports heading:\n{screen}");
                }
                // The file offset column is what the sections list cannot show.
                ImageTab::Segments => assert!(body.contains("file"), "segments columns:\n{screen}"),
                // Every group starts closed, so every row of the body is a `+`.
                ImageTab::Signature => assert!(screen.contains(" + "), "closed groups:\n{screen}"),
            }
        }
    }

    #[test]
    fn signature_groups_start_closed() {
        let screen = render(ImageTab::Signature);
        assert!(
            screen.contains("mach header"),
            "the group is listed:\n{screen}"
        );
        assert!(
            !screen.contains("cpusubtype"),
            "but its fields stay closed:\n{screen}"
        );
    }

    #[test]
    fn arrows_belong_to_the_row_the_cursor_is_on() {
        let doc = open("macho-x86_64");
        let mut panel = on_tab(ImageTab::Signature);
        draw(&mut panel, &doc);

        // Row zero is the strip itself, so the arrows move between the lists there.
        panel.arrow(1);
        assert_eq!(panel.image_tab(), ImageTab::Sections);
        panel.arrow(-1);
        assert_eq!(panel.image_tab(), ImageTab::Signature);

        // Inside the list they open and close the group under the cursor, and the list
        // stays put while they do it.
        draw(&mut panel, &doc);
        panel.set_selected(1);
        panel.arrow(1);
        let screen = draw(&mut panel, &doc);
        assert_eq!(panel.image_tab(), ImageTab::Signature, "still on Signature");
        assert!(screen.contains("cpusubtype"), "opened:\n{screen}");

        panel.arrow(-1);
        let screen = draw(&mut panel, &doc);
        assert!(!screen.contains("cpusubtype"), "closed again:\n{screen}");
    }

    #[test]
    fn a_row_with_nothing_to_open_ignores_the_arrows() {
        let doc = open("macho-x86_64");
        let mut panel = on_tab(ImageTab::Sections);
        draw(&mut panel, &doc);
        // The column heading under the strip: neither a sub-tab nor a group.
        panel.set_selected(2);
        panel.arrow(1);
        assert_eq!(
            panel.image_tab(),
            ImageTab::Sections,
            "the list must not change under a cursor that is inside it"
        );
    }

    #[test]
    #[ignore = "prints the Image sub-tabs: cargo test -p redbg-tui image_sub_tab_preview -- --ignored --nocapture"]
    fn image_sub_tab_preview() {
        for fixture in ["macho-x86_64", "pe-x86_64.exe"] {
            for tab in ImageTab::ALL {
                println!(
                    "--- {fixture} · {} ---\n{}\n",
                    tab.title(),
                    render_of(fixture, tab)
                );
            }
        }
    }
}

#[cfg(test)]
mod working_bar_tests {
    use super::{WORKING_BAR, heading, working_bar};
    use crate::theme::Theme;

    fn text(spans: &[ratatui::text::Span<'static>]) -> String {
        spans.iter().map(|s| s.content.as_ref()).collect()
    }

    fn bar(done: usize, total: Option<usize>) -> String {
        working_bar(done, total, &Theme::dark()).content.to_string()
    }

    /// A real fraction of the run, from the count the decompiler itself reported.
    #[test]
    fn the_bar_fills_in_proportion_to_what_is_done() {
        assert_eq!(bar(0, Some(100)).matches('\u{2501}').count(), 0);
        assert_eq!(
            bar(50, Some(100)).matches('\u{2501}').count(),
            WORKING_BAR / 2
        );
        assert_eq!(bar(100, Some(100)).matches('\u{2501}').count(), WORKING_BAR);
        assert_eq!(
            bar(140, Some(100)).matches('\u{2501}').count(),
            WORKING_BAR,
            "a run that overshoots its own count still stops at full"
        );
        // Before the run has said how many there are, an empty bar rather than a guess.
        assert_eq!(bar(7, None).matches('\u{2501}').count(), 0);
        assert_eq!(bar(7, Some(0)).matches('\u{2501}').count(), 0);
        for (d, t) in [(0, Some(9)), (3, None), (9, Some(9))] {
            assert_eq!(bar(d, t).chars().count(), WORKING_BAR, "{d}/{t:?}");
        }
    }

    /// While a run is going the heading carries the bar at the far right of the pane, and
    /// nothing else changes about it.
    #[test]
    fn a_running_heading_ends_with_the_bar_at_the_right_edge() {
        let theme = Theme::dark();
        let idle = text(&heading("main", "ida", 48, None, &theme));
        assert_eq!(
            idle, "  main · ida",
            "nothing extra when nothing is running"
        );

        let busy = text(&heading("main", "ida", 48, Some((25, Some(100))), &theme));
        assert_eq!(busy.chars().count(), 48, "fills the pane exactly: {busy:?}");
        assert!(busy.starts_with("  main · ida"), "{busy:?}");
        assert_eq!(
            busy.chars().skip(48 - WORKING_BAR).collect::<String>(),
            bar(25, Some(100)),
            "the bar is the last thing on the line"
        );
    }

    /// A long name gives way to the bar rather than pushing it off the pane.
    #[test]
    fn a_long_name_is_truncated_so_the_bar_still_fits() {
        let theme = Theme::dark();
        let long = "a_very_long_function_name_that_will_not_fit_in_the_pane";
        let busy = text(&heading(long, "ida", 40, Some((1, Some(4))), &theme));
        assert_eq!(busy.chars().count(), 40, "{busy:?}");
        assert!(busy.ends_with(&bar(1, Some(4))), "{busy:?}");
        assert!(busy.contains('\u{2026}'), "says it was cut: {busy:?}");
    }
}

/// The long lists build only the rows on screen. These are the properties that has to keep.
#[cfg(test)]
mod windowed_lists {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{Panel, PanelView, Tab};
    use crate::theme::Theme;
    use ratatui::{Terminal, backend::TestBackend};

    const ROWS: u16 = 12;

    fn open(fixture: &str) -> Option<redbg_engine::Document> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(fixture);
        if !path.exists() {
            return None;
        }
        redbg_engine::isolate_for_tests();
        redbg_engine::Document::open_ephemeral(path, &redbg_engine::LoadOptions::default()).ok()
    }

    fn draw(panel: &mut Panel, doc: &redbg_engine::Document) -> String {
        let theme = Theme::dark();
        let decomp = redbg_engine::Decompilations::default();
        let mut term = Terminal::new(TestBackend::new(80, ROWS)).unwrap();
        term.draw(|f| {
            let area = f.area();
            panel.render(
                f,
                area,
                doc,
                doc.start_address().unwrap_or(redbg_model::Va::ZERO),
                &PanelView {
                    theme: &theme,
                    marquee: 0,
                    focused: true,
                    filter_editing: false,
                    xref_focus: None,
                    decomp: &decomp,
                },
            );
        })
        .unwrap();
        let buf = term.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf.cell((x, y)).map_or(" ", ratatui::buffer::Cell::symbol))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The selection has to be on screen wherever it is in the list — which is the whole
    /// job of the window, and the thing a naive `take(height)` gets wrong.
    #[test]
    fn the_selected_row_is_visible_wherever_it_is_in_the_list() {
        let Some(doc) = open("macho-x86_64") else {
            return;
        };
        let last = doc.strings().len().saturating_sub(1);
        if last == 0 {
            return;
        }
        for at in [0, 1, last / 2, last] {
            let mut panel = Panel::new();
            panel.show(Tab::Strings);
            panel.set_selected(at);
            let screen = draw(&mut panel, &doc);
            let want = doc
                .strings()
                .records()
                .get(at)
                .map(|r| format!("{:x}", r.va.raw()))
                .unwrap();
            assert!(
                screen.contains(&want),
                "string {at} of {last} at {want} is not on screen:\n{screen}"
            );
            assert_eq!(
                panel.selected_address(&doc, redbg_model::Va::ZERO),
                doc.strings().records().get(at).map(|r| r.va),
            );
        }
    }

    /// Windowing must not change what the list says — only how much of it is built.
    #[test]
    fn a_window_says_what_the_whole_list_would_have_said() {
        let Some(doc) = open("macho-x86_64") else {
            return;
        };
        for tab in [Tab::Strings, Tab::Functions] {
            let mut panel = Panel::new();
            panel.show(tab);
            let screen = draw(&mut panel, &doc);
            let flex = tab.flex_width(panel.width);
            // Row zero is at the top when the selection is, so the screen reads as the
            // first rows of the list, in order.
            for i in 0..3usize {
                let Some(row) = Panel::list_row(tab, &doc, &Theme::dark(), flex, i) else {
                    continue;
                };
                let text: String = row.spans.iter().map(|s| s.content.as_ref()).collect();
                assert!(
                    screen.contains(text.trim_end()),
                    "row {i} of {tab:?} reads differently windowed:\n{text:?}\n{screen}"
                );
            }
        }
    }

    /// The narrowed list is cached; it has to be the same list a fresh narrowing gives.
    #[test]
    fn a_filter_keeps_exactly_the_rows_that_match() {
        let Some(doc) = open("macho-x86_64") else {
            return;
        };
        let mut panel = Panel::new();
        panel.show(Tab::Strings);
        panel.set_filter("e");
        draw(&mut panel, &doc);

        let flex = Tab::Strings.flex_width(panel.width);
        let query = redbg_engine::Query::parse("e").unwrap();
        let mut buf = String::new();
        let want: Vec<usize> = (0..doc.strings().len())
            .filter(|i| {
                Panel::list_key(Tab::Strings, &doc, flex, *i, &mut buf);
                query.matches(&buf)
            })
            .collect();
        assert_eq!(panel.count(&doc, redbg_model::Va::ZERO), want.len());
        assert_eq!(
            panel.selected_address(&doc, redbg_model::Va::ZERO),
            want.first()
                .and_then(|i| doc.strings().records().get(*i))
                .map(|r| r.va),
            "the first match is what the selection lands on"
        );

        // Drawing again must reuse the narrowing without changing it.
        draw(&mut panel, &doc);
        assert_eq!(panel.count(&doc, redbg_model::Va::ZERO), want.len());
    }

    /// The cache is keyed on what it was built from, so a rename has to invalidate it.
    #[test]
    fn a_rename_renarrows_the_list_it_belongs_to() {
        let Some(mut doc) = open("macho-x86_64") else {
            return;
        };
        let Some(target) = doc.functions().first().map(|f| f.va) else {
            return;
        };
        let mut panel = Panel::new();
        panel.show(Tab::Functions);
        panel.set_filter("zzmarkerzz");
        draw(&mut panel, &doc);
        assert_eq!(
            panel.count(&doc, redbg_model::Va::ZERO),
            0,
            "nothing is called that yet"
        );

        doc.rename(target, "zzmarkerzz");
        draw(&mut panel, &doc);
        assert_eq!(
            panel.count(&doc, redbg_model::Va::ZERO),
            1,
            "a rename has to reach a list that is already narrowed"
        );
        assert_eq!(
            panel.selected_address(&doc, redbg_model::Va::ZERO),
            Some(target)
        );
    }
}
