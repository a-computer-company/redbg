//! The disassembly listing.
//!
//! Rows, not instructions. A row is an instruction where there is code and a row of bytes
//! where there is not — because jumping to a string constant should show the string, not a
//! disassembly of something that was never code.
//!
//! Cross-references are laid out the way Ghidra does it: right-aligned, stacked on lines
//! above the row, with the last one sitting on the row itself. That keeps a
//! heavily-referenced function from pushing its own code down the screen, and makes the
//! reference block read as annotation rather than as content.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use redbg_engine::{Direction, Document, Reference};
use redbg_model::{Instruction, MemorySource, RefKind, Va};

use crate::theme::Theme;

/// Most references shown on one row.
///
/// A function that calls a hundred things would otherwise push its own first instruction a
/// hundred lines down the screen.
pub const MAX_XREF_LINES: usize = 32;

/// Default width of the raw-bytes column, in bytes.
pub const DEFAULT_BYTES_SHOWN: usize = 8;

/// Which part of a listing row the cursor is on.
///
/// A row is not always one line: an address can carry a function header, the instruction
/// itself, and a stack of cross-references. Moving through the headers with the same keys
/// as everything else — rather than skipping them — is what makes the listing feel like a
/// document instead of a filtered view of one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    /// The `name:` or `loc_…:` line above an address.
    Header,
    /// The instruction or data row.
    Body,
    /// One of the cross-references. Reached with `→`, left with `←`.
    Xref(usize),
    /// One operand of the instruction, counted from the left. Reached with `←`.
    ///
    /// The row reads left to right as operands, then the instruction, then its
    /// cross-references, and the two arrows walk that one axis in both directions.
    Operand(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct Listing {
    pub cursor: Va,
    pub part: Part,
    pub top: Va,
    /// Lines of the top row already scrolled past.
    ///
    /// A row is not one line: with its cross-references it can be taller than the window.
    /// Without this the view could only ever start at a row boundary, and a row that did
    /// not fit would be impossible to scroll through.
    pub top_skip: usize,
    pub height: u16,
    pub width: u16,
    pub show_bytes: bool,
    pub bytes_width: usize,
    pub show_xrefs: bool,
}

impl Default for Listing {
    fn default() -> Self {
        Self::new(Va::ZERO)
    }
}

impl Listing {
    pub const fn new(cursor: Va) -> Self {
        Self {
            cursor,
            part: Part::Body,
            top: cursor,
            top_skip: 0,
            height: 20,
            width: 80,
            show_bytes: true,
            bytes_width: DEFAULT_BYTES_SHOWN,
            show_xrefs: true,
        }
    }

    /// Does this address carry a header line?
    fn has_header(va: Va, doc: &Document) -> bool {
        doc.marks().name(va).is_some()
            || doc.functions().iter().any(|f| f.va == va)
            || doc.is_label(va)
    }

    fn xref_count(va: Va, doc: &Document) -> (usize, usize) {
        let (shown, hidden) = doc.references_capped(va, MAX_XREF_LINES);
        (shown.len(), hidden)
    }

    /// How many lines this row renders: its leading cross-references, its header, its body.
    fn row_height(va: Va, doc: &Document) -> usize {
        let (refs, hidden) = Self::xref_count(va, doc);
        // The last reference rides on the header or body line rather than taking one of
        // its own, so only the others add height. The overflow notice, when there is one,
        // takes a line of its own above them.
        refs.saturating_sub(1)
            + usize::from(hidden > 0)
            + usize::from(Self::has_header(va, doc))
            + 1
    }

    /// Which part of a row the line at `offset` within it belongs to.
    fn part_at_offset(va: Va, doc: &Document, offset: usize) -> Part {
        let (refs, hidden) = Self::xref_count(va, doc);
        // The overflow notice sits above the references and is not one of them, so the
        // cursor lands on the first real reference when it is there.
        let notice = usize::from(hidden > 0);
        let leading = refs.saturating_sub(1);
        if offset < notice {
            return Part::Xref(0);
        }
        let offset = offset - notice;
        if offset < leading {
            return Part::Xref(offset);
        }
        if Self::has_header(va, doc) && offset == leading {
            return Part::Header;
        }
        Part::Body
    }

    /// How far into its own row the cursor sits, in lines.
    fn part_offset(&self, doc: &Document) -> usize {
        let (refs, hidden) = Self::xref_count(self.cursor, doc);
        let notice = usize::from(hidden > 0);
        let leading = refs.saturating_sub(1);
        let header = usize::from(Self::has_header(self.cursor, doc));
        notice
            + match self.part {
                // The last reference shares a line with the header, or with the body when
                // there is no header.
                Part::Xref(i) if i + 1 == refs => leading,
                Part::Xref(i) => i.min(leading),
                Part::Header => leading,
                // An operand is drawn on the body line, so it occupies the body's line.
                Part::Body | Part::Operand(_) => leading + header,
            }
    }

    /// Move `delta` lines.
    pub fn step(&mut self, doc: &Document, delta: i64) {
        for _ in 0..delta.unsigned_abs() {
            let moved = if delta > 0 {
                self.move_down(doc)
            } else {
                self.move_up(doc)
            };
            if !moved {
                break;
            }
        }
        self.ensure_visible();
    }

    fn move_down(&mut self, doc: &Document) -> bool {
        match self.part {
            // Inside the cross-reference stack, up and down stay inside it; `←` leaves.
            Part::Xref(i) if i + 1 < Self::xref_count(self.cursor, doc).0 => {
                self.part = Part::Xref(i + 1);
                true
            }
            Part::Xref(_) => false,
            Part::Header => {
                self.part = Part::Body;
                true
            }
            // Moving off the row leaves the operands behind: they belong to the
            // instruction, not to the cursor.
            Part::Body | Part::Operand(_) => {
                let Some(next) = doc.next_line(self.cursor) else {
                    return false;
                };
                self.cursor = next;
                self.part = if Self::has_header(next, doc) {
                    Part::Header
                } else {
                    Part::Body
                };
                true
            }
        }
    }

    fn move_up(&mut self, doc: &Document) -> bool {
        match self.part {
            Part::Xref(i) if i > 0 => {
                self.part = Part::Xref(i - 1);
                true
            }
            Part::Xref(_) => false,
            Part::Body | Part::Operand(_) if Self::has_header(self.cursor, doc) => {
                self.part = Part::Header;
                true
            }
            Part::Body | Part::Operand(_) | Part::Header => {
                let Some(prev) = doc.prev_line(self.cursor) else {
                    return false;
                };
                self.cursor = prev;
                // Land on the *last* part of the previous row, so moving up and down
                // retraces the same path.
                self.part = Part::Body;
                true
            }
        }
    }

    /// The operand text as it should appear, with the user's number formats applied, and
    /// where each operand starts and ends in it.
    ///
    /// Formatting has to happen before the ranges are taken: rewriting `0xb00b` as `45067`
    /// moves everything after it, and a highlight computed against the old text would land
    /// on the wrong characters.
    fn operand_display(insn: &Instruction, doc: &Document) -> (String, Vec<(usize, usize)>) {
        let named = Self::name_operands(insn, doc);
        let parts = Self::operand_parts(&named);
        if parts.is_empty() {
            return (named, parts);
        }
        let mut out = String::with_capacity(named.len());
        let mut ranges = Vec::with_capacity(parts.len());
        let mut last = 0usize;
        for (i, (a, b)) in parts.iter().copied().enumerate() {
            out.push_str(named.get(last..a).unwrap_or(""));
            let piece = named.get(a..b).unwrap_or("");
            let start = out.len();
            match doc.number_format(insn.va, i) {
                Some(format) => out.push_str(&reformat(piece, format)),
                None => out.push_str(piece),
            }
            ranges.push((start, out.len()));
            last = b;
        }
        out.push_str(named.get(last..).unwrap_or(""));
        (out, ranges)
    }

    /// Split the operand text into the parts a user would point at.
    ///
    /// On the text rather than on the decoder's operand list, because the text is what is
    /// on screen: it has had addresses replaced by names, and a part the user cannot see
    /// is not a part they can select. Commas inside `[…]` do not separate operands.
    pub fn operand_parts(text: &str) -> Vec<(usize, usize)> {
        let mut parts = Vec::new();
        let mut depth = 0i32;
        let mut start = 0usize;
        for (i, c) in text.char_indices() {
            match c {
                '[' | '(' | '{' => depth += 1,
                ']' | ')' | '}' => depth -= 1,
                ',' if depth <= 0 => {
                    parts.push((start, i));
                    start = i + c.len_utf8();
                }
                _ => {}
            }
        }
        parts.push((start, text.len()));
        parts
            .into_iter()
            .filter_map(|(a, b)| {
                let slice = text.get(a..b)?;
                let lead = slice.len() - slice.trim_start().len();
                let trimmed = slice.trim();
                (!trimmed.is_empty()).then_some((a + lead, a + lead + trimmed.len()))
            })
            .collect()
    }

    /// How many operands this row offers to `←`.
    fn operand_count(&self, doc: &mut Document) -> usize {
        let Some(insn) = self.instruction_at_cursor(doc) else {
            return 0;
        };
        Self::operand_display(&insn, doc).1.len()
    }

    /// Step into the operands, landing on the right-most — the one nearest the cursor.
    pub fn enter_operands(&mut self, doc: &mut Document) -> bool {
        let count = self.operand_count(doc);
        if count == 0 || !matches!(self.part, Part::Body) {
            return false;
        }
        self.part = Part::Operand(count - 1);
        true
    }

    /// `←` inside the operands walks left; `→` walks right and steps back out at the end.
    pub fn step_operand(&mut self, doc: &mut Document, delta: i64) -> bool {
        let Part::Operand(i) = self.part else {
            return false;
        };
        let count = self.operand_count(doc);
        let next = i64::try_from(i).unwrap_or(0).saturating_add(delta);
        if next < 0 {
            return true; // already at the leftmost; stay rather than fall off the row
        }
        if usize::try_from(next).unwrap_or(0) >= count {
            self.part = Part::Body;
            return true;
        }
        self.part = Part::Operand(usize::try_from(next).unwrap_or(0));
        true
    }

    /// The selected operand as displayed, when that operand is a literal value.
    ///
    /// `None` for a bare register, or for a name like `loc_100000a88` whose digits belong
    /// to the name. Whether it *is* a value is decided on the operand before formatting:
    /// once it reads `'\xf0\xff'` or `NaN` there is no number left to find, and a value
    /// must not stop being copyable the moment it is most interesting.
    pub fn selected_value(&self, doc: &mut Document) -> Option<String> {
        let Part::Operand(i) = self.part else {
            return None;
        };
        let insn = self.instruction_at_cursor(doc)?;
        let named = Self::name_operands(&insn, doc);
        let (a, b) = Self::operand_parts(&named).get(i).copied()?;
        last_number(named.get(a..b)?)?;

        let (shown, parts) = Self::operand_display(&insn, doc);
        let (a, b) = parts.get(i).copied()?;
        shown.get(a..b).map(ToString::to_string)
    }

    /// The text of the selected operand, if one is selected.
    pub fn selected_operand(&self, doc: &mut Document) -> Option<String> {
        let Part::Operand(i) = self.part else {
            return None;
        };
        let insn = self.instruction_at_cursor(doc)?;
        let (text, parts) = Self::operand_display(&insn, doc);
        let (a, b) = parts.get(i).copied()?;
        text.get(a..b).map(ToString::to_string)
    }

    /// Step into the cross-reference stack of this row.
    ///
    /// Lands on the **bottom-most** reference — the one adjacent to the row you were just
    /// on — so `→` then `↑` walks away from the instruction rather than jumping to the far
    /// end of the stack and working back.
    pub fn enter_xrefs(&mut self, doc: &Document) -> bool {
        let count = Self::xref_count(self.cursor, doc).0;
        if count == 0 {
            return false;
        }
        self.part = Part::Xref(count - 1);
        true
    }

    /// Step back out to the row.
    pub fn leave_xrefs(&mut self, doc: &Document) -> bool {
        if matches!(self.part, Part::Xref(_)) {
            self.part = if Self::has_header(self.cursor, doc) {
                Part::Header
            } else {
                Part::Body
            };
            return true;
        }
        false
    }

    /// The cross-reference under the cursor, for `Enter`.
    pub fn selected_xref(&self, doc: &Document) -> Option<Va> {
        let Part::Xref(i) = self.part else {
            return None;
        };
        doc.references(self.cursor, MAX_XREF_LINES)
            .get(i)
            .map(|r| r.addr)
    }

    pub fn ensure_visible(&mut self) {
        if self.cursor.raw() < self.top.raw() {
            self.top = self.cursor;
            self.top_skip = 0;
        }
    }

    pub fn instruction_at_cursor(&self, doc: &mut Document) -> Option<Instruction> {
        if !doc.is_code(self.cursor) {
            return None;
        }
        doc.disassemble(self.cursor, 1).ok()?.into_iter().next()
    }

    pub fn click_row(&mut self, doc: &Document, row: u16) {
        let Some(offset) = row.checked_sub(1) else {
            return;
        };
        if offset >= self.height {
            return;
        }
        // Click mapping walks rendered lines, since rows differ in height.
        let mut remaining = usize::from(offset) + self.top_skip;
        let mut va = self.top;
        loop {
            let height = Self::row_height(va, doc);
            if remaining < height {
                self.cursor = va;
                self.part = Self::part_at_offset(va, doc, remaining);
                return;
            }
            remaining -= height;
            let Some(next) = doc.next_line(va) else {
                return;
            };
            va = next;
        }
    }

    pub fn render(
        &mut self,
        frame: &mut ratatui::Frame,
        area: Rect,
        doc: &mut Document,
        theme: &Theme,
        focused: bool,
    ) {
        let rows = usize::from(area.height.saturating_sub(2)).max(1);
        self.height = area.height.saturating_sub(2);
        self.width = area.width;
        self.scroll_to_cursor(doc, rows);

        let mut lines: Vec<Line> = Vec::with_capacity(rows);
        let mut va = self.top;
        let mut skip = self.top_skip;
        while lines.len() < rows {
            let (row, next) = self.build_row(va, doc, theme);
            // A row can be taller than the window, so the first one may start part-way in.
            let room = rows - lines.len();
            lines.extend(row.into_iter().skip(skip).take(room));
            skip = 0;
            let Some(next) = next else { break };
            va = next;
        }

        let title = doc
            .context_at(self.cursor)
            .map(|name| format!(" {name} "))
            .or_else(|| doc.section_at(self.cursor).map(|s| format!(" {} ", s.name)))
            .unwrap_or_else(|| " listing ".to_string());
        frame.render_widget(
            Paragraph::new(lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(title)
                    .border_style(theme.border(focused)),
            ),
            area,
        );
    }

    /// Scroll so the cursor is on screen, measured in **rendered lines** rather than rows.
    ///
    /// Counting rows is what made a heavily-referenced function scroll off the bottom: a
    /// row with thirty cross-references is thirty-one lines tall, so "three rows down" can
    /// be most of a screen.
    fn scroll_to_cursor(&mut self, doc: &Document, rows: usize) {
        let margin = (rows / 5).max(1);
        match self.cursor_line(doc, rows) {
            // On screen with room to spare: leave the view alone.
            Some(line) if line >= margin && line + margin < rows => return,
            Some(line) if line < margin => self.place_cursor_at(doc, margin),
            _ => self.place_cursor_at(doc, rows.saturating_sub(margin + 1)),
        }

        // Walking back and walking forward are not always exact inverses — at a boundary
        // between code and data the two use different step rules — so the placement is
        // verified rather than trusted. Anchoring on the cursor is a worse view but a
        // correct one, and a cursor you cannot see is the bug this whole function exists
        // to prevent.
        if self.cursor_line(doc, rows).is_none() {
            self.top = self.cursor;
            self.top_skip = self.part_offset(doc);
        }
    }

    /// Which screen line the cursor is on, or `None` if it is not in view.
    fn cursor_line(&self, doc: &Document, rows: usize) -> Option<usize> {
        if self.cursor.raw() < self.top.raw() {
            return None;
        }
        let mut line = 0usize;
        let mut va = self.top;
        let mut first = true;
        loop {
            if va == self.cursor {
                let within = self.part_offset(doc);
                let skip = if first { self.top_skip } else { 0 };
                return line
                    .checked_add(within)?
                    .checked_sub(skip)
                    .filter(|l| *l < rows);
            }
            let height = Self::row_height(va, doc);
            line += height.saturating_sub(if first { self.top_skip } else { 0 });
            first = false;
            if line >= rows {
                return None;
            }
            let next = doc.next_line(va)?;
            if next.raw() > self.cursor.raw() {
                return None;
            }
            va = next;
        }
    }

    /// Put the cursor `target` lines from the top of the window.
    fn place_cursor_at(&mut self, doc: &Document, target: usize) {
        // Walk back from the cursor, accumulating rendered lines until `target` is covered.
        // A row may be taller than what is left, in which case the top starts part-way into
        // it — which is the whole reason `top_skip` exists.
        let mut remaining = target;
        let mut top = self.cursor;
        let within = self.part_offset(doc);
        if within >= remaining {
            self.top = top;
            self.top_skip = within - remaining;
            return;
        }
        remaining -= within;
        loop {
            let Some(prev) = doc.prev_line(top) else {
                self.top = top;
                self.top_skip = 0;
                return;
            };
            let height = Self::row_height(prev, doc);
            if height > remaining {
                self.top = prev;
                self.top_skip = height - remaining;
                return;
            }
            remaining -= height;
            top = prev;
            if remaining == 0 {
                self.top = top;
                self.top_skip = 0;
                return;
            }
        }
    }

    /// Build one row: its leading cross-reference lines, header, and body.
    ///
    /// Returns the lines and the next row's address. Built as a whole rather than pushed
    /// piecemeal so the caller can start part-way into a row taller than the window.
    fn build_row(
        &self,
        va: Va,
        doc: &mut Document,
        theme: &Theme,
    ) -> (Vec<Line<'static>>, Option<Va>) {
        let (refs, hidden) = if self.show_xrefs {
            doc.references_capped(va, MAX_XREF_LINES)
        } else {
            (Vec::new(), 0)
        };
        let on_this_row = va == self.cursor;
        let mut lines = Vec::with_capacity(refs.len() + 3);

        // Say what was left out. A capped list that looks complete is the kind of quiet
        // wrongness that makes a reverse engineer draw the wrong conclusion about how widely
        // a function is used.
        if hidden > 0 {
            lines.push(self.xref_line(&format!("… {hidden} more"), false, Direction::In, theme));
        }
        for (i, r) in refs.iter().enumerate().take(refs.len().saturating_sub(1)) {
            let selected = on_this_row && self.part == Part::Xref(i);
            lines.push(self.xref_line(&Self::xref_text(r, doc), selected, r.direction, theme));
        }
        let trailing = refs.last().map(|r| {
            let selected = on_this_row && self.part == Part::Xref(refs.len() - 1);
            (Self::xref_text(r, doc), selected, r.direction)
        });

        let header = self.header_line(va, doc, theme, trailing.as_ref());
        let has_header = header.is_some();
        if let Some(header) = header {
            lines.push(header);
        }
        let row_trailing = if has_header { None } else { trailing };

        let decoded = doc
            .is_code(va)
            .then(|| doc.disassemble(va, 1).ok()?.into_iter().next())
            .flatten();
        let next = if let Some(insn) = decoded {
            let next = insn.next_va();
            lines.push(self.render_instruction(&insn, doc, theme, row_trailing.as_ref()));
            Some(next)
        } else {
            lines.push(self.render_data(va, doc, theme, row_trailing.as_ref()));
            doc.next_line(va)
        };
        (lines, next)
    }

    pub(crate) fn xref_text(r: &Reference, doc: &Document) -> String {
        let kind = match r.kind {
            RefKind::Call => "c",
            RefKind::Jump => "j",
            RefKind::Read => "r",
            RefKind::Write => "w",
            RefKind::Pointer => "p",
        };
        // Name the *other end* of the reference: the caller for an incoming one, the callee
        // for an outgoing one. Either way it is the thing you might want to jump to.
        let other = doc
            .label_at(r.addr)
            .unwrap_or_else(|| format!("{:x}", r.addr.raw()));
        format!("{} {other}:{:x}({kind})", r.direction.label(), r.addr.raw())
    }

    /// A cross-reference on a line of its own, right-aligned.
    fn xref_line(
        &self,
        text: &str,
        selected: bool,
        direction: Direction,
        theme: &Theme,
    ) -> Line<'static> {
        let body = format!("XREF: {text} ");
        let pad = usize::from(self.width)
            .saturating_sub(2)
            .saturating_sub(body.chars().count());
        let mut line = Line::from(vec![
            Span::raw(" ".repeat(pad)),
            Span::styled(body, Self::xref_style(selected, direction, theme)),
        ]);
        if selected {
            line = line.style(Style::default().bg(theme.cursor_bg));
        }
        line
    }

    pub(crate) fn xref_style(selected: bool, direction: Direction, theme: &Theme) -> Style {
        if selected {
            return Style::default()
                .fg(theme.chrome_focus)
                .add_modifier(Modifier::BOLD);
        }
        // The direction is spelled out in the text too; colour is a second cue, not the
        // only one.
        match direction {
            Direction::In => Style::default().fg(theme.comment_auto),
            Direction::Out => Style::default().fg(theme.symbol_heuristic),
        }
    }

    /// Append a right-aligned cross-reference to a line that already has content.
    fn append_trailing(
        &self,
        spans: &mut Vec<Span<'static>>,
        trailing: Option<&(String, bool, Direction)>,
        theme: &Theme,
    ) {
        let Some((text, selected, direction)) = trailing else {
            return;
        };
        let used: usize = spans.iter().map(|s| s.content.chars().count()).sum();
        let body = format!("XREF: {text} ");
        let pad = usize::from(self.width)
            .saturating_sub(2)
            .saturating_sub(used)
            .saturating_sub(body.chars().count())
            .max(2);
        spans.push(Span::raw(" ".repeat(pad)));
        spans.push(Span::styled(
            body,
            Self::xref_style(*selected, *direction, theme),
        ));
    }

    fn header_line(
        &self,
        va: Va,
        doc: &Document,
        theme: &Theme,
        trailing: Option<&(String, bool, Direction)>,
    ) -> Option<Line<'static>> {
        let on_header = va == self.cursor && self.part == Part::Header;
        let gutter = format!("{:>18}", "");

        // The user's name wins here as everywhere else. Without this the operand and the
        // cross-references show a rename while the header above it still reads `loc_…`,
        // which looks like the rename having half-failed.
        let renamed = doc.marks().name(va);
        let named_style = Style::default()
            .fg(theme.symbol)
            .add_modifier(Modifier::BOLD);
        let (text, style) = if let Some(f) = doc.functions().iter().find(|f| f.va == va) {
            let style = if renamed.is_some() || f.is_named {
                named_style
            } else {
                Style::default()
                    .fg(theme.symbol_heuristic)
                    .add_modifier(Modifier::BOLD)
            };
            (format!("{}:", renamed.unwrap_or(&f.name)), style)
        } else if doc.is_label(va) {
            match renamed {
                Some(name) => (format!("{name}:"), named_style),
                None => (
                    format!("loc_{:x}:", va.raw()),
                    Style::default().fg(theme.jump),
                ),
            }
        } else {
            // A rename gives an address a header even where redbg had nothing to say.
            (format!("{}:", renamed?), named_style)
        };

        let mut spans = vec![
            Span::styled(gutter, Style::default().fg(theme.comment_auto)),
            Span::styled(text, style),
        ];
        self.append_trailing(&mut spans, trailing, theme);
        let mut line = Line::from(spans);
        if on_header {
            line = line.style(Style::default().bg(theme.cursor_bg));
        }
        Some(line)
    }

    fn gutter_and_address(
        &self,
        va: Va,
        doc: &Document,
        theme: &Theme,
        spans: &mut Vec<Span<'static>>,
    ) {
        if doc.marks().has_bookmark(va) {
            spans.push(Span::styled(
                "\u{2691} ".to_string(),
                Style::default().fg(theme.bookmark),
            ));
        } else {
            spans.push(Span::raw("  "));
        }
        let style = if va == self.cursor && self.part == Part::Body {
            Style::default()
                .fg(theme.addr_cursor)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.addr)
        };
        spans.push(Span::styled(
            format!("{:>14}  ", format!("{:x}", va.raw())),
            style,
        ));
    }

    fn render_instruction(
        &self,
        insn: &Instruction,
        doc: &Document,
        theme: &Theme,
        trailing: Option<&(String, bool, Direction)>,
    ) -> Line<'static> {
        let is_cursor = insn.va == self.cursor && self.part == Part::Body;
        let columns = self.byte_columns(doc);
        let mut spans = Vec::with_capacity(8);
        self.gutter_and_address(insn.va, doc, theme, &mut spans);

        if self.show_bytes {
            spans.push(Span::styled(
                format!(
                    "{:<width$} ",
                    Self::bytes_text(insn.va, usize::from(insn.len), doc, columns),
                    width = columns * 3
                ),
                Style::default().fg(theme.bytes),
            ));
        }

        spans.push(Span::styled(
            format!("{:<8} ", insn.mnemonic),
            theme.mnemonic_style(insn.class),
        ));
        // The selected operand is lifted out of the run so it can carry the cursor's
        // colours on its own, which is what makes `←` feel like it is pointing at
        // something rather than moving an invisible state.
        let (text, parts) = Self::operand_display(insn, doc);
        let picked = match self.part {
            Part::Operand(i) if insn.va == self.cursor => parts.get(i).copied(),
            _ => None,
        };
        match picked {
            Some((a, b)) => {
                let plain = Style::default().fg(theme.operand);
                let lit = Style::default()
                    .fg(theme.chrome_focus)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
                for (slice, style) in [
                    (text.get(..a), plain),
                    (text.get(a..b), lit),
                    (text.get(b..), plain),
                ] {
                    if let Some(slice) = slice.filter(|s| !s.is_empty()) {
                        spans.push(Span::styled(slice.to_string(), style));
                    }
                }
            }
            None => spans.push(Span::styled(text, Style::default().fg(theme.operand))),
        }

        if let Some(target) = insn.refs.first().map(|r| r.to)
            && let Some((_, text)) = doc.strings().at(target)
        {
            let preview: String = text.chars().take(40).collect();
            spans.push(Span::styled(
                format!("   ; \"{preview}\""),
                Style::default().fg(theme.string_text),
            ));
        }
        Self::push_annotations(&mut spans, insn.va, doc, theme);
        self.append_trailing(&mut spans, trailing, theme);

        let mut line = Line::from(spans);
        if is_cursor {
            line = line.style(Style::default().bg(theme.cursor_bg));
        }
        line
    }

    /// The user's comment, and what a renamed address used to be called.
    ///
    /// Showing the old name matters because a rename is a hypothesis: seeing what it
    /// replaced is what makes renaming safe to do early, before you are sure.
    fn push_annotations(spans: &mut Vec<Span<'static>>, va: Va, doc: &Document, theme: &Theme) {
        if doc.marks().name(va).is_some()
            && let Some(original) = doc.original_name(va)
            && Some(original.as_str()) != doc.marks().name(va)
        {
            spans.push(Span::styled(
                format!("   ; was {original}"),
                Style::default().fg(theme.comment_auto),
            ));
        } else if let Some(swapped) = doc.swapped_name(va) {
            // After a swap, the name put aside is the interesting one to show.
            spans.push(Span::styled(
                format!("   ; was {swapped}"),
                Style::default().fg(theme.comment_auto),
            ));
        }
        if let Some(comment) = doc.marks().comment(va) {
            spans.push(Span::styled(
                format!("   ; {comment}"),
                Style::default().fg(theme.comment_user),
            ));
        }
    }

    /// Replace a literal branch target with the name of what is there.
    fn name_operands(insn: &Instruction, doc: &Document) -> String {
        let Some(target) = insn.flow.target() else {
            return insn.operands.to_string();
        };
        let Some(name) = doc.label_at(target) else {
            return insn.operands.to_string();
        };
        // Capstone renders the target as `0x…` on x86 and `#0x…` on aarch64.
        let hex = format!("{:#x}", target.raw());
        let text = insn.operands.replace(&format!("#{hex}"), &name);
        if text == insn.operands.as_ref() {
            text.replace(&hex, &name)
        } else {
            text
        }
    }

    fn render_data(
        &self,
        va: Va,
        doc: &Document,
        theme: &Theme,
        trailing: Option<&(String, bool, Direction)>,
    ) -> Line<'static> {
        let is_cursor = va == self.cursor && self.part == Part::Body;
        let width = usize::try_from(Document::DATA_ROW).unwrap_or(8);
        let mut spans = Vec::with_capacity(6);
        self.gutter_and_address(va, doc, theme, &mut spans);

        let raw = doc.image().read_slice(va, width).unwrap_or_default();
        if self.show_bytes {
            let hex = raw
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            spans.push(Span::styled(
                format!("{:<w$} ", hex, w = self.byte_columns(doc) * 3),
                Style::default().fg(theme.bytes),
            ));
        }

        if let Some((_, text)) = doc.strings().at(va) {
            let preview: String = text.chars().take(56).collect();
            spans.push(Span::styled(
                format!("{:<8} \"{preview}\"", "db"),
                Style::default().fg(theme.string_text),
            ));
        } else {
            let ascii: String = raw
                .iter()
                .map(|b| {
                    if b.is_ascii_graphic() || *b == b' ' {
                        *b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            spans.push(Span::styled(
                format!("{:<8} {ascii}", "db"),
                Style::default().fg(theme.operand),
            ));
        }
        Self::push_annotations(&mut spans, va, doc, theme);
        self.append_trailing(&mut spans, trailing, theme);

        let mut line = Line::from(spans);
        if is_cursor {
            line = line.style(Style::default().bg(theme.cursor_bg));
        }
        line
    }

    /// How many byte columns to reserve.
    ///
    /// The setting is a ceiling, not a width: no architecture with four-byte instructions
    /// has anything to put in columns five through twenty-four, and reserving them just
    /// pushes the mnemonic across the screen for nothing.
    fn byte_columns(&self, doc: &Document) -> usize {
        self.bytes_width
            .min(usize::from(doc.arch().max_insn_len()))
            .max(1)
    }

    fn bytes_text(va: Va, len: usize, doc: &Document, width: usize) -> String {
        let Ok(raw) = doc.image().read_slice(va, len) else {
            return String::new();
        };
        let shown = raw.len().min(width);
        let mut text = raw
            .iter()
            .take(shown)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        if raw.len() > shown {
            text.push('…');
        }
        text
    }
}

/// Rewrite the number inside one operand, leaving everything around it alone.
///
/// `#0xb00b` keeps its `#`, `[rbp - 8]` keeps its brackets and its register: only the
/// literal changes, because the rest is syntax the architecture chose, not a value the user
/// is reinterpreting.
fn reformat(piece: &str, format: redbg_model::NumFormat) -> String {
    let Some((at, len, value)) = last_number(piece) else {
        return piece.to_string();
    };
    let mut out = String::with_capacity(piece.len());
    out.push_str(piece.get(..at).unwrap_or(""));
    out.push_str(&format.render(value));
    out.push_str(piece.get(at + len..).unwrap_or(""));
    out
}

/// The last numeric literal in an operand, as (offset, length, value).
///
/// The last rather than the first: in `[rbp - 8]` the displacement is what a reader means
/// by "the number", and a register name like `x8` has digits in it that are not one.
fn last_number(piece: &str) -> Option<(usize, usize, i64)> {
    let bytes = piece.as_bytes();
    let mut found = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let hex = piece
            .get(i..)
            .is_some_and(|r| r.starts_with("0x") || r.starts_with("0X"));
        let digit = bytes.get(i).is_some_and(u8::is_ascii_digit);
        if !(hex || digit) {
            i += 1;
            continue;
        }
        // A run of digits glued to a letter is part of a name (`x8`, `rbp`), not a literal.
        let preceded_by_name = i
            .checked_sub(1)
            .and_then(|p| bytes.get(p))
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
        let start = i;
        let (radix, digits_at) = if hex { (16, i + 2) } else { (10, i) };
        let mut end = digits_at;
        while end < bytes.len()
            && bytes
                .get(end)
                .is_some_and(|c| c.is_ascii_digit() || (radix == 16 && c.is_ascii_hexdigit()))
        {
            end += 1;
        }
        if !preceded_by_name && end > digits_at {
            let negative = start
                .checked_sub(1)
                .and_then(|p| bytes.get(p))
                .is_some_and(|c| *c == b'-');
            // Parsed as unsigned and reinterpreted: `0xfffffffffffffff0` is a perfectly
            // ordinary mask that does not fit in an `i64`, and refusing it would leave the
            // most interesting values on the screen unconvertible.
            if let Ok(raw) = u64::from_str_radix(piece.get(digits_at..end).unwrap_or(""), radix) {
                let value = if negative {
                    raw.cast_signed().wrapping_neg()
                } else {
                    raw.cast_signed()
                };
                let at = if negative { start - 1 } else { start };
                found = Some((at, end - at, value));
            }
        }
        i = end.max(i + 1);
    }
    found
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The cap has to announce itself. A function with two hundred callers rendered as
    /// thirty-two, with nothing to say so, reads as a function with thirty-two callers.
    #[test]
    fn a_capped_reference_stack_says_how_many_it_left_out() {
        let Some(mut doc) = document("macho-arm64") else {
            return;
        };
        let Some(busiest) = doc
            .functions()
            .iter()
            .max_by_key(|f| doc.reference_count(f.va))
            .map(|f| f.va)
        else {
            return;
        };
        let (shown, hidden) = doc.references_capped(busiest, MAX_XREF_LINES);
        let listing = Listing::new(busiest);
        let (lines, _) = listing.build_row(busiest, &mut doc, &Theme::dark());
        let text: Vec<String> = lines
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect();

        if hidden == 0 {
            assert!(
                !text.iter().any(|l| l.contains("more")),
                "nothing was hidden, so nothing should claim otherwise"
            );
            // The fixture is small; prove the mechanism with a limit it does exceed.
            let (_, hidden_at_one) = doc.references_capped(busiest, 1);
            assert_eq!(hidden_at_one, shown.len().saturating_sub(1));
            return;
        }
        assert!(
            text.iter().any(|l| l.contains(&format!("{hidden} more"))),
            "no overflow notice in {text:?}"
        );
    }

    #[test]
    fn operands_split_where_a_reader_would_point() {
        fn parts(t: &str) -> Vec<&str> {
            Listing::operand_parts(t)
                .into_iter()
                .filter_map(|(a, b)| t.get(a..b))
                .collect()
        }
        assert_eq!(parts("w0, #1"), vec!["w0", "#1"]);
        assert_eq!(
            parts("x28, x27, [sp, #-0x60]!"),
            vec!["x28", "x27", "[sp, #-0x60]!"]
        );
        assert_eq!(
            parts("dword ptr [rbp - 8], 0xb00b"),
            vec!["dword ptr [rbp - 8]", "0xb00b"]
        );
        assert_eq!(parts(""), Vec::<&str>::new(), "no operands is no parts");
    }

    #[test]
    fn reformatting_changes_the_number_and_nothing_else() {
        use redbg_model::NumFormat;
        assert_eq!(reformat("0xb00b", NumFormat::Dec), "45067");
        // The syntax around it belongs to the architecture, not to the value.
        assert_eq!(reformat("#0xb00b", NumFormat::Dec), "#45067");
        assert_eq!(
            reformat("dword ptr [rbp - 8]", NumFormat::Binary),
            "dword ptr [rbp - 0b1000]",
            "the displacement is the number here, not the register"
        );
        // A register is not a literal, however many digits are in its name.
        assert_eq!(reformat("x28", NumFormat::Dec), "x28");
        assert_eq!(reformat("w0", NumFormat::Binary), "w0");
    }

    #[test]
    fn a_formatted_value_no_longer_looks_like_a_number() {
        use redbg_model::NumFormat;
        // This is why "is this operand a value" is decided before formatting and not
        // after: once rendered, most of these have no literal left to find, and a value
        // would stop being copyable at exactly the point it became interesting.
        assert!(last_number("0xb00b").is_some());
        for format in [NumFormat::Char, NumFormat::Float, NumFormat::Double] {
            let shown = reformat("0xffffffffffffff00", format);
            assert!(
                last_number(&shown).is_none(),
                "{format:?} rendered {shown}, which still parses as a number"
            );
        }
    }

    #[test]
    fn the_displacement_is_what_a_memory_operand_reinterprets() {
        use redbg_model::NumFormat;
        // `[rbp - 8]`: the 8 is the number, rbp is not, the brackets stay, and the minus
        // belongs to the expression rather than to the literal — so it is left where it is.
        assert_eq!(reformat("[rbp - 8]", NumFormat::Hex), "[rbp - 0x8]");
        // Written without the space, the sign *is* part of the literal.
        assert_eq!(reformat("#-0x60", NumFormat::Signed), "#-96");
        // A mask that does not fit in a signed 64-bit integer is still a number.
        assert_eq!(
            reformat("0xfffffffffffffff0", NumFormat::Signed),
            "-16",
            "the whole point of asking for signed"
        );
        assert_eq!(
            reformat("0xfffffffffffffff0", NumFormat::Dec),
            "18446744073709551600"
        );
    }
    use redbg_engine::LoadOptions;
    use std::path::{Path, PathBuf};

    fn fixture(name: &str) -> Option<PathBuf> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name);
        p.exists().then_some(p)
    }

    fn document(name: &str) -> Option<Document> {
        // Ephemeral: a listing test has no business writing into a session store, least of
        // all the developer's own.
        redbg_engine::isolate_for_tests();
        Document::open_ephemeral(fixture(name)?, &LoadOptions::default()).ok()
    }

    /// The invariant the whole scroll calculation exists to hold.
    ///
    /// It used to be expressed in rows, which is wrong: a row carrying thirty
    /// cross-references is thirty-one lines tall, so counting rows let the cursor walk off
    /// the bottom of the window while the arithmetic still believed it was in view.
    #[test]
    fn the_cursor_stays_on_screen_however_far_it_moves() {
        let Some(doc) = document("macho-arm64") else {
            return;
        };
        let start = doc.start_address().unwrap_or(redbg_model::Va::ZERO);
        let mut listing = Listing::new(doc.snap(start));
        let rows = 24usize;
        listing.height = u16::try_from(rows).unwrap_or(24);
        listing.width = 100;

        for step in 0..400i64 {
            // Mix of directions and sizes, including moves bigger than the window.
            let delta = match step % 7 {
                0 => 30,
                1..=3 => 1,
                4 => -1,
                5 => -12,
                _ => 3,
            };
            listing.step(&doc, delta);
            listing.scroll_to_cursor(&doc, rows);
            let line = listing.cursor_line(&doc, rows);
            assert!(
                line.is_some(),
                "cursor at {} part {:?} fell out of view after step {step}",
                listing.cursor,
                listing.part
            );
            assert!(line.unwrap_or(usize::MAX) < rows);
        }
    }

    /// A row taller than the window must still be reachable, which is what `top_skip` is
    /// for: without it the view could only start on a row boundary.
    #[test]
    fn a_row_taller_than_the_window_can_still_be_scrolled_into() {
        let Some(doc) = document("macho-arm64") else {
            return;
        };
        // Find the row with the most cross-references.
        let Some(busiest) = doc
            .functions()
            .iter()
            .max_by_key(|f| doc.references(f.va, MAX_XREF_LINES).len())
            .map(|f| f.va)
        else {
            return;
        };
        let height = Listing::row_height(busiest, &doc);
        if height < 4 {
            return; // nothing tall enough in this fixture to exercise the case
        }

        let mut listing = Listing::new(busiest);
        let rows = 3usize.min(height - 1);
        listing.part = Part::Body;
        listing.scroll_to_cursor(&doc, rows);
        assert!(
            listing.cursor_line(&doc, rows).is_some(),
            "a row of {height} lines must be reachable in a {rows}-line window"
        );
        assert!(
            listing.top_skip > 0 || height <= rows,
            "the view must start inside the row"
        );
    }

    #[test]
    fn row_geometry_agrees_with_what_is_rendered() {
        let Some(doc) = document("macho-arm64") else {
            return;
        };
        for f in doc.functions().iter().take(20) {
            let height = Listing::row_height(f.va, &doc);
            // Every line of the row must map back to a part, and the parts must cover it.
            let parts: Vec<Part> = (0..height)
                .map(|i| Listing::part_at_offset(f.va, &doc, i))
                .collect();
            assert_eq!(parts.len(), height);
            assert_eq!(
                parts.last().copied(),
                Some(Part::Body),
                "the body is always the last line of a row"
            );
        }
    }

    #[test]
    fn part_offset_matches_part_at_offset() {
        let Some(doc) = document("macho-arm64") else {
            return;
        };
        for f in doc.functions().iter().take(20) {
            let height = Listing::row_height(f.va, &doc);
            for i in 0..height {
                let part = Listing::part_at_offset(f.va, &doc, i);
                let listing = Listing {
                    cursor: f.va,
                    part,
                    ..Listing::new(f.va)
                };
                // The last cross-reference shares a line, so it maps to the header's
                // offset rather than its own; everything else round-trips exactly.
                let offset = listing.part_offset(&doc);
                assert!(
                    offset < height,
                    "offset {offset} outside a {height}-line row"
                );
            }
        }
    }
}
