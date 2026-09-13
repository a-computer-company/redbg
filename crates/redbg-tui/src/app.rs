//! Application state and the event loop.
//!
//! The loop does three things: poll input, apply state changes, render (PLAN.md §3 Law 3).
//! It renders only when something actually changed, so an idle redbg uses no CPU — a TUI
//! that redraws unconditionally at 60 fps is the classic way to burn a core doing nothing.

use anyhow::Result;
use crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use redbg_engine::{Carving, Decompilations, Origin, Workspace};
use redbg_model::Va;
use std::time::{Duration, Instant};

use crate::listing::Listing;
use crate::menu::{Action, MenuBar, MenuState};
use crate::panel::{Panel, Tab};
use crate::settings::{Settings, SettingsDialog, ToolRow};
use crate::terminal::TerminalGuard;
use crate::theme::Theme;

/// Which pane has the keyboard.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Focus {
    Listing,
    Panel,
}

/// A transient prompt at the bottom of the screen.
/// What a prompt does when accepted.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PromptKind {
    #[default]
    Goto,
    Comment,
    Bookmark,
    Rename,
    /// Search the listing. Runs on Enter.
    Find,
    /// Narrow the panel tab on show. Runs on every keystroke.
    Filter,
}

#[derive(Clone, Debug, Default)]
pub struct Prompt {
    pub label: &'static str,
    pub input: String,
    pub error: Option<String>,
    pub kind: PromptKind,
    /// The address this prompt acts on, when it is not simply the cursor.
    pub subject: Option<Va>,
}

#[derive(Debug)]
pub struct App {
    workspace: Workspace,
    /// Listing state per document, so switching tabs resumes where you left off.
    views: Vec<Listing>,
    theme: Theme,
    listing: Listing,
    panel: Panel,
    focus: Focus,
    prompt: Option<Prompt>,
    help: bool,
    /// The last thing searched for, so `Ctrl-G` can find the next one without retyping it.
    last_find: String,
    /// Where the cursor has been, for `Esc` to walk back through.
    history: Vec<Va>,
    forward: Vec<Va>,
    message: Option<(String, bool)>,
    menu: MenuBar,
    /// Animation counter for scrolling text that does not fit its column.
    marquee: usize,
    decomp: Decompilations,
    carving: Carving,
    settings: Settings,
    settings_dialog: Option<SettingsDialog>,
    /// What binwalk found, when the dialog showing it is open.
    carve_dialog: Option<crate::carve::CarveDialog>,
    /// The instruction being edited, when one is.
    patch_dialog: Option<crate::patch::PatchDialog>,
    /// The assembler, discovered once rather than on every keystroke.
    assembler: redbg_engine::Assembler,
    /// Binaries opened recently, newest first, as the File menu shows them.
    recent: Vec<String>,
    /// Bytes this binary's session occupies, and when that was last counted.
    ///
    /// Cached: counting means walking a directory that can hold a Ghidra project and an
    /// extracted filesystem, and Law 3 says nothing blocks the render. It is refreshed on
    /// a timer rather than on every write, because the number only has to be roughly
    /// right and the writes that move it are the slow ones anyway.
    session_size: Option<u64>,
    session_size_at: Option<Instant>,
    tools: Vec<ToolRow>,
    quit: bool,
    dirty: bool,
}

impl App {
    pub fn new(workspace: Workspace) -> Self {
        let start = workspace.active().start_address().unwrap_or(Va::ZERO);
        let cursor = workspace.active().snap(start);
        Self {
            listing: Listing::new(cursor),
            views: vec![Listing::new(cursor)],
            workspace,
            panel: Panel::new(),
            last_find: String::new(),
            theme: Theme::dark(),
            focus: Focus::Listing,
            prompt: None,
            help: false,
            history: Vec::new(),
            forward: Vec::new(),
            message: None,
            menu: MenuBar::new(),
            marquee: 0,
            decomp: Decompilations::default(),
            carving: Carving::default(),
            settings: Settings::default(),
            settings_dialog: None,
            carve_dialog: None,
            patch_dialog: None,
            assembler: redbg_engine::Assembler::discover(),
            recent: Vec::new(),
            session_size: None,
            session_size_at: None,
            tools: survey_tools(),
            quit: false,
            dirty: true,
        }
    }

    pub const fn cursor(&self) -> Va {
        self.listing.cursor
    }

    /// Jump to `va`, recording where we came from so `Esc` can return.
    pub fn goto(&mut self, va: Va, record: bool) {
        if record {
            self.history.push(self.listing.cursor);
            self.forward.clear();
        }
        self.listing.cursor = self.workspace.active().snap_line(va);
        self.listing.ensure_visible();
        self.listing.part = crate::listing::Part::Body;
        self.dirty = true;
    }

    fn back(&mut self) {
        if let Some(prev) = self.history.pop() {
            self.forward.push(self.listing.cursor);
            self.listing.cursor = prev;
            self.listing.ensure_visible();
        } else {
            self.note("nothing to go back to", false);
        }
        self.dirty = true;
    }

    fn forward(&mut self) {
        if let Some(next) = self.forward.pop() {
            self.history.push(self.listing.cursor);
            self.listing.cursor = next;
            self.listing.ensure_visible();
        }
        self.dirty = true;
    }

    /// Switch to another open document, remembering where we were in this one.
    fn switch_document(&mut self, index: usize) {
        if index >= self.workspace.len() || index == self.workspace.active_index() {
            return;
        }
        if let Some(slot) = self.views.get_mut(self.workspace.active_index()) {
            *slot = self.listing;
        }
        self.workspace.switch(index);
        self.listing = self.views.get(index).copied().unwrap_or_else(|| {
            let start = self.workspace.active().start_address().unwrap_or(Va::ZERO);
            Listing::new(self.workspace.active().snap(start))
        });
        // Analysis and decompilation belong to a document, not to the window.
        self.decomp = Decompilations::default();
        self.carving = Carving::default();
        self.load_cached_pseudocode();
        self.apply_settings();
        self.note(self.workspace.breadcrumb(), false);
    }

    /// Scan the active document for embedded files, on a worker thread.
    ///
    /// Scanning a large file takes seconds; doing it inline would lock the interface for
    /// the duration, which from the outside looks exactly like the key doing nothing.
    fn carve(&mut self) {
        if self.carving.is_running() {
            self.note("already scanning", false);
            return;
        }
        let version = redbg_engine::provider_version("binwalk");
        // A scan already done for this binwalk does not need doing again.
        if let Some(cached) = self.workspace.active().cached_carve(&version) {
            let n = cached.len();
            self.carving.load_cached(cached);
            self.note(format!("binwalk: {n} embedded file(s), cached"), false);
            self.carve_dialog = Some(crate::carve::CarveDialog::new());
            return;
        }
        let binary = self.workspace.active().image().path().to_path_buf();
        let work = self.workspace.active().work_dir().join("carve");
        // Entropy is cheap and local, and it is what makes the findings legible.
        let entropy = self.workspace.active_mut().entropy().clone();
        self.carving.set_entropy(entropy);
        self.carving.start(binary, work);
        self.note("binwalk: scanning…", false);
        self.carve_dialog = Some(crate::carve::CarveDialog::new());
    }

    /// Extract what binwalk found and open each artifact as its own tab.
    fn extract(&mut self) {
        let parent = self.workspace.active_index();
        let files = match self.workspace.active().extract() {
            Ok(files) => files,
            Err(e) => {
                self.note(e.message().to_string(), true);
                return;
            }
        };
        if files.is_empty() {
            self.note("binwalk extracted nothing", false);
            return;
        }
        let mut opened = 0usize;
        for path in files {
            let what = path.file_name().map_or_else(
                || "artifact".to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            let origin = Origin::ExtractedFrom {
                parent,
                offset: 0,
                what,
            };
            if self
                .workspace
                .add(&path, &redbg_engine::LoadOptions::default(), origin)
                .is_ok()
            {
                self.views.push(Listing::new(
                    self.workspace.active().start_address().unwrap_or(Va::ZERO),
                ));
                opened += 1;
            }
        }
        if opened == 0 {
            // Carved payloads are often raw data with no recognisable header.
            self.note(
                "extracted files, but none could be loaded as a binary",
                true,
            );
            return;
        }
        let index = self.workspace.len() - 1;
        self.workspace.switch(parent);
        self.switch_document(index);
        self.note(format!("opened {opened} extracted file(s)"), false);
    }

    /// Push the settings into the widgets that render from them.
    fn apply_settings(&mut self) {
        self.listing.show_bytes = self.settings.show_bytes;
        self.listing.bytes_width = self.settings.bytes_width;
        self.listing.show_xrefs = self.settings.show_xrefs;
    }

    fn menu_state(&self) -> MenuState<'_> {
        MenuState {
            recent: &self.recent,
            show_bytes: self.settings.show_bytes,
            show_xrefs: self.settings.show_xrefs,
            show_comments: self.settings.show_comments,
            show_panel: self.settings.show_panel,
        }
    }

    fn run_action(&mut self, action: Action) {
        match action {
            Action::Quit => self.quit = true,
            Action::Settings => self.settings_dialog = Some(SettingsDialog::new()),
            Action::Carve => self.carve(),
            Action::Help => self.help = true,
            Action::ToggleBytes => {
                self.settings.show_bytes = !self.settings.show_bytes;
                self.apply_settings();
            }
            Action::ToggleXrefs => {
                self.settings.show_xrefs = !self.settings.show_xrefs;
                self.apply_settings();
            }
            Action::ToggleComments => {
                self.settings.show_comments = !self.settings.show_comments;
            }
            Action::TogglePanel => self.settings.show_panel = !self.settings.show_panel,
            Action::ShowPanel(i) => {
                self.panel.select(i);
                self.focus = Focus::Panel;
            }
            Action::Open => self.note("opening another binary is not wired up yet", false),
            Action::OpenRecent(i) => self.open_recent(i),
            Action::SaveSession => self.report_saved(),
            Action::About => self.note(
                concat!(
                    "redbg ",
                    env!("CARGO_PKG_VERSION"),
                    " — a terminal reverse engineering workbench"
                ),
                false,
            ),
        }
    }

    /// The cross-reference the listing has highlighted, if any.
    fn selected_xref(&self) -> Option<Va> {
        self.listing.selected_xref(self.workspace.active())
    }

    /// Start a decompilation, and show the Pseudocode tab so progress is visible.
    fn decompile(&mut self) {
        if self.decomp.is_running() {
            self.note("already decompiling", false);
            return;
        }
        let name = crate::settings::DECOMPILERS
            .get(self.settings.decompiler)
            .copied()
            .unwrap_or("ghidra");
        match redbg_engine::provider_by_name(name) {
            Ok(provider) => {
                let work = self.workspace.active().work_dir().join("decompiler");
                // For a universal binary this is the selected slice, not the fat file: a
                // decompiler handed the whole thing analyses whichever half it likes.
                let binary = match self.workspace.active().decompiler_input(&work) {
                    Ok(path) => path,
                    Err(e) => {
                        self.note(e.message().to_string(), true);
                        return;
                    }
                };
                self.decomp.start(binary, work, provider);
                self.note(
                    format!("{name}: analysing — this takes a few seconds"),
                    false,
                );
            }
            // Law 9: the configured provider or an error, never a quiet substitution.
            Err(e) => self.note(e.message().to_string(), true),
        }
    }

    /// `p`: decompile, and go and look at it.
    fn decompile_here(&mut self) {
        self.decompile();
        self.panel.show(crate::panel::Tab::Pseudocode);
        self.focus = Focus::Panel;
    }

    /// Start decompiling straight away, if that is what the user asked for.
    ///
    /// Only when there is nothing cached: the whole reason this is worth having is that
    /// the result is kept, so on the second open the pane is already full and there is
    /// nothing to run. It does not take the focus either — the user opened a binary to
    /// read it, not to watch a pane think.
    fn decompile_on_open(&mut self) {
        if !self.settings.decompile_on_open || !self.decomp.is_empty() {
            return;
        }
        self.decompile();
    }

    /// Load whatever this document decompiled in an earlier session.
    ///
    /// Decompilation is deterministic for a fixed binary and tool version, so a second
    /// session should never pay for it again.
    fn load_cached_pseudocode(&mut self) {
        let name = crate::settings::DECOMPILERS
            .get(self.settings.decompiler)
            .copied()
            .unwrap_or("ghidra");
        let version = redbg_engine::provider_version(name);
        let cached = self.workspace.active().cached_pseudocode(name, &version);
        if !cached.is_empty() {
            let count = cached.len();
            self.decomp
                .load_cached(cached, Box::leak(name.to_string().into_boxed_str()));
            self.note(format!("{count} cached decompilation(s)"), false);
        }
    }

    /// Write finished carve results to the session store.
    fn persist_carve(&mut self) {
        let Some(findings) = self.carving.findings().map(<[_]>::to_vec) else {
            return;
        };
        let version = redbg_engine::provider_version("binwalk");
        if let Err(e) = self.workspace.active_mut().cache_carve(&version, &findings) {
            self.note(format!("could not cache the scan: {}", e.message()), true);
        }
    }

    /// Write finished decompilations to the session store.
    fn persist_pseudocode(&mut self) {
        if self.decomp.is_empty() {
            return;
        }
        let name = crate::settings::DECOMPILERS
            .get(self.settings.decompiler)
            .copied()
            .unwrap_or("ghidra");
        let version = redbg_engine::provider_version(name);
        let entries = self.decomp.entries();
        let count = entries.len();
        match self
            .workspace
            .active_mut()
            .cache_pseudocode(name, &version, &entries)
        {
            // Say it landed. The alternative — silence — reads the same as the failure
            // that had this cache broken on every session older than one schema change.
            Ok(()) => self.note(format!("cached {count} decompilation(s)"), false),
            Err(e) => self.note(format!("could not cache: {}", e.message()), true),
        }
    }

    /// What `n` renames: the thing the cursor refers to, not the line it sits on.
    ///
    /// On `b.gt loc_1000009b0` the interesting name is the *target*, not the branch. That
    /// is how the name in the operand changes, and how every other reference to that
    /// location changes with it — renaming the branch instruction itself would put a name
    /// on an address nothing displays.
    ///
    /// On a header, or an instruction that refers to nothing, it is the cursor's own
    /// address.
    fn rename_target(&mut self) -> Va {
        let cursor = self.listing.cursor;
        if self.listing.part == crate::listing::Part::Header {
            return cursor;
        }
        if let Some(va) = self.listing.selected_xref(self.workspace.active()) {
            return va;
        }
        let referenced = self
            .listing
            .instruction_at_cursor(self.workspace.active_mut())
            .and_then(|insn| {
                insn.flow
                    .target()
                    .or_else(|| insn.refs.first().map(|r| r.to))
            });
        referenced.unwrap_or(cursor)
    }

    /// Is anything on screen animating?
    ///
    /// Only the carve dialog scrolls text, and only when a description is too long for its
    /// column. Polling on a timer for anything else would burn a core to redraw a static
    /// screen.
    const fn needs_animation(&self) -> bool {
        self.carve_dialog.is_some()
    }

    /// Delete the mark selected in the Marks panel.
    fn delete_selected_mark(&mut self) {
        if self.panel.tab() != crate::panel::Tab::Marks {
            return;
        }
        let Some((va, kind)) = self.panel.selected_mark(self.workspace.active()) else {
            return;
        };
        self.workspace.active_mut().remove_mark(va, kind);
        self.note(format!("removed {} at {va}", kind.as_str()), false);
    }

    /// Reapply the last undone change.
    fn redo(&mut self) {
        match self.workspace.active_mut().redo() {
            Some(what) => self.note(what, false),
            None => self.note("nothing to redo", false),
        }
    }

    /// Undo the last annotation change.
    fn undo(&mut self) {
        match self.workspace.active_mut().undo() {
            Some(what) => self.note(what, false),
            None => self.note("nothing to undo", false),
        }
    }

    /// Swap a renamed thing back to what redbg called it, and back again.
    ///
    /// Neither name is lost and no undo history is spent, because looking at the original
    /// is something you do while deciding whether the rename was right.
    /// Answer "is my work safe?" — the only thing a save command is ever really asked.
    ///
    /// There is nothing to save: every mark is written to the session database as it is
    /// made, and the decompilation and carve caches with it (Law 8). Rather than leave a
    /// menu item that does nothing, it says so and names the directory, which is what a
    /// user actually wants at that moment.
    fn report_saved(&mut self) {
        match self.workspace.active().session_dir() {
            Some(dir) => {
                let dir = dir.display().to_string();
                self.note(format!("already saved — {dir}"), false);
            }
            None => self.note(
                "this binary has no session: annotations last only until you quit",
                true,
            ),
        }
    }

    fn swap_name_here(&mut self) {
        // A patched line has two versions of itself, and that is the more specific thing
        // `z` could mean here.
        let here = self.listing.cursor;
        if let Some(patched) = self.workspace.active_mut().swap_patch(here) {
            self.note(
                if patched {
                    "back to the patch"
                } else {
                    "back to the original"
                },
                false,
            );
            return;
        }
        let va = self.rename_target();
        match self.workspace.active_mut().swap_name(va) {
            Some(now) => self.note(format!("now {now}"), false),
            None => self.note("nothing renamed here to swap", false),
        }
    }

    /// Rename what the cursor refers to.
    ///
    /// Pre-filled with the current name so an edit is an edit rather than retyping, and
    /// clearing the box removes the rename and restores what redbg called it. The prompt
    /// says which address is being renamed, because it is not always the line you are on.
    fn rename_here(&mut self) {
        let va = self.rename_target();
        let current = self
            .workspace
            .active()
            .name_at(va)
            .map_or_else(String::new, ToString::to_string);
        self.prompt = Some(Prompt {
            label: "rename",
            input: current,
            error: None,
            kind: PromptKind::Rename,
            subject: Some(va),
        });
    }

    /// Bookmark the current line, or remove the bookmark that is there.
    ///
    /// Creating one opens a note box pre-filled with whatever the address is already
    /// called, so Enter alone still gives a useful entry while leaving room to say why it
    /// matters.
    fn bookmark_here(&mut self) {
        let va = self.listing.cursor;
        if self.workspace.active().marks().has_bookmark(va) {
            self.workspace
                .active_mut()
                .remove_mark(va, redbg_model::MarkKind::Bookmark);
            self.note("bookmark removed", false);
            return;
        }
        let default = self
            .workspace
            .active()
            .name_at(va)
            .map_or_else(|| format!("{va}"), ToString::to_string);
        self.prompt = Some(Prompt {
            label: "bookmark",
            input: default,
            error: None,
            kind: PromptKind::Bookmark,
            subject: None,
        });
    }

    /// Open the comment editor, pre-filled with any comment already here.
    fn edit_comment_here(&mut self) {
        let existing = self
            .workspace
            .active()
            .marks()
            .comment(self.listing.cursor)
            .unwrap_or_default()
            .to_string();
        self.prompt = Some(Prompt {
            label: "comment",
            input: existing,
            error: None,
            kind: PromptKind::Comment,
            subject: None,
        });
    }

    /// How many matches one find collects. Enough to say "23 more", few enough that a
    /// query matching everything does not turn into a long scan on a keystroke.
    const FIND_LIMIT: usize = 256;

    /// How many recent binaries to keep. Long enough to find last week's, short enough
    /// that the menu stays a menu.
    const RECENT_KEPT: usize = 12;

    /// Run a search over the listing and go to the first match after the cursor.
    ///
    /// The engine does the searching (Law 1): `redbg search -q …` reaches exactly this.
    /// The scan wraps, so a search begun half-way down still finds what is above it, and
    /// repeating it walks through the matches rather than sitting on the first.
    fn run_find(&mut self, text: &str) -> std::result::Result<(), String> {
        let query = redbg_engine::Query::parse(text).map_err(|e| e.message().to_string())?;
        // Start one instruction on, so pressing find again advances instead of finding the
        // match the cursor is already sitting on.
        let cursor = self.listing.cursor;
        let doc = self.workspace.active_mut();
        let from = doc.next_instruction(cursor).unwrap_or(cursor);
        let found = doc
            .search(&query, from, Self::FIND_LIMIT)
            .map_err(|e| e.message().to_string())?;
        let Some(first) = found.hits.first().map(|h| h.va) else {
            self.note(format!("no match for {text:?}"), true);
            return Ok(());
        };
        self.last_find = text.to_string();
        let more = found.hits.len().saturating_sub(1);
        self.goto(first, true);
        self.note(
            if more == 0 {
                format!("{text}: one match")
            } else if found.truncated {
                format!("{text}: {more}+ more — Ctrl-G for the next")
            } else {
                format!("{text}: {more} more — Ctrl-G for the next")
            },
            false,
        );
        Ok(())
    }

    /// Repeat the last search from wherever the cursor is now.
    fn find_next(&mut self) {
        if self.last_find.is_empty() {
            self.note("nothing to find again — Ctrl-F starts a search", true);
            return;
        }
        let text = self.last_find.clone();
        if let Err(e) = self.run_find(&text) {
            self.note(e, true);
        }
    }

    /// Open the find box for whichever pane has focus.
    fn open_find(&mut self) {
        if self.focus == Focus::Panel {
            if !self.panel.filterable() {
                self.note(
                    "the hex view is a window onto memory, not a list to filter",
                    true,
                );
                return;
            }
            self.prompt = Some(Prompt {
                label: "filter",
                // Seeded with the filter already on this tab, so Ctrl-F is how you edit it
                // as well as how you start it.
                input: self.panel.filter().to_string(),
                error: None,
                kind: PromptKind::Filter,
                subject: None,
            });
        } else {
            self.prompt = Some(Prompt {
                label: "find",
                input: self.last_find.clone(),
                error: None,
                kind: PromptKind::Find,
                subject: None,
            });
        }
        self.dirty = true;
    }

    fn panel_move(&mut self, delta: i64) {
        let cursor = self.listing.cursor;
        self.panel
            .move_selection(self.workspace.active(), cursor, delta);
        self.follow_pseudocode();
    }

    /// Keep the listing on the instruction the highlighted line of C came from.
    ///
    /// The other half of the rule the pseudocode pane follows: whichever pane has focus
    /// leads and the other follows, so the two never chase each other.
    fn follow_pseudocode(&mut self) {
        if self.focus != Focus::Panel || self.panel.tab() != Tab::Pseudocode {
            return;
        }
        // On a reference, put the listing on the same reference of the same function, so
        // walking them in one pane walks them in the other.
        if let Some(i) = self.panel.xref_selection() {
            if let Some(va) = self.panel.xref_subject() {
                self.goto(va, false);
                self.listing.part = crate::listing::Part::Xref(i);
                // `goto` scrolled for the body line; the reference sits several lines
                // above it and has to be brought on screen in its own right.
                self.listing.ensure_visible();
                self.panel.mark_synced(self.listing.cursor);
            }
            return;
        }
        let Ok(line) = u32::try_from(self.panel.selected()) else {
            return;
        };
        // A line with no address — a brace, a declaration — leaves the listing alone
        // rather than guessing at one.
        let Some(&addr) = self
            .decomp
            .covering(self.listing.cursor.raw())
            .and_then(|d| d.addrs_for(line).first())
        else {
            return;
        };
        self.goto(Va(addr), false);
        self.panel.mark_synced(self.listing.cursor);
    }

    fn note(&mut self, text: impl Into<String>, is_error: bool) {
        self.message = Some((text.into(), is_error));
    }

    /// Put a value on the system clipboard.
    ///
    /// Exactly what is on screen, minus the assembler's own punctuation: `#0xb00b` is the
    /// architecture writing an immediate, and nothing outside a disassembler wants the
    /// hash.
    fn copy_value(&mut self, value: &str) {
        let text = value.trim_start_matches('#').to_string();
        match crate::clipboard::copy(&text) {
            Ok(_) => self.note(format!("copied {text}"), false),
            Err(e) => self.note(e, true),
        }
    }

    /// Open a binary from the Recent list, in a new tab.
    fn open_recent(&mut self, index: usize) {
        let Some(path) = self.recent.get(index).cloned() else {
            return;
        };
        let options = redbg_engine::LoadOptions::default();
        match self
            .workspace
            .add(&path, &options, redbg_engine::Origin::File)
        {
            Ok(index) => {
                self.switch_document(index);
                self.remember_recent();
            }
            Err(e) => self.note(e.message().to_string(), true),
        }
    }

    /// How often to recount the session directory.
    const SESSION_SIZE_EVERY: Duration = Duration::from_secs(3);

    /// Recount the session's size, if it has been long enough.
    ///
    /// Called from the event loop rather than the header: a directory walk belongs nowhere
    /// near a render (Law 3), and the number only has to be roughly right.
    fn refresh_session_size(&mut self) {
        let due = self
            .session_size_at
            .is_none_or(|at| at.elapsed() >= Self::SESSION_SIZE_EVERY);
        if !due {
            return;
        }
        self.session_size_at = Some(Instant::now());
        let next = self.workspace.active().session_size();
        if next != self.session_size {
            self.session_size = next;
            self.dirty = true;
        }
    }

    /// Put the open binaries at the top of the recent list, and read it back.
    ///
    /// Read back rather than assumed: the file is the shared one, so another redbg may
    /// have written to it since, and the menu should show what is actually there.
    fn remember_recent(&mut self) {
        let Ok(store) = redbg_engine::Store::discover() else {
            return;
        };
        let path = self.workspace.active().image().path().to_path_buf();
        let _ = store.remember_recent(&path, Self::RECENT_KEPT);
        self.recent = store
            .recent(Self::RECENT_KEPT)
            .into_iter()
            .map(|p| p.display().to_string())
            .collect();
    }

    /// Space on an instruction: open it for editing.
    fn edit_instruction(&mut self) {
        if self.focus != Focus::Listing {
            return;
        }
        let va = self.listing.cursor;
        let doc = self.workspace.active_mut();
        let Some(insn) = doc
            .disassemble(va, 1)
            .ok()
            .and_then(|i| i.into_iter().next())
        else {
            self.note("there is no instruction here to edit", true);
            return;
        };
        let text = format!("{} {}", insn.mnemonic, insn.operands);
        self.patch_dialog = Some(crate::patch::PatchDialog::new(
            va,
            text.trim(),
            usize::from(insn.len),
        ));
    }

    /// Assemble what has been typed, without writing anything.
    ///
    /// Run on every frame the dialog is open, so the bytes and their disassembly are on
    /// screen before Enter commits them. Editing a binary blind is how binaries get broken.
    fn preview_patch(&self) -> crate::patch::Preview {
        use crate::patch::Preview;
        let Some(dialog) = &self.patch_dialog else {
            return Preview::Empty;
        };
        if dialog.input.trim().is_empty() {
            return Preview::Empty;
        }
        let doc = self.workspace.active();
        // Hex first: it is unambiguous, and it works with no toolchain at all.
        let bytes = if let Some(bytes) = redbg_engine::parse_hex(&dialog.input) {
            bytes
        } else {
            let work = doc.work_dir().join("assemble");
            match self
                .assembler
                .assemble(doc.arch(), &dialog.input, dialog.va.raw(), &work)
            {
                Ok(bytes) => bytes,
                Err(e) => return Preview::Bad(e.message().to_string()),
            }
        };
        // An assembler picks the shortest encoding that reaches, so a branch retyped as
        // itself can come back shorter than the one it replaces. Filling the rest with nops
        // is the only thing it could sensibly mean — and the padded bytes are on screen
        // before Enter, so it is visible rather than done behind the user's back.
        let bytes = match pad_to(bytes, dialog.room, doc.arch()) {
            Ok(bytes) => bytes,
            Err(why) => return Preview::Bad(why),
        };
        Preview::Ready(bytes.clone(), self.disassemble_preview(&bytes, dialog.va))
    }

    /// What the typed bytes read back as, so the user sees what they are committing.
    fn disassemble_preview(&self, bytes: &[u8], va: Va) -> String {
        self.workspace
            .active()
            .preview(bytes, va)
            .unwrap_or_else(|| "(does not decode)".to_string())
    }

    /// Enter in the edit dialog: write the bytes.
    fn write_patch(&mut self) {
        use crate::patch::Preview;
        let Preview::Ready(bytes, text) = self.preview_patch() else {
            // Enter on something that will not assemble leaves the dialog open with the
            // reason still on it, rather than closing and losing what was typed.
            return;
        };
        let Some(dialog) = self.patch_dialog.take() else {
            return;
        };
        let was = dialog.original.clone();
        let doc = self.workspace.active_mut();
        if let Err(e) = doc.patch(dialog.va, &bytes) {
            self.note(e.message().to_string(), true);
            return;
        }
        // A patch that does not say what it replaced is a trap for the next reader — who
        // is usually the same person, later.
        doc.set_mark(
            dialog.va,
            redbg_model::MarkKind::Comment,
            format!("was {was}"),
        );
        self.note(format!("patched: {text}"), false);
    }

    /// Read the selected operand's number another way.
    ///
    /// The encoding says `0xb00b` because that is what the bits are; what they *mean* is
    /// a length, a character, a flag word or a float depending on what the code does with
    /// them, and only the reader knows which. The choice is written down with the rest of
    /// the session's annotations, so it survives the next open.
    fn cycle_operand_format(&mut self) {
        let crate::listing::Part::Operand(index) = self.listing.part else {
            self.note("select an operand with \u{2190} first", true);
            return;
        };
        if self
            .listing
            .selected_value(self.workspace.active_mut())
            .is_none()
        {
            // Cycling a format that changes nothing on screen looks like a broken key.
            self.note("this operand has no number to reinterpret", true);
            return;
        }
        let va = self.listing.cursor;
        let format = self.workspace.active_mut().cycle_number_format(va, index);
        self.note(
            format!("operand {} as {}", index + 1, format.as_str()),
            false,
        );
    }

    /// Enter on a selected operand: go to whatever that operand points at.
    ///
    /// For a register, that is the instruction that last wrote it — "what set this" is the
    /// question a register in an operand actually raises. For anything else it is the
    /// reference on the line, which is what Enter on the row would have done.
    fn follow_operand(&mut self) {
        let cursor = self.listing.cursor;
        let doc = self.workspace.active_mut();
        let Some(text) = self.listing.selected_operand(doc) else {
            return;
        };
        // A memory operand names its base register inside brackets; the register is the
        // part worth chasing, so look for one anywhere in the text.
        let used = doc.registers_at(cursor);
        let reg = used.as_ref().and_then(|used| {
            text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .find(|word| !word.is_empty() && used.mentions(word))
                .map(ToString::to_string)
        });
        let Some(reg) = reg else {
            // Not a register. A literal is a value the user is looking at and probably
            // wants elsewhere — in whatever form they have just cycled it into. Anything
            // else is a name, and the line's reference is the answer.
            match self.listing.selected_value(self.workspace.active_mut()) {
                Some(value) => self.copy_value(&value),
                None => self.follow(),
            }
            return;
        };
        let found = doc.last_write_to(&reg, cursor);
        let arch = doc.arch();
        match found {
            Some(va) => {
                self.goto(va, true);
                self.note(format!("{reg} last set here"), false);
            }
            None if used.is_none() => self.note(
                format!("redbg cannot read {} operands yet", arch.as_str()),
                true,
            ),
            None => self.note(
                format!("nothing in this function sets {reg} before here"),
                true,
            ),
        }
    }

    /// Follow the reference under the cursor.
    fn follow(&mut self) {
        let Some(insn) = self
            .listing
            .instruction_at_cursor(self.workspace.active_mut())
        else {
            return;
        };
        let target = insn
            .flow
            .target()
            .or_else(|| insn.refs.first().map(|r| r.to));
        match target {
            Some(va)
                if self
                    .workspace
                    .active()
                    .image()
                    .sections
                    .iter()
                    .any(|s| s.contains(va)) =>
            {
                self.goto(va, true);
            }
            Some(va) => self.note(format!("{va} is outside this image"), true),
            None => self.note("no reference on this line", false),
        }
    }
}

/// Run the TUI until the user quits.
pub fn run(workspace: Workspace) -> Result<()> {
    let mut app = App::new(workspace);
    // The configuration file is where a preference goes to survive a restart; the dialog
    // edits it for this session only. A file that will not parse is reported rather than
    // ignored — a setting the user believes is in effect but is not is worse than none.
    match redbg_engine::Config::load() {
        Ok(config) => {
            app.settings = crate::settings::Settings::from_config(&config);
            app.apply_settings();
        }
        Err(e) => app.note(format!("config: {}", e.message()), true),
    }
    app.load_cached_pseudocode();
    app.decompile_on_open();
    app.remember_recent();
    let mut guard = TerminalGuard::enter(true)?;
    let backend = CrosstermBackend::new(std::io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let result = event_loop(&mut terminal, &mut app);
    guard.leave();
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
) -> Result<()> {
    while !app.quit {
        if app.dirty {
            terminal.draw(|frame| draw(frame, app))?;
            app.dirty = false;
        }
        // A running decompilation needs the clock to advance so its elapsed time updates;
        // otherwise the loop only wakes on input, which costs nothing when idle.
        // Background workers report in here; a running one also keeps the clock visible.
        app.refresh_session_size();
        if app.decomp.poll() | app.carving.poll() {
            // A finished run is worth keeping: decompiling is the slowest thing redbg does,
            // and its result does not change for a fixed binary and tool version.
            app.persist_pseudocode();
            app.persist_carve();
            app.dirty = true;
        }
        if app.decomp.is_running() || app.carving.is_running() {
            app.dirty = true;
        }
        // Scrolling text needs the clock; everything else only needs input. An idle redbg
        // showing nothing animated still costs nothing.
        let animating = app.needs_animation();
        let timeout = if animating {
            Duration::from_millis(120)
        } else {
            Duration::from_millis(250)
        };
        if event::poll(timeout)? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => on_key(app, key),
                Event::Mouse(m) => on_mouse(app, m),
                Event::Resize(_, _) => app.dirty = true,
                _ => {}
            }
        } else if animating {
            app.marquee = app.marquee.wrapping_add(1);
            app.dirty = true;
        }
    }
    Ok(())
}

fn on_key(app: &mut App, key: KeyEvent) {
    app.dirty = true;
    // Modal layers consume input in the order they are stacked.
    if app.settings_dialog.is_some() {
        settings_key(app, key);
        return;
    }
    if app.carve_dialog.is_some() {
        carve_key(app, key);
        return;
    }
    if app.patch_dialog.is_some() {
        patch_key(app, key);
        return;
    }
    if app.menu.is_open() {
        menu_key(app, key);
        return;
    }
    // A prompt swallows input until it is dismissed.
    if app.prompt.is_some() {
        // A filter is typed while watching the list behind it, so the keys that move
        // through that list are not the input's to swallow: they hand focus back and act.
        // Everything else about the filter stays exactly as it was, including the text.
        if leaves_the_filter(app, key.code) {
            app.prompt = None;
        } else {
            prompt_key(app, key);
            return;
        }
    }
    if app.help {
        app.help = false;
        return;
    }
    app.message = None;

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Char('q') => app.quit = true,
        // Ctrl-C stays quit. A terminal program that will not die on Ctrl-C is a terminal
        // program you have to go and kill from somewhere else.
        KeyCode::Char('c') if ctrl => app.quit = true,
        KeyCode::Char('b') if ctrl => app.carve(),
        KeyCode::Char('?') => app.help = true,
        KeyCode::F(n @ 1..=4) => app.menu.open_menu(usize::from(n) - 1),
        KeyCode::F(12) => app.settings_dialog = Some(SettingsDialog::new()),
        KeyCode::Char('\\') => {
            app.settings.show_panel = !app.settings.show_panel;
        }
        // Tab moves between the two windows. Cross-references are walked with ← and →,
        // which is where the hand already is when reading a line.
        KeyCode::Tab | KeyCode::BackTab => {
            app.focus = if app.focus == Focus::Listing {
                Focus::Panel
            } else {
                Focus::Listing
            };
        }
        KeyCode::Char(c @ '1'..='9') => {
            app.panel.select(c as usize - '1' as usize);
            app.focus = Focus::Panel;
        }
        KeyCode::Char(']') => app.panel.next_tab(),
        KeyCode::Char('[') => app.panel.prev_tab(),
        KeyCode::Char('f') if ctrl => app.open_find(),
        KeyCode::Char('s') if ctrl => app.report_saved(),
        // Ctrl-G rather than `n`, which already renames. Cmd-F and Cmd-G never reach a
        // terminal program on macOS — the terminal itself takes them.
        KeyCode::Char('g') if ctrl => app.find_next(),
        KeyCode::Char('g') => {
            // Pre-filled with where we are, so `+ 0x10` is the whole interaction.
            let here = format!("{:#x}", app.listing.cursor.raw());
            app.prompt = Some(Prompt {
                label: "goto",
                input: here,
                error: None,
                kind: PromptKind::Goto,
                subject: None,
            });
        }
        KeyCode::Char('e') => {
            if let Some(entry) = app.workspace.active().start_address() {
                app.goto(entry, true);
            }
        }
        // The modified forms have to come first, or the bare letter swallows them.
        KeyCode::Char('n') if ctrl => {
            let next = (app.workspace.active_index() + 1) % app.workspace.len();
            app.switch_document(next);
        }
        KeyCode::Char('p') if ctrl => {
            let count = app.workspace.len();
            let prev = (app.workspace.active_index() + count - 1) % count;
            app.switch_document(prev);
        }
        KeyCode::Char('p') => app.decompile_here(),
        KeyCode::Char('E') => app.extract(),
        KeyCode::Char('b') => app.bookmark_here(),
        KeyCode::Char('n') => app.rename_here(),
        // Swap a rename with the name it replaced; neither is lost.
        // Shift arrives either as an uppercase Z or as the modifier, depending on the
        // terminal, so both spellings mean redo.
        KeyCode::Char('Z') if ctrl => app.redo(),
        KeyCode::Char('z') if ctrl && key.modifiers.contains(KeyModifiers::SHIFT) => app.redo(),
        KeyCode::Char('z') if ctrl => app.undo(),
        KeyCode::Char('z') => app.swap_name_here(),
        KeyCode::Char(';') => app.edit_comment_here(),
        KeyCode::Char('t') => app.cycle_operand_format(),
        KeyCode::Char(' ') => app.edit_instruction(),
        KeyCode::Enter => on_enter(app),
        KeyCode::Esc | KeyCode::Backspace => on_escape(app),
        KeyCode::Char('i') if ctrl => app.forward(),
        _ => movement(app, key),
    }
}

/// Enter means "go to the thing this row is about", whatever the focused pane is showing.
fn on_enter(app: &mut App) {
    if app.focus == Focus::Panel {
        let cursor = app.listing.cursor;
        if let Some(va) = app.panel.selected_address(app.workspace.active(), cursor) {
            app.goto(va, true);
            app.focus = Focus::Listing;
        } else if app.panel.tab().selects_rows() {
            // Silence here reads as a broken key. Say why there is nowhere to go.
            app.note("this row has no address to jump to", true);
        }
    } else if let Some(va) = app.selected_xref() {
        // Enter on a highlighted cross-reference jumps to it.
        app.goto(va, true);
    } else if matches!(app.listing.part, crate::listing::Part::Operand(_)) {
        app.follow_operand();
    } else {
        app.follow();
    }
}

/// Esc unwinds one layer: a filter, then the panel focus, then the navigation history.
fn on_escape(app: &mut App) {
    // A filter survives the input box closing, so Esc has to be what takes it away —
    // otherwise a narrowed tab has no obvious way back.
    if app.focus == Focus::Panel && !app.panel.filter().is_empty() {
        app.panel.clear_filter();
        app.note("filter cleared", false);
    } else if app.focus == Focus::Panel {
        app.focus = Focus::Listing;
    } else {
        app.back();
    }
}

fn movement(app: &mut App, key: KeyEvent) {
    let page = i64::from(app.listing.height.max(1)).saturating_sub(2);
    match app.focus {
        Focus::Listing => match key.code {
            KeyCode::Down | KeyCode::Char('j') => app.listing.step(app.workspace.active(), 1),
            KeyCode::Up | KeyCode::Char('k') => app.listing.step(app.workspace.active(), -1),
            KeyCode::PageDown => app.listing.step(app.workspace.active(), page),
            KeyCode::PageUp => app.listing.step(app.workspace.active(), -page),
            // Right steps into the cross-references of this line; up and down then move
            // between them, and left comes back to the instruction.
            // The row reads left to right: operands, the instruction, its
            // cross-references. Both arrows walk that one axis.
            KeyCode::Right => {
                if !app.listing.step_operand(app.workspace.active_mut(), 1) {
                    app.listing.enter_xrefs(app.workspace.active());
                }
            }
            KeyCode::Left => {
                if app.listing.leave_xrefs(app.workspace.active()) {
                    return;
                }
                if !app.listing.step_operand(app.workspace.active_mut(), -1) {
                    app.listing.enter_operands(app.workspace.active_mut());
                }
            }
            KeyCode::Home => {
                if let Some(first) = app.workspace.active().index().select(0) {
                    app.goto(first, true);
                }
            }
            KeyCode::End => {
                let total = app.workspace.active().index().total();
                if let Some(last) = total
                    .checked_sub(1)
                    .and_then(|k| app.workspace.active().index().select(k))
                {
                    app.goto(last, true);
                }
            }
            _ => {}
        },
        Focus::Panel => match key.code {
            KeyCode::Down | KeyCode::Char('j') => app.panel_move(1),
            KeyCode::Up | KeyCode::Char('k') => app.panel_move(-1),
            KeyCode::PageDown => app.panel_move(page),
            KeyCode::PageUp => app.panel_move(-page),
            // The same gesture as in the listing: right steps into this function's
            // cross-references, left comes back to the code.
            KeyCode::Right => {
                if app.panel.enter_xrefs() {
                    app.follow_pseudocode();
                }
            }
            KeyCode::Left => {
                if app.panel.leave_xrefs() {
                    app.follow_pseudocode();
                }
            }
            // Delete the selected annotation. Removing a rename restores whatever redbg
            // called the address before it.
            KeyCode::Char('d') | KeyCode::Delete => app.delete_selected_mark(),
            KeyCode::Home => app.panel_move(i64::MIN / 2),
            KeyCode::End => app.panel_move(i64::MAX / 2),
            _ => {}
        },
    }
}

/// Does this key take focus out of the filter input rather than type into it?
fn leaves_the_filter(app: &App, code: KeyCode) -> bool {
    app.prompt
        .as_ref()
        .is_some_and(|p| p.kind == PromptKind::Filter)
        && matches!(
            code,
            KeyCode::Up
                | KeyCode::Down
                | KeyCode::PageUp
                | KeyCode::PageDown
                | KeyCode::Home
                | KeyCode::End
                | KeyCode::Enter
                | KeyCode::Tab
                | KeyCode::BackTab
        )
}

fn prompt_key(app: &mut App, key: KeyEvent) {
    let Some(prompt) = app.prompt.as_mut() else {
        return;
    };
    match key.code {
        KeyCode::Esc => {
            // Esc out of a filter undoes it. Enter is what keeps it.
            if prompt.kind == PromptKind::Filter {
                app.panel.clear_filter();
            }
            app.prompt = None;
        }
        KeyCode::Enter => {
            let text = prompt.input.clone();
            let subject = prompt.subject;
            match prompt.kind {
                PromptKind::Goto => match app.workspace.active().resolve(&text) {
                    Ok(va) => {
                        app.prompt = None;
                        if app.workspace.active().is_mapped(va) {
                            app.goto(va, true);
                        } else {
                            // An address that resolved but is not in the image would show
                            // an empty listing and no reason why.
                            app.note(format!("{va} is not mapped in this binary"), true);
                        }
                    }
                    // Keep the dialog open on failure so the typing is not lost.
                    Err(e) => prompt.error = Some(e.message().to_string()),
                },
                PromptKind::Rename => {
                    let va = subject.unwrap_or(app.listing.cursor);
                    app.prompt = None;
                    let cleared = text.trim().is_empty();
                    app.workspace.active_mut().rename(va, text);
                    app.note(if cleared { "name cleared" } else { "renamed" }, false);
                }
                PromptKind::Bookmark => {
                    let va = app.listing.cursor;
                    app.prompt = None;
                    let label = if text.trim().is_empty() {
                        format!("{va}")
                    } else {
                        text
                    };
                    app.workspace
                        .active_mut()
                        .set_mark(va, redbg_model::MarkKind::Bookmark, label);
                    app.note("bookmarked", false);
                }
                // Enter never reaches here for a filter: it is one of the keys that hands
                // focus back to the list, where it picks the selected row.
                PromptKind::Filter => app.prompt = None,
                PromptKind::Find => match app.run_find(&text) {
                    Ok(()) => app.prompt = None,
                    // Keep the dialog open on a bad pattern so the typing is not lost.
                    Err(e) => {
                        if let Some(prompt) = app.prompt.as_mut() {
                            prompt.error = Some(e);
                        }
                    }
                },
                PromptKind::Comment => {
                    let va = app.listing.cursor;
                    app.prompt = None;
                    if text.trim().is_empty() {
                        app.workspace
                            .active_mut()
                            .remove_mark(va, redbg_model::MarkKind::Comment);
                        app.note("comment removed", false);
                    } else {
                        app.workspace.active_mut().set_mark(
                            va,
                            redbg_model::MarkKind::Comment,
                            text,
                        );
                        app.note("comment saved", false);
                    }
                }
            }
        }
        KeyCode::Backspace => {
            prompt.input.pop();
            prompt.error = None;
            live_filter(app);
        }
        KeyCode::Char(c) => {
            prompt.input.push(c);
            prompt.error = None;
            live_filter(app);
        }
        _ => {}
    }
}

/// A filter narrows as it is typed; anything else waits for Enter.
fn live_filter(app: &mut App) {
    let Some(prompt) = app.prompt.as_ref() else {
        return;
    };
    if prompt.kind != PromptKind::Filter {
        return;
    }
    let text = prompt.input.clone();
    app.panel.set_filter(text);
}

fn on_mouse(app: &mut App, m: event::MouseEvent) {
    app.dirty = true;
    match m.kind {
        MouseEventKind::ScrollDown => match app.focus {
            Focus::Listing => app.listing.step(app.workspace.active(), 3),
            Focus::Panel => app.panel_move(3),
        },
        MouseEventKind::ScrollUp => match app.focus {
            Focus::Listing => app.listing.step(app.workspace.active(), -3),
            Focus::Panel => app.panel_move(-3),
        },
        MouseEventKind::Down(MouseButton::Left) if m.row == 0 => {
            match MenuBar::menu_at_column(m.column) {
                Some(i) => app.menu.open_menu(i),
                None => app.menu.close(),
            }
        }
        MouseEventKind::Down(MouseButton::Left) => {
            // Clicking a pane focuses it, and clicking a listing row selects that row.
            if m.column >= app.listing.width {
                app.focus = Focus::Panel;
            } else {
                app.focus = Focus::Listing;
                app.listing.click_row(app.workspace.active(), m.row);
            }
        }
        _ => {}
    }
}

fn draw(frame: &mut ratatui::Frame, app: &mut App) {
    let area = frame.area();
    if area.width < 60 || area.height < 10 {
        let msg = Paragraph::new("terminal too small").style(Style::default().fg(app.theme.warn));
        frame.render_widget(msg, area);
        return;
    }

    // The document strip only appears when there is more than one document: a row of
    // chrome that always says the same thing is a row of wasted screen.
    let doc_rows = u16::from(app.workspace.len() > 1);
    let [menu_bar, header, doc_tabs, body, status] = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(doc_rows),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .areas(area);

    // Below ~100 columns the side panel costs more than it gives, so it collapses (§9.1).
    let show_panel = app.settings.show_panel && body.width >= 100;
    let (listing_area, panel_area) = if show_panel {
        let [listing, panel] = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .areas(body);
        (listing, Some(panel))
    } else {
        (body, None)
    };

    app.listing.width = listing_area.width;
    app.listing.height = listing_area.height.saturating_sub(2);

    draw_header(frame, app, header);
    if doc_rows > 0 {
        draw_document_tabs(frame, app, doc_tabs);
    }
    app.listing.render(
        frame,
        listing_area,
        app.workspace.active_mut(),
        &app.theme,
        app.focus == Focus::Listing,
    );
    if let Some(panel_area) = panel_area {
        let cursor = app.listing.cursor;
        app.panel.render(
            frame,
            panel_area,
            app.workspace.active(),
            cursor,
            &crate::panel::PanelView {
                theme: &app.theme,
                marquee: app.marquee,
                focused: app.focus == Focus::Panel,
                filter_editing: app
                    .prompt
                    .as_ref()
                    .is_some_and(|p| p.kind == PromptKind::Filter),
                xref_focus: match app.listing.part {
                    crate::listing::Part::Xref(i) => Some((app.listing.cursor, i)),
                    _ => None,
                },
                decomp: &app.decomp,
            },
        );
    }
    draw_status(frame, app, status);
    // The menu bar draws last so its drop-down lands over the panes beneath it.
    app.menu
        .render(frame, menu_bar, &app.theme, app.menu_state());
    if let Some(dialog) = &app.settings_dialog {
        dialog.render(frame, area, &app.theme, &app.settings, &app.tools);
    }
    if let Some(dialog) = &app.patch_dialog {
        let preview = app.preview_patch();
        dialog.render(frame, area, &app.theme, &preview);
    }
    if let Some(mut dialog) = app.carve_dialog.take() {
        dialog.render(
            frame,
            area,
            app.workspace.active(),
            &app.theme,
            &app.carving.state(),
            app.carving.findings(),
            app.marquee,
        );
        app.carve_dialog = Some(dialog);
    }

    if let Some(prompt) = &app.prompt {
        // The filter draws itself inside the panel it narrows, and goes on showing there
        // once the input hands focus back to the results.
        if prompt.kind != PromptKind::Filter {
            draw_prompt(frame, prompt, &app.theme, area);
        }
    }
    if app.help {
        draw_help(frame, &app.theme, area);
    }
}

fn draw_header(frame: &mut ratatui::Frame, app: &App, area: Rect) {
    let img = app.workspace.active().image();
    let name = img
        .path()
        .file_name()
        .map_or_else(|| "?".to_string(), |n| n.to_string_lossy().into_owned());
    let t = &app.theme;
    let sep = Span::styled(" · ", Style::default().fg(t.chrome));
    let mut spans = vec![
        Span::styled(
            " redbg ",
            Style::default().fg(t.call).add_modifier(Modifier::BOLD),
        ),
        Span::styled(name, Style::default().fg(t.symbol)),
        sep.clone(),
        Span::styled(
            format!("{}/{}", img.format.as_str(), img.arch.as_str()),
            Style::default().fg(t.status),
        ),
        sep.clone(),
        Span::styled(
            format!("base {}", img.image_base),
            Style::default().fg(t.status),
        ),
    ];
    if let Some(entry) = img.entry {
        spans.push(sep.clone());
        spans.push(Span::styled(
            format!("entry {entry}"),
            Style::default().fg(t.status),
        ));
    }
    spans.push(sep.clone());
    spans.push(Span::styled(
        human_size(img.file_len()),
        Style::default().fg(t.comment_auto),
    ));
    // The session's own size, which is the other number a user wants: how much disk this
    // binary has cost them in caches, decompilation and extracted files.
    if let Some(session) = app.session_size {
        spans.push(sep);
        spans.push(Span::styled(
            format!("session {}", human_size(session)),
            Style::default().fg(t.comment_auto),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Fill a short replacement out to the room available, with nops.
///
/// Only forwards: something longer than what it replaces would move every instruction after
/// it, which is a different and much larger operation than editing one line.
fn pad_to(mut bytes: Vec<u8>, room: usize, arch: redbg_model::Arch) -> Result<Vec<u8>, String> {
    if bytes.len() == room {
        return Ok(bytes);
    }
    if bytes.len() > room {
        return Err(format!("{} bytes; this instruction is {room}", bytes.len()));
    }
    let short = room - bytes.len();
    let nop: &[u8] = match arch {
        redbg_model::Arch::X86 | redbg_model::Arch::X86_64 => &[0x90],
        redbg_model::Arch::Aarch64 => &[0x1f, 0x20, 0x03, 0xd5],
        // Somewhere without a nop redbg knows: say so rather than filling with a byte that
        // means something else here.
        _ => {
            return Err(format!(
                "{short} bytes short, and redbg has no nop for this arch"
            ));
        }
    };
    if short % nop.len() != 0 {
        return Err(format!(
            "{short} bytes short, which is not a whole number of nops"
        ));
    }
    for _ in 0..short / nop.len() {
        bytes.extend_from_slice(nop);
    }
    Ok(bytes)
}

/// A byte count at the scale a person reads it at.
///
/// Powers of 1024 with one decimal place above a kilobyte, because "1.4 MB" is the answer
/// to "how big is this" and "1468006" is arithmetic homework.
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    // Precision past 2^52 bytes is four petabytes of irrelevance.
    #[allow(clippy::cast_precision_loss)]
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    let name = UNITS.get(unit).copied().unwrap_or("B");
    if unit == 0 {
        format!("{bytes} {name}")
    } else {
        format!("{value:.1} {name}")
    }
}

fn draw_status(frame: &mut ratatui::Frame, app: &mut App, area: Rect) {
    let t = &app.theme;
    if let Some((text, is_error)) = &app.message {
        let colour = if *is_error { t.error } else { t.status };
        frame.render_widget(
            Paragraph::new(format!(" {text}")).style(Style::default().fg(colour)),
            area,
        );
        return;
    }

    let cursor = app.listing.cursor;
    let mut parts = vec![format!(" {cursor}")];
    if let Some(section) = app.workspace.active().section_at(cursor) {
        let off = cursor.raw().saturating_sub(section.va.raw());
        parts.push(format!("{}+{off:#x}", section.name));
    }
    if let Some((sym, off)) = app.workspace.active().nearest_symbol(cursor) {
        parts.push(if off == 0 {
            sym.display_name().to_string()
        } else {
            format!("{}+{off:#x}", sym.display_name())
        });
    }
    let left = parts.join("  ·  ");
    let right = "?  help    g  goto    Tab  panel    q  quit ";
    let pad = usize::from(area.width).saturating_sub(left.len() + right.len());
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(left, Style::default().fg(t.status)),
            Span::raw(" ".repeat(pad)),
            Span::styled(right, Style::default().fg(t.chrome)),
        ])),
        area,
    );
}

fn draw_prompt(frame: &mut ratatui::Frame, prompt: &Prompt, theme: &Theme, area: Rect) {
    let width = area.width.min(60);
    let rect = Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + area.height / 3,
        width,
        height: 3,
    };
    frame.render_widget(Clear, rect);
    let (text, colour) = match &prompt.error {
        Some(e) => (
            format!("{}: {}   \u{2717} {e}", prompt.label, prompt.input),
            theme.error,
        ),
        None => (
            format!("{}: {}\u{2588}", prompt.label, prompt.input),
            theme.symbol,
        ),
    };
    frame.render_widget(
        Paragraph::new(text)
            .style(Style::default().fg(colour))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(theme.border(true)),
            ),
        rect,
    );
}

fn draw_help(frame: &mut ratatui::Frame, theme: &Theme, area: Rect) {
    const HELP: &[(&str, &str)] = &[
        ("\u{2191} \u{2193}  j k", "move one instruction"),
        (
            "\u{2190} \u{2192}",
            "leave / enter this line's cross-references",
        ),
        ("PgUp PgDn", "move one screen"),
        ("Home End", "first / last instruction"),
        ("g", "go to an address, symbol, section, or `entry`"),
        ("e", "go to the entry point"),
        (
            "Enter",
            "follow the call, branch, or reference on this line",
        ),
        (
            "Esc  Backspace",
            "back; clear a panel filter; return to the listing",
        ),
        ("Ctrl-I", "forward"),
        (
            "Ctrl-F",
            "find in the listing; filter the panel tab on show",
        ),
        (
            "  in a filter",
            "\u{2191}\u{2193} moves to the results, Ctrl-F returns, Esc clears",
        ),
        ("Ctrl-G", "find the next match"),
        ("", ""),
        ("n", "rename what this line refers to"),
        ("Space", "edit this instruction"),
        ("z", "swap a patch or a rename with what it replaced"),
        (
            "\u{2190}  t  Enter",
            "pick an operand; read it another way; what set it, or copy it",
        ),
        ("b", "bookmark"),
        (";", "comment"),
        ("d  Del", "delete the selected mark (Marks tab)"),
        ("Ctrl-Z  Ctrl-Shift-Z", "undo / redo"),
        ("", ""),
        ("p", "decompile with the configured tool"),
        ("Ctrl-B", "scan for embedded files with binwalk"),
        ("E", "extract what the scan found"),
        ("", ""),
        ("Tab", "switch between the listing and the side panel"),
        ("1 \u{2013} 7   [ ]", "select a side tab"),
        ("\\", "show or hide the side panel"),
        ("Ctrl-N  Ctrl-P", "next / previous open binary"),
        ("F1 \u{2013} F4   F12", "menus; settings"),
        ("?", "this help"),
        ("q  Ctrl-C", "quit"),
    ];
    let width = area.width.min(66);
    let height = u16::try_from(HELP.len() + 2)
        .unwrap_or(u16::MAX)
        .min(area.height);
    let rect = Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, rect);
    let lines: Vec<Line> = HELP
        .iter()
        .map(|(keys, what)| {
            Line::from(vec![
                Span::styled(format!(" {keys:<16}"), Style::default().fg(theme.call)),
                Span::styled((*what).to_string(), Style::default().fg(theme.status)),
            ])
        })
        .collect();
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" keys ")
                .border_style(theme.border(true)),
        ),
        rect,
    );
}

/// Survey the external tools, for the settings dialog's dependencies tab.
fn survey_tools() -> Vec<ToolRow> {
    redbg_engine::survey_tools()
        .into_iter()
        .map(|t| ToolRow {
            name: t.name,
            available: t.available,
            version: t.version,
            path: t.path,
            hint: t.hint,
        })
        .collect()
}

fn menu_key(app: &mut App, key: KeyEvent) {
    // Cloned for the duration: `menu_state` borrows the app, and every arm below needs the
    // menu mutably. A dozen paths is not worth threading a lifetime through for.
    let recent = app.recent.clone();
    let state = MenuState {
        recent: &recent,
        show_bytes: app.settings.show_bytes,
        show_xrefs: app.settings.show_xrefs,
        show_comments: app.settings.show_comments,
        show_panel: app.settings.show_panel,
    };
    match key.code {
        // The function keys switch between menus while one is open, rather than being
        // swallowed by it — pressing F2 with the File menu down should show the View menu,
        // not nothing.
        KeyCode::F(n @ 1..=4) => app.menu.open_menu(usize::from(n) - 1),
        KeyCode::Esc | KeyCode::F(10) => app.menu.close(),
        KeyCode::Left => app.menu.next_menu(-1),
        KeyCode::Right => app.menu.next_menu(1),
        KeyCode::Up | KeyCode::Char('k') => app.menu.move_selection(state, -1),
        KeyCode::Down | KeyCode::Char('j') => app.menu.move_selection(state, 1),
        KeyCode::Enter => {
            if let Some(action) = app.menu.activate(state) {
                app.run_action(action);
            }
        }
        _ => {}
    }
}

/// Keys inside the carve dialog. Arrow through the findings, Enter to go to one, Esc to
/// leave it — the scan keeps running either way.
/// Keys inside the instruction edit dialog.
fn patch_key(app: &mut App, key: KeyEvent) {
    let Some(dialog) = app.patch_dialog.as_mut() else {
        return;
    };
    match key.code {
        KeyCode::Esc => app.patch_dialog = None,
        KeyCode::Enter => app.write_patch(),
        KeyCode::Backspace => dialog.backspace(),
        KeyCode::Delete => dialog.delete(),
        KeyCode::Left => dialog.move_cursor(-1),
        KeyCode::Right => dialog.move_cursor(1),
        KeyCode::Home | KeyCode::Up => dialog.move_to_start(),
        KeyCode::End | KeyCode::Down => dialog.move_to_end(),
        // A chord is not text, here as anywhere else.
        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => dialog.insert(c),
        _ => {}
    }
}

fn carve_key(app: &mut App, key: KeyEvent) {
    let Some(dialog) = app.carve_dialog.as_mut() else {
        return;
    };
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => app.carve_dialog = None,
        KeyCode::Down | KeyCode::Char('j') => dialog.move_selection(1),
        KeyCode::Up | KeyCode::Char('k') => dialog.move_selection(-1),
        KeyCode::PageDown => dialog.move_selection(10),
        KeyCode::PageUp => dialog.move_selection(-10),
        KeyCode::Enter => {
            let target = dialog.selected_address(app.workspace.active(), app.carving.findings());
            match target {
                Some(va) => {
                    app.carve_dialog = None;
                    app.goto(Va(va), true);
                }
                None => app.note("nothing to go to yet", true),
            }
        }
        // Extraction belongs to the findings, so it is reachable from where they are shown.
        KeyCode::Char('E') => app.extract(),
        _ => {}
    }
}

fn settings_key(app: &mut App, key: KeyEvent) {
    let tools = app.tools.clone();
    let Some(dialog) = app.settings_dialog.as_mut() else {
        return;
    };
    match key.code {
        KeyCode::Esc | KeyCode::F(2) => {
            app.settings_dialog = None;
            app.apply_settings();
        }
        KeyCode::Tab => dialog.next_tab(1),
        KeyCode::BackTab => dialog.next_tab(-1),
        KeyCode::Up | KeyCode::Char('k') => dialog.move_selection(&app.settings, &tools, -1),
        KeyCode::Down | KeyCode::Char('j') => dialog.move_selection(&app.settings, &tools, 1),
        KeyCode::Left | KeyCode::Char('h') => {
            dialog.adjust(&mut app.settings, &tools, -1);
            app.apply_settings();
        }
        KeyCode::Right | KeyCode::Char('l' | ' ') | KeyCode::Enter => {
            dialog.adjust(&mut app.settings, &tools, 1);
            app.apply_settings();
        }
        _ => {}
    }
}

/// The open-document strip.
fn draw_document_tabs(frame: &mut ratatui::Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let mut spans = Vec::new();
    for (i, tab) in app.workspace.tabs().iter().enumerate() {
        let active = i == app.workspace.active_index();
        let style = if active {
            Style::default()
                .fg(t.addr_cursor)
                .bg(t.cursor_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(t.chrome)
        };
        spans.push(Span::styled(format!(" {} ", tab.title()), style));
        spans.push(Span::styled("│", Style::default().fg(t.chrome)));
    }
    spans.push(Span::styled(
        format!("  {}", app.workspace.breadcrumb()),
        Style::default().fg(t.comment_auto),
    ));
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}
