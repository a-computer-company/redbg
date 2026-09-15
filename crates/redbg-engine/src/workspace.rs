//! Several binaries open at once (PLAN.md §3 Law 6).
//!
//! Reverse engineering is rarely one file. A firmware image carves into a filesystem that
//! carves into executables, and following that chain means holding the parent and the child
//! open together — with the breadcrumb that says how you got from one to the other.
//!
//! Each document keeps its own analysis and its own session, so switching tabs is free and
//! nothing is recomputed.

use redbg_binfmt::LoadOptions;
use redbg_model::{ErrorCode, RedbgError, Result};
use std::path::{Path, PathBuf};

use crate::document::Document;

/// Where a document came from, for the breadcrumb.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Opened directly.
    File,
    /// Carved out of another document.
    ExtractedFrom {
        parent: usize,
        offset: u64,
        what: String,
    },
}

pub struct Tab {
    pub doc: Document,
    pub origin: Origin,
}

impl std::fmt::Debug for Tab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tab")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl Tab {
    /// The short name shown on the tab strip.
    pub fn title(&self) -> String {
        self.doc
            .image()
            .path()
            .file_name()
            .map_or_else(|| "?".to_string(), |n| n.to_string_lossy().into_owned())
    }
}

/// Every open document, and which one is showing.
#[derive(Debug)]
pub struct Workspace {
    tabs: Vec<Tab>,
    active: usize,
}

/// A hard cap, so a recursive extraction cannot open documents without bound.
const MAX_TABS: usize = 32;

impl Workspace {
    pub fn open(path: impl AsRef<Path>, options: &LoadOptions) -> Result<Self> {
        Self::open_watched(path, options, &redbg_analysis::Monitor::new())
    }

    /// Open the first document with a watcher, so a cold analysis can show progress and be
    /// cancelled. See [`Document::open_watched`].
    pub fn open_watched(
        path: impl AsRef<Path>,
        options: &LoadOptions,
        monitor: &redbg_analysis::Monitor,
    ) -> Result<Self> {
        let doc = Document::open_watched(path, options, monitor)?;
        Ok(Self {
            tabs: vec![Tab {
                doc,
                origin: Origin::File,
            }],
            active: 0,
        })
    }

    /// Open another binary alongside the current ones, and switch to it.
    ///
    /// Opening the same file twice switches to the existing tab instead of loading it
    /// again: the second copy would be identical, and two tabs with the same name and
    /// different bookmarks would be worse than useless.
    pub fn add(
        &mut self,
        path: impl AsRef<Path>,
        options: &LoadOptions,
        origin: Origin,
    ) -> Result<usize> {
        let path = path.as_ref();
        if let Some(i) = self.tabs.iter().position(|t| t.doc.image().path() == path) {
            self.active = i;
            return Ok(i);
        }
        if self.tabs.len() >= MAX_TABS {
            return Err(RedbgError::new(
                ErrorCode::LimitExceeded,
                format!("already {MAX_TABS} documents open"),
            )
            .with_hint("close one first"));
        }
        let doc = Document::open(path, options)?;
        self.tabs.push(Tab { doc, origin });
        self.active = self.tabs.len() - 1;
        Ok(self.active)
    }

    /// Re-open the document in `index` from its file, with a watcher so a cold analysis can
    /// show progress and be cancelled.
    ///
    /// The tab keeps its place and its origin: this is the same binary being looked at
    /// again, not a new one. The old document is only dropped once the new one exists, so a
    /// failed reload leaves the tab as it was rather than closing it.
    pub fn reload_watched(
        &mut self,
        index: usize,
        options: &LoadOptions,
        monitor: &redbg_analysis::Monitor,
    ) -> Result<()> {
        let Some(tab) = self.tabs.get(index) else {
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                format!("no document at tab {index}"),
            ));
        };
        let path = tab.doc.image().path().to_path_buf();
        let origin = tab.origin.clone();
        let doc = Document::open_watched(&path, options, monitor)?;
        if let Some(slot) = self.tabs.get_mut(index) {
            *slot = Tab { doc, origin };
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.tabs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tabs.is_empty()
    }

    pub const fn active_index(&self) -> usize {
        self.active
    }

    pub fn tabs(&self) -> &[Tab] {
        &self.tabs
    }

    /// The active document. Falls back to the first if the index ever drifts, because a
    /// listing with nothing to show would be worse than showing the wrong tab.
    pub fn active(&self) -> &Document {
        let i = self.active.min(self.tabs.len().saturating_sub(1));
        &self
            .tabs
            .get(i)
            .unwrap_or_else(|| unreachable!("workspace is never empty"))
            .doc
    }

    pub fn active_mut(&mut self) -> &mut Document {
        let i = self.active.min(self.tabs.len().saturating_sub(1));
        &mut self
            .tabs
            .get_mut(i)
            .unwrap_or_else(|| unreachable!("workspace is never empty"))
            .doc
    }

    pub fn switch(&mut self, index: usize) -> bool {
        if index < self.tabs.len() && index != self.active {
            self.active = index;
            return true;
        }
        false
    }

    pub fn next_tab(&mut self) {
        if !self.tabs.is_empty() {
            self.active = (self.active + 1) % self.tabs.len();
        }
    }

    pub fn prev_tab(&mut self) {
        if !self.tabs.is_empty() {
            self.active = (self.active + self.tabs.len() - 1) % self.tabs.len();
        }
    }

    /// Close a tab. The first one cannot be closed — closing the last document would leave
    /// the interface with nothing to render.
    pub fn close(&mut self, index: usize) -> bool {
        if self.tabs.len() <= 1 || index >= self.tabs.len() {
            return false;
        }
        self.tabs.remove(index);
        // Parent indices in origins after the removed one shift down by one.
        for tab in &mut self.tabs {
            if let Origin::ExtractedFrom { parent, .. } = &mut tab.origin
                && *parent > index
            {
                *parent -= 1;
            }
        }
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        }
        true
    }

    /// How the active document was reached: `firmware.bin → 0x4a000 squashfs → busybox`.
    /// The trail, but only when it says something a tab strip does not.
    ///
    /// A document opened straight from a file is its own breadcrumb, and the tab bearing
    /// its name is already highlighted — repeating it beside the tabs is noise. A document
    /// carved out of another one is the case worth a line: which binary it came from, and
    /// at what offset.
    pub fn extraction_trail(&self) -> Option<String> {
        let tab = self.tabs.get(self.active)?;
        matches!(tab.origin, Origin::ExtractedFrom { .. }).then(|| self.breadcrumb())
    }

    pub fn breadcrumb(&self) -> String {
        let mut parts = Vec::new();
        let mut index = Some(self.active);
        while let Some(i) = index {
            let Some(tab) = self.tabs.get(i) else { break };
            match &tab.origin {
                Origin::File => {
                    parts.push(tab.title());
                    index = None;
                }
                Origin::ExtractedFrom {
                    parent,
                    offset,
                    what,
                } => {
                    parts.push(format!("{offset:#x} {what}"));
                    index = Some(*parent);
                }
            }
        }
        parts.reverse();
        parts.join(" \u{2192} ")
    }

    /// Path of a tab, for reopening or exporting.
    pub fn path_of(&self, index: usize) -> Option<PathBuf> {
        self.tabs
            .get(index)
            .map(|t| t.doc.image().path().to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn fixture(name: &str) -> Option<PathBuf> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name);
        p.exists().then_some(p)
    }

    fn workspace() -> Option<Workspace> {
        redbg_session::isolate_for_tests();
        let path = fixture("macho-arm64")?;
        Workspace::open(path, &LoadOptions::default()).ok()
    }

    #[test]
    fn opens_with_one_tab() {
        let Some(ws) = workspace() else { return };
        assert_eq!(ws.len(), 1);
        assert_eq!(ws.active_index(), 0);
        assert_eq!(
            ws.tabs().first().map(|t| t.origin.clone()),
            Some(Origin::File)
        );
    }

    #[test]
    fn opening_a_second_binary_switches_to_it() {
        let (Some(mut ws), Some(other)) = (workspace(), fixture("elf-x86_64")) else {
            return;
        };
        let i = ws
            .add(&other, &LoadOptions::default(), Origin::File)
            .unwrap();
        assert_eq!(ws.len(), 2);
        assert_eq!(ws.active_index(), i);
        assert_eq!(ws.active().image().format, redbg_model::BinFormat::Elf);
    }

    #[test]
    fn reopening_the_same_file_switches_rather_than_duplicating() {
        // Two tabs on one file would have separate bookmarks for the same addresses, which
        // is worse than not opening it twice.
        let (Some(mut ws), Some(other)) = (workspace(), fixture("elf-x86_64")) else {
            return;
        };
        ws.add(&other, &LoadOptions::default(), Origin::File)
            .unwrap();
        ws.switch(0);
        let again = ws
            .add(&other, &LoadOptions::default(), Origin::File)
            .unwrap();
        assert_eq!(ws.len(), 2, "no duplicate tab");
        assert_eq!(again, 1);
        assert_eq!(ws.active_index(), 1, "switched to the existing tab");
    }

    #[test]
    fn the_last_tab_cannot_be_closed() {
        let Some(mut ws) = workspace() else { return };
        assert!(
            !ws.close(0),
            "closing the only document would leave nothing to render"
        );
        assert_eq!(ws.len(), 1);
    }

    #[test]
    fn closing_keeps_the_active_index_valid() {
        let (Some(mut ws), Some(other)) = (workspace(), fixture("elf-x86_64")) else {
            return;
        };
        ws.add(&other, &LoadOptions::default(), Origin::File)
            .unwrap();
        assert_eq!(ws.active_index(), 1);
        assert!(ws.close(1));
        assert_eq!(ws.active_index(), 0);
        assert_eq!(ws.len(), 1);
    }

    #[test]
    fn cycling_wraps() {
        let (Some(mut ws), Some(other)) = (workspace(), fixture("elf-x86_64")) else {
            return;
        };
        ws.add(&other, &LoadOptions::default(), Origin::File)
            .unwrap();
        ws.next_tab();
        assert_eq!(ws.active_index(), 0);
        ws.prev_tab();
        assert_eq!(ws.active_index(), 1);
    }

    #[test]
    fn breadcrumb_traces_the_extraction_chain() {
        let (Some(mut ws), Some(other)) = (workspace(), fixture("elf-x86_64")) else {
            return;
        };
        ws.add(
            &other,
            &LoadOptions::default(),
            Origin::ExtractedFrom {
                parent: 0,
                offset: 0x4a00,
                what: "gzip".into(),
            },
        )
        .unwrap();
        let trail = ws.breadcrumb();
        assert!(trail.contains("macho-arm64"), "{trail}");
        assert!(trail.contains("0x4a00 gzip"), "{trail}");
        assert!(trail.contains('\u{2192}'), "{trail}");
    }
}
