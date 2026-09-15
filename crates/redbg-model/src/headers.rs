//! Decoded file headers, flattened to text.
//!
//! The formats' headers have nothing in common past "a name and some fields", and every
//! consumer only ever prints them, so the parsers render them to strings once at load time
//! instead of making each reader know three header layouts.

use crate::{FileOffset, Va};

/// One field of a header, or one hit of a signature scan.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct HeaderField {
    pub name: String,
    pub value: String,
    /// Where `Enter` goes, when the value names an address in the image.
    pub va: Option<Va>,
    /// Where in the file the value points, for the many header fields that are file
    /// offsets rather than addresses. Translated to a `va` once the address map exists.
    pub file_off: Option<FileOffset>,
}

/// A header, a directory, or a scan result: a titled list of fields.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct HeaderGroup {
    pub name: String,
    /// What the collapsed row says, so a closed list still reads as an answer rather than
    /// as a row to go and open.
    pub summary: String,
    /// Where the structure sits in the file, when it is one structure.
    pub file_off: Option<FileOffset>,
    /// The same place as an address, once there is an address map to ask.
    pub va: Option<Va>,
    pub fields: Vec<HeaderField>,
}

impl HeaderGroup {
    pub fn new(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            summary: summary.into(),
            file_off: None,
            va: None,
            fields: Vec::new(),
        }
    }

    #[must_use]
    pub const fn at(mut self, off: FileOffset) -> Self {
        self.file_off = Some(off);
        self
    }

    pub fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.fields.push(HeaderField {
            name: name.into(),
            value: value.into(),
            va: None,
            file_off: None,
        });
    }

    /// A field that points at a file offset. It becomes jumpable if that offset is mapped.
    pub fn push_at(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
        file_off: FileOffset,
    ) {
        self.fields.push(HeaderField {
            name: name.into(),
            value: value.into(),
            va: None,
            file_off: Some(file_off),
        });
    }

    /// A field whose value is an address in the image, so the row can be jumped to.
    pub fn push_va(&mut self, name: impl Into<String>, va: Va) {
        self.fields.push(HeaderField {
            name: name.into(),
            value: format!("{va}"),
            va: Some(va),
            file_off: None,
        });
    }

    /// A field that says more than its address but is still worth jumping to.
    pub fn push_jump(&mut self, name: impl Into<String>, value: impl Into<String>, va: Va) {
        self.fields.push(HeaderField {
            name: name.into(),
            value: value.into(),
            va: Some(va),
            file_off: None,
        });
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}
