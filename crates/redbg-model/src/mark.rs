//! Things the user wrote down (PLAN.md §5, §7.4).
//!
//! A bookmark and a comment are the same idea wearing different hats: text attached to an
//! address. Keeping them one type means one persistence path, one panel, one import/export
//! format — and the Marks panel can list both without merging two stores at render time.
//!
//! They differ only in how they are shown: a comment renders inline on the instruction
//! line, a bookmark marks the line for navigation. An address may carry one of each; a
//! comment explaining an instruction and a bookmark flagging it are not in conflict.

use crate::addr::Va;

#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MarkKind {
    /// A navigation target.
    Bookmark,
    /// An annotation, rendered inline in the listing.
    Comment,
    /// A name the user gave an address, replacing whatever redbg called it.
    ///
    /// Stored with the other written-down things because it is one: the same table, the
    /// same persistence, the same export. It differs only in that it outranks every
    /// machine-supplied name (`Provenance::User`).
    Name,
    /// How to read the numbers in an instruction's operands — `0xb00b` as decimal, as a
    /// character, as a float.
    ///
    /// Written down like everything else here, because it is a claim about what the value
    /// *means*, which is exactly the kind of thing a session is for. One mark carries every
    /// override on one address: `1:dec,2:char`.
    Format,
    /// Bytes the user replaced at this address.
    ///
    /// Held as `original|current`, both in hex. The mark is the truth and the image is
    /// made to match it, so undo, redo and deleting the mark all revert the bytes without
    /// any of them needing to know how.
    Patch,
}

impl MarkKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bookmark => "bookmark",
            Self::Comment => "comment",
            Self::Name => "name",
            Self::Format => "format",
            Self::Patch => "patch",
        }
    }

    /// The glyph shown in the Marks panel.
    pub const fn glyph(self) -> &'static str {
        match self {
            Self::Bookmark => "\u{2691}",
            Self::Comment => ";",
            Self::Name => "\u{270e}",
            Self::Format => "#",
            Self::Patch => "\u{b1}",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "bookmark" => Some(Self::Bookmark),
            "comment" => Some(Self::Comment),
            "name" => Some(Self::Name),
            "format" => Some(Self::Format),
            "patch" => Some(Self::Patch),
            _ => None,
        }
    }
}

/// How to render a number in an operand.
///
/// A disassembler shows `0xb00b` because that is what the encoding says, but the encoding
/// is not the meaning: the same bits are a length, a character, a flag word or a float
/// depending on what the code does with them. Letting the user say which turns a line of
/// disassembly into a line about the program.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumFormat {
    #[default]
    Hex,
    /// Unsigned decimal.
    Dec,
    /// Signed decimal, at the width the value appears to occupy.
    Signed,
    /// The characters the bytes spell, little-endian.
    Char,
    Binary,
    /// The bit pattern read as an IEEE-754 single.
    Float,
    /// The bit pattern read as an IEEE-754 double.
    Double,
}

impl NumFormat {
    pub const ALL: [Self; 7] = [
        Self::Hex,
        Self::Dec,
        Self::Signed,
        Self::Char,
        Self::Binary,
        Self::Float,
        Self::Double,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Dec => "dec",
            Self::Signed => "signed",
            Self::Char => "char",
            Self::Binary => "bin",
            Self::Float => "float",
            Self::Double => "double",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == text)
    }

    /// The next format in the cycle, wrapping back to hex.
    #[must_use]
    pub fn next(self) -> Self {
        let at = Self::ALL.iter().position(|f| *f == self).unwrap_or(0);
        Self::ALL
            .get((at + 1) % Self::ALL.len())
            .copied()
            .unwrap_or(Self::Hex)
    }

    /// Render `value` this way.
    ///
    /// Never fails and never elides: an unprintable byte comes out as an escape rather than
    /// as a dot, because a dot is a character a byte could actually be.
    #[must_use]
    pub fn render(self, value: i64) -> String {
        use std::fmt::Write as _;
        let bits = value.cast_unsigned();
        match self {
            Self::Hex => {
                if value < 0 {
                    format!("-{:#x}", value.unsigned_abs())
                } else {
                    format!("{bits:#x}")
                }
            }
            Self::Dec => format!("{bits}"),
            Self::Signed => format!("{value}"),
            Self::Binary => format!("{bits:#b}"),
            Self::Char => {
                let mut out = String::from('\'');
                let width = (64 - bits.leading_zeros()).div_ceil(8).max(1);
                for i in 0..width {
                    let byte = u8::try_from((bits >> (i * 8)) & 0xff).unwrap_or(0);
                    if byte.is_ascii_graphic() || byte == b' ' {
                        out.push(byte as char);
                    } else {
                        let _ = write!(out, "\\x{byte:02x}");
                    }
                }
                out.push('\'');
                out
            }
            Self::Float => {
                let raw = u32::try_from(bits & 0xffff_ffff).unwrap_or(0);
                format!("{}f", f32::from_bits(raw))
            }
            Self::Double => format!("{}", f64::from_bits(bits)),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub struct Mark {
    pub va: Va,
    pub kind: MarkKind,
    /// The label for a bookmark, the body for a comment.
    pub text: String,
    /// Seconds since the Unix epoch.
    pub created: i64,
    pub updated: i64,
}

impl Mark {
    #[must_use]
    pub fn new(va: Va, kind: MarkKind, text: impl Into<String>, now: i64) -> Self {
        Self {
            va,
            kind,
            text: text.into(),
            created: now,
            updated: now,
        }
    }
}

/// Every mark in a session, kept sorted so lookups are a binary search.
#[derive(Clone, Debug, Default)]
pub struct Marks {
    items: Vec<Mark>,
    revision: u64,
}

impl Marks {
    pub fn from_vec(mut items: Vec<Mark>) -> Self {
        items.sort_by(|a, b| a.va.raw().cmp(&b.va.raw()).then(a.kind.cmp(&b.kind)));
        Self { items, revision: 0 }
    }

    /// Bumped by every edit. A view that caches anything derived from marks — a narrowed
    /// list, a rendered row — compares this rather than re-deriving it each frame.
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub fn all(&self) -> &[Mark] {
        &self.items
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn position(&self, va: Va, kind: MarkKind) -> Result<usize, usize> {
        self.items
            .binary_search_by(|m| m.va.raw().cmp(&va.raw()).then(m.kind.cmp(&kind)))
    }

    pub fn get(&self, va: Va, kind: MarkKind) -> Option<&Mark> {
        self.position(va, kind).ok().and_then(|i| self.items.get(i))
    }

    /// The comment at `va`, which is what the listing renders inline.
    pub fn comment(&self, va: Va) -> Option<&str> {
        self.get(va, MarkKind::Comment).map(|m| m.text.as_str())
    }

    /// The user's name for an address, if they have given it one.
    pub fn name(&self, va: Va) -> Option<&str> {
        self.get(va, MarkKind::Name).map(|m| m.text.as_str())
    }

    pub fn has_bookmark(&self, va: Va) -> bool {
        self.get(va, MarkKind::Bookmark).is_some()
    }

    /// Add or replace a mark. Returns the stored mark.
    pub fn set(&mut self, va: Va, kind: MarkKind, text: impl Into<String>, now: i64) -> Mark {
        let text = text.into();
        self.revision = self.revision.wrapping_add(1);
        match self.position(va, kind) {
            Ok(i) => {
                if let Some(existing) = self.items.get_mut(i) {
                    existing.text = text;
                    existing.updated = now;
                    return existing.clone();
                }
                Mark::new(va, kind, text, now)
            }
            Err(i) => {
                let mark = Mark::new(va, kind, text, now);
                self.items.insert(i, mark.clone());
                mark
            }
        }
    }

    /// Remove a mark, reporting whether there was one.
    pub fn remove(&mut self, va: Va, kind: MarkKind) -> bool {
        match self.position(va, kind) {
            Ok(i) => {
                self.items.remove(i);
                self.revision = self.revision.wrapping_add(1);
                true
            }
            Err(_) => false,
        }
    }

    /// Toggle a bookmark. Returns true when one now exists.
    pub fn toggle_bookmark(&mut self, va: Va, label: impl Into<String>, now: i64) -> bool {
        if self.remove(va, MarkKind::Bookmark) {
            false
        } else {
            self.set(va, MarkKind::Bookmark, label, now);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_reads_differently_in_every_format() {
        // 0xb00b: the same sixteen bits as a length, as characters, as a bit pattern.
        let v = 0xb00b;
        assert_eq!(NumFormat::Hex.render(v), "0xb00b");
        assert_eq!(NumFormat::Dec.render(v), "45067");
        assert_eq!(NumFormat::Signed.render(v), "45067");
        assert_eq!(NumFormat::Binary.render(v), "0b1011000000001011");
        // Little-endian, so the low byte comes first, and an unprintable one is escaped
        // rather than shown as a dot \u2014 a dot is a byte a value could actually be.
        assert_eq!(NumFormat::Char.render(v), r"'\x0b\xb0'");
        assert_eq!(NumFormat::Float.render(0x4048_f5c3), "3.14f");
    }

    #[test]
    fn a_negative_value_keeps_its_sign_where_the_format_has_one() {
        assert_eq!(NumFormat::Signed.render(-8), "-8");
        assert_eq!(NumFormat::Hex.render(-8), "-0x8");
        // Unsigned decimal shows the bit pattern, which is the point of having both.
        assert_eq!(NumFormat::Dec.render(-8), "18446744073709551608");
    }

    #[test]
    fn cycling_comes_back_round_to_hex() {
        let mut seen = vec![NumFormat::Hex];
        let mut f = NumFormat::Hex;
        for _ in 0..NumFormat::ALL.len() {
            f = f.next();
            seen.push(f);
        }
        assert_eq!(f, NumFormat::Hex, "the cycle must close");
        assert_eq!(
            seen.len() - 1,
            NumFormat::ALL.len(),
            "and visit every format on the way"
        );
        for want in NumFormat::ALL {
            assert!(seen.contains(&want), "{want:?} is unreachable by cycling");
            assert_eq!(NumFormat::parse(want.as_str()), Some(want));
        }
    }

    #[test]
    fn bookmarks_and_comments_coexist_at_one_address() {
        // They answer different questions, so one must not evict the other.
        let mut marks = Marks::default();
        marks.set(Va(0x1000), MarkKind::Comment, "checks the license key", 1);
        marks.set(Va(0x1000), MarkKind::Bookmark, "start here", 1);
        assert_eq!(marks.len(), 2);
        assert_eq!(marks.comment(Va(0x1000)), Some("checks the license key"));
        assert!(marks.has_bookmark(Va(0x1000)));
    }

    #[test]
    fn setting_twice_updates_rather_than_duplicating() {
        let mut marks = Marks::default();
        marks.set(Va(0x1000), MarkKind::Comment, "first", 1);
        marks.set(Va(0x1000), MarkKind::Comment, "second", 5);
        assert_eq!(marks.len(), 1);
        let m = marks
            .get(Va(0x1000), MarkKind::Comment)
            .unwrap_or_else(|| unreachable!());
        assert_eq!(m.text, "second");
        assert_eq!(m.created, 1, "creation time survives an edit");
        assert_eq!(m.updated, 5);
    }

    #[test]
    fn toggling_a_bookmark_adds_then_removes() {
        let mut marks = Marks::default();
        assert!(marks.toggle_bookmark(Va(0x2000), "here", 1));
        assert!(marks.has_bookmark(Va(0x2000)));
        assert!(!marks.toggle_bookmark(Va(0x2000), "here", 2));
        assert!(!marks.has_bookmark(Va(0x2000)));
        assert!(marks.is_empty());
    }

    #[test]
    fn marks_stay_sorted_by_address() {
        let mut marks = Marks::default();
        for va in [0x3000u64, 0x1000, 0x2000] {
            marks.set(Va(va), MarkKind::Bookmark, "x", 1);
        }
        let addrs: Vec<u64> = marks.all().iter().map(|m| m.va.raw()).collect();
        assert_eq!(addrs, vec![0x1000, 0x2000, 0x3000]);
    }

    #[test]
    fn removing_what_is_not_there_is_not_an_error() {
        let mut marks = Marks::default();
        assert!(!marks.remove(Va(0x9999), MarkKind::Comment));
    }

    #[test]
    fn a_user_name_is_stored_like_any_other_written_down_thing() {
        let mut marks = Marks::default();
        assert_eq!(marks.name(Va(0x1000)), None);
        marks.set(Va(0x1000), MarkKind::Name, "decrypt_payload", 1);
        assert_eq!(marks.name(Va(0x1000)), Some("decrypt_payload"));
        // Renaming again replaces rather than accumulating.
        marks.set(Va(0x1000), MarkKind::Name, "decrypt_config", 2);
        assert_eq!(marks.len(), 1);
        assert_eq!(marks.name(Va(0x1000)), Some("decrypt_config"));
    }

    #[test]
    fn kind_round_trips_through_its_string_form() {
        for kind in [MarkKind::Bookmark, MarkKind::Comment, MarkKind::Name] {
            assert_eq!(MarkKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(MarkKind::parse("nonsense"), None);
    }
}
