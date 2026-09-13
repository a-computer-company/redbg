//! Typed addresses (PLAN.md §3 Law 4).
//!
//! A file offset is not a virtual address. Keeping them in separate types costs a little
//! ceremony now and saves a project-wide refactor when Phase 9 introduces a live process
//! whose image base is slid by ASLR. Bare `u64` addresses are the single most common fatal
//! shortcut in tools of this kind.

use std::fmt;

/// A virtual address in an image's address space (after the image base is applied).
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct Va(pub u64);

/// An offset relative to an image base. PE and Mach-O both think in these.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct Rva(pub u64);

/// A byte position within the file or blob as it exists on disk.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct FileOffset(pub u64);

macro_rules! addr_common {
    ($t:ty) => {
        impl $t {
            pub const ZERO: Self = Self(0);

            #[inline]
            #[must_use]
            pub const fn new(raw: u64) -> Self {
                Self(raw)
            }

            #[inline]
            pub const fn raw(self) -> u64 {
                self.0
            }

            /// Saturating add. Address arithmetic must never wrap silently: a wrapped
            /// address is a wrong address, and a wrong address shown confidently is worse
            /// than an error.
            #[inline]
            #[must_use]
            pub const fn offset(self, delta: u64) -> Self {
                Self(self.0.saturating_add(delta))
            }

            #[inline]
            #[must_use]
            pub const fn back(self, delta: u64) -> Self {
                Self(self.0.saturating_sub(delta))
            }

            /// Distance to a higher address, or `None` if `other` is below `self`.
            #[inline]
            pub const fn distance_to(self, other: Self) -> Option<u64> {
                other.0.checked_sub(self.0)
            }
        }

        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($t), "({:#x})"), self.0)
            }
        }

        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{:#x}", self.0)
            }
        }

        impl fmt::LowerHex for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::LowerHex::fmt(&self.0, f)
            }
        }
    };
}

addr_common!(Va);
addr_common!(Rva);
addr_common!(FileOffset);

/// A half-open range `[start, start + len)` in virtual address space.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub struct AddrRange {
    pub start: Va,
    pub len: u64,
}

impl AddrRange {
    #[inline]
    pub const fn new(start: Va, len: u64) -> Self {
        Self { start, len }
    }

    /// Exclusive end. Saturates rather than wrapping on a malformed length.
    #[inline]
    pub const fn end(self) -> Va {
        Va(self.start.0.saturating_add(self.len))
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn contains(self, va: Va) -> bool {
        va.0 >= self.start.0 && va.0 < self.end().0
    }

    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start.0 < other.end().0 && other.start.0 < self.end().0
    }

    /// Offset of `va` within this range, or `None` if it falls outside.
    #[inline]
    pub const fn offset_of(self, va: Va) -> Option<u64> {
        if self.contains(va) {
            Some(va.0 - self.start.0)
        } else {
            None
        }
    }
}

impl fmt::Display for AddrRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}..{:#x}", self.start.0, self.end().0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_saturates_instead_of_wrapping() {
        assert_eq!(Va(u64::MAX).offset(10), Va(u64::MAX));
        assert_eq!(Va(5).back(10), Va(0));
        assert_eq!(AddrRange::new(Va(u64::MAX), 10).end(), Va(u64::MAX));
    }

    #[test]
    fn distance_is_directional() {
        assert_eq!(Va(0x10).distance_to(Va(0x30)), Some(0x20));
        assert_eq!(Va(0x30).distance_to(Va(0x10)), None);
    }

    #[test]
    fn range_containment_is_half_open() {
        let r = AddrRange::new(Va(0x1000), 0x10);
        assert!(r.contains(Va(0x1000)));
        assert!(r.contains(Va(0x100f)));
        assert!(!r.contains(Va(0x1010)));
        assert_eq!(r.offset_of(Va(0x1008)), Some(8));
        assert_eq!(r.offset_of(Va(0x2000)), None);
    }

    #[test]
    fn empty_range_contains_nothing() {
        let r = AddrRange::new(Va(0x1000), 0);
        assert!(r.is_empty());
        assert!(!r.contains(Va(0x1000)));
        assert!(!r.overlaps(AddrRange::new(Va(0x1000), 4)));
    }

    #[test]
    fn overlap_is_symmetric_and_excludes_touching_ranges() {
        let a = AddrRange::new(Va(0x1000), 0x10);
        let b = AddrRange::new(Va(0x1008), 0x10);
        let c = AddrRange::new(Va(0x1010), 0x10);
        assert!(a.overlaps(b) && b.overlaps(a));
        assert!(!a.overlaps(c) && !c.overlaps(a));
    }

    #[test]
    fn display_is_hex() {
        assert_eq!(Va(0x1234).to_string(), "0x1234");
        assert_eq!(format!("{:?}", Va(0x1234)), "Va(0x1234)");
    }
}
