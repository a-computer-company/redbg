//! What a loaded binary looks like, independent of its container format.
//!
//! ELF, PE and Mach-O disagree about almost everything; these types are the vocabulary the
//! rest of redbg speaks, so that nothing above `redbg-binfmt` has to care which one it is
//! looking at.

use crate::addr::{FileOffset, Va};
use crate::provenance::Provenance;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinFormat {
    Elf,
    Pe,
    MachO,
    /// A universal (fat) Mach-O container holding several architecture slices.
    FatMachO,
    /// Headerless bytes: firmware dumps, carved blobs, shellcode.
    Raw,
}

impl BinFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Pe => "pe",
            Self::MachO => "macho",
            Self::FatMachO => "fat-macho",
            Self::Raw => "raw",
        }
    }
}

impl fmt::Display for BinFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(
    Clone, Copy, PartialEq, Eq, Debug, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X86,
    X86_64,
    Aarch64,
    Arm,
    Mips,
    Mips64,
    PowerPc,
    PowerPc64,
    RiscV32,
    RiscV64,
    Sparc,
    #[default]
    Unknown,
}

impl Arch {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Arm => "arm",
            Self::Mips => "mips",
            Self::Mips64 => "mips64",
            Self::PowerPc => "ppc",
            Self::PowerPc64 => "ppc64",
            Self::RiscV32 => "riscv32",
            Self::RiscV64 => "riscv64",
            Self::Sparc => "sparc",
            Self::Unknown => "unknown",
        }
    }

    pub const fn bits(self) -> u8 {
        match self {
            Self::X86 | Self::Arm | Self::Mips | Self::PowerPc | Self::RiscV32 | Self::Sparc => 32,
            Self::Unknown => 0,
            _ => 64,
        }
    }

    /// Longest encodable instruction, in bytes.
    ///
    /// The index (§7.3) and every backward-scan fallback are sized from this, so a wrong
    /// value here shows up as missed instructions rather than as an obvious failure.
    pub const fn max_insn_len(self) -> u8 {
        match self {
            Self::X86 | Self::X86_64 => 15,
            Self::Unknown => 16,
            // Every other architecture here is fixed-width, or close enough that 4 is the
            // right answer for resynchronisation purposes.
            _ => 4,
        }
    }

    /// Is every instruction the same length? Fixed-width ISAs make instruction boundaries
    /// exactly derivable, which several algorithms can then skip work for.
    pub const fn is_fixed_width(self) -> bool {
        !matches!(self, Self::X86 | Self::X86_64 | Self::Arm | Self::Unknown)
    }

    /// Natural alignment of an instruction.
    pub const fn insn_align(self) -> u64 {
        match self {
            Self::X86 | Self::X86_64 => 1,
            Self::Arm => 2, // Thumb
            _ => 4,
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(
    Clone, Copy, PartialEq, Eq, Debug, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Endian {
    #[default]
    Little,
    Big,
}

/// Memory protection. Also decides what the listing renders as code by default.
#[derive(
    Clone, Copy, PartialEq, Eq, Debug, Default, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Perms {
    pub const NONE: Self = Self {
        read: false,
        write: false,
        execute: false,
    };
    pub const R: Self = Self {
        read: true,
        write: false,
        execute: false,
    };
    pub const RW: Self = Self {
        read: true,
        write: true,
        execute: false,
    };
    pub const RX: Self = Self {
        read: true,
        write: false,
        execute: true,
    };

    #[must_use]
    pub const fn new(read: bool, write: bool, execute: bool) -> Self {
        Self {
            read,
            write,
            execute,
        }
    }

    /// `rwx`-style string, with `-` for absent bits.
    pub fn as_str(self) -> String {
        let mut s = String::with_capacity(3);
        s.push(if self.read { 'r' } else { '-' });
        s.push(if self.write { 'w' } else { '-' });
        s.push(if self.execute { 'x' } else { '-' });
        s
    }
}

impl fmt::Display for Perms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionKind {
    Code,
    Data,
    ReadOnlyData,
    /// Occupies address space but no file bytes (`.bss`, `__bss`).
    Zero,
    Debug,
    Symbols,
    Relocations,
    #[default]
    Other,
}

/// A named region of the image. Sections are the unit users navigate by.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Section {
    pub name: String,
    pub va: Va,
    pub size: u64,
    pub file_off: FileOffset,
    /// Bytes actually present in the file. Zero for `.bss`-style sections, and less than
    /// `size` whenever the image is larger in memory than on disk.
    pub file_size: u64,
    pub perms: Perms,
    pub kind: SectionKind,
}

impl Section {
    /// Does this section hold bytes we can read from the file?
    pub const fn is_materialised(&self) -> bool {
        self.file_size > 0
    }

    pub const fn contains(&self, va: Va) -> bool {
        va.raw() >= self.va.raw() && va.raw() < self.va.raw().saturating_add(self.size)
    }
}

/// A loadable segment — what the loader actually maps. Sections live inside segments.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Segment {
    pub name: String,
    pub va: Va,
    pub size: u64,
    pub file_off: FileOffset,
    pub file_size: u64,
    pub perms: Perms,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Object,
    Section,
    File,
    Thunk,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Symbol {
    pub name: String,
    /// Human-readable form, when the raw name is mangled.
    pub demangled: Option<String>,
    pub va: Va,
    pub size: Option<u64>,
    pub kind: SymbolKind,
    pub source: Provenance,
    /// Imported from another module, so its address is a stub, not an implementation.
    pub is_import: bool,
    pub is_export: bool,
}

impl Symbol {
    /// What to show the user: the demangled form when there is one.
    pub fn display_name(&self) -> &str {
        self.demangled.as_deref().unwrap_or(&self.name)
    }
}

/// One architecture inside a universal binary.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct Slice {
    pub arch: Arch,
    pub offset: FileOffset,
    pub size: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_width_architectures_are_identified_correctly() {
        // This drives instruction-boundary handling everywhere; getting x86 wrong would
        // silently corrupt backward navigation.
        assert!(!Arch::X86_64.is_fixed_width());
        assert!(!Arch::X86.is_fixed_width());
        assert!(!Arch::Arm.is_fixed_width()); // Thumb interworking
        assert!(Arch::Aarch64.is_fixed_width());
        assert!(Arch::RiscV64.is_fixed_width());
    }

    #[test]
    fn max_insn_len_is_conservative() {
        assert_eq!(Arch::X86_64.max_insn_len(), 15);
        assert_eq!(Arch::Aarch64.max_insn_len(), 4);
        // An unknown architecture must over-estimate, never under-estimate: scanning too
        // far back is slow, scanning too little is wrong.
        assert!(Arch::Unknown.max_insn_len() >= Arch::X86_64.max_insn_len());
    }

    #[test]
    fn arch_bit_widths() {
        assert_eq!(Arch::X86.bits(), 32);
        assert_eq!(Arch::X86_64.bits(), 64);
        assert_eq!(Arch::Aarch64.bits(), 64);
        assert_eq!(Arch::Unknown.bits(), 0);
    }

    #[test]
    fn perms_render_as_rwx() {
        assert_eq!(Perms::RX.to_string(), "r-x");
        assert_eq!(Perms::RW.to_string(), "rw-");
        assert_eq!(Perms::NONE.to_string(), "---");
    }

    #[test]
    fn bss_style_sections_are_not_materialised() {
        let bss = Section {
            name: "__bss".into(),
            va: Va(0x1000),
            size: 0x400,
            file_off: FileOffset(0),
            file_size: 0,
            perms: Perms::RW,
            kind: SectionKind::Zero,
        };
        assert!(!bss.is_materialised());
        assert!(bss.contains(Va(0x1200)));
        assert!(!bss.contains(Va(0x1400)));
    }

    #[test]
    fn display_name_prefers_the_demangled_form() {
        let mut sym = Symbol {
            name: "_ZN4core3fmt5writeE".into(),
            demangled: Some("core::fmt::write".into()),
            va: Va(0x1000),
            size: None,
            kind: SymbolKind::Function,
            source: Provenance::Symbol,
            is_import: false,
            is_export: false,
        };
        assert_eq!(sym.display_name(), "core::fmt::write");
        sym.demangled = None;
        assert_eq!(sym.display_name(), "_ZN4core3fmt5writeE");
    }
}
