//! Format-specific parsing. Each module turns one container format into [`ImageParts`].
//!
//! [`ImageParts`]: crate::loader::ImageParts

pub mod elf;
pub mod macho;
pub mod pe;
pub mod raw;

use crate::loader::DetectedFormat;

/// Identify a file from its magic bytes.
///
/// Deliberately independent of the parsers: knowing *what* something claims to be, even
/// when parsing it then fails, produces a far better error message than "unrecognised".
pub fn detect(bytes: &[u8]) -> DetectedFormat {
    let Some(magic) = bytes.get(..4) else {
        return DetectedFormat::Unknown;
    };
    match magic {
        [0x7f, b'E', b'L', b'F'] => DetectedFormat::Elf,
        // Mach-O, both endiannesses and both widths.
        [0xfe, 0xed, 0xfa, 0xce | 0xcf] | [0xce | 0xcf, 0xfa, 0xed, 0xfe] => DetectedFormat::MachO,
        // Universal binary. 0xcafebabe collides with Java class files, which also start
        // with it; Mach-O is the reasonable reading in a reverse-engineering tool, and the
        // parser will reject a class file anyway.
        [0xca, 0xfe, 0xba, 0xbe | 0xbf] | [0xbe, 0xba, 0xfe, 0xca] => DetectedFormat::FatMachO,
        _ if magic.starts_with(b"MZ") => DetectedFormat::Pe,
        _ => DetectedFormat::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_each_format() {
        assert_eq!(detect(b"\x7fELF\x02\x01\x01"), DetectedFormat::Elf);
        assert_eq!(detect(b"\xcf\xfa\xed\xfe...."), DetectedFormat::MachO);
        assert_eq!(detect(b"\xfe\xed\xfa\xcf...."), DetectedFormat::MachO);
        assert_eq!(detect(b"\xca\xfe\xba\xbe...."), DetectedFormat::FatMachO);
        assert_eq!(detect(b"MZ\x90\x00...."), DetectedFormat::Pe);
    }

    #[test]
    fn short_and_unknown_input_is_not_misidentified() {
        assert_eq!(detect(b""), DetectedFormat::Unknown);
        assert_eq!(detect(b"MZ"), DetectedFormat::Unknown); // needs four bytes to decide
        assert_eq!(detect(b"\x7fELF"), DetectedFormat::Elf);
        assert_eq!(detect(b"hello, world"), DetectedFormat::Unknown);
    }
}
