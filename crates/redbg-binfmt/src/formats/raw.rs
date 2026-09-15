//! Headerless bytes: firmware dumps, carved payloads, shellcode.
//!
//! Everything Phase 6 carves out of a firmware image arrives here, because an extracted
//! payload rarely has a container format of its own.

use redbg_model::{BinFormat, Endian, FileOffset, Perms, Result, Section, SectionKind};

use crate::addrmap::MapEntry;
use crate::loader::{ImageParts, LoadedImage, RawOptions, segment};
use crate::mmap::MappedFile;

pub fn load(file: MappedFile, options: RawOptions) -> Result<LoadedImage> {
    let len = file.len();
    let scanned = crate::headers::magic_scan(file.bytes());
    // With no headers there is nothing to say which bytes are code, so the whole blob is
    // mapped `rwx` and the user decides. Claiming to know more would be a guess dressed up
    // as a fact.
    let entry = MapEntry {
        va: options.base,
        size: len,
        file_off: FileOffset::ZERO,
        file_size: len,
        perms: Perms::new(true, true, true),
        name: "raw".into(),
    };
    let sections = vec![Section {
        name: "raw".into(),
        va: options.base,
        size: len,
        file_off: FileOffset::ZERO,
        file_size: len,
        perms: Perms::new(true, true, true),
        kind: SectionKind::Other,
    }];

    Ok(LoadedImage::new(ImageParts {
        file,
        format: BinFormat::Raw,
        arch: options.arch,
        endian: Endian::Little,
        image_base: options.base,
        // No entry point exists, and inventing one would be a lie. The listing opens at the
        // base address instead, via `start_address`.
        entry: None,
        sections,
        segments: vec![segment("raw", &entry)],
        symbols: Vec::new(),
        // No container, so the only question left is what the bytes themselves look like.
        headers: vec![scanned],
        // Headerless bytes declare nothing about themselves.
        function_starts: Vec::new(),
        slices: Vec::new(),
        slice_offset: FileOffset::ZERO,
        entries: vec![entry],
        warnings: vec![format!(
            "opened as raw {} at base {}; no headers, so code and data are indistinguishable",
            options.arch, options.base
        )],
        fixups: crate::fixups::ChainedFixups::default(),
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use redbg_model::{Arch, MemorySource, Va};
    use std::path::Path;

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn raw_blob_maps_entirely_at_the_given_base() {
        let file = MappedFile::open(fixture("firmware.bin")).unwrap();
        let len = file.len();
        let img = load(
            file,
            RawOptions {
                arch: Arch::Aarch64,
                base: Va(0x8000_0000),
            },
        )
        .unwrap();
        assert_eq!(img.format, BinFormat::Raw);
        assert_eq!(img.entry, None);
        assert_eq!(img.start_address(), Some(Va(0x8000_0000)));
        assert_eq!(img.address_map().max_va(), Some(Va(0x8000_0000 + len)));
        assert!(img.is_mapped(Va(0x8000_0000)));
        assert!(!img.is_mapped(Va(0x8000_0000 + len)));
        // The first bytes of the fixture are its header string.
        let head = img.read_slice(Va(0x8000_0000), 8).unwrap();
        assert_eq!(&head[..], b"FIRMWARE");
    }
}
