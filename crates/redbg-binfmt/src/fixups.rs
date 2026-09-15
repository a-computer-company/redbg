//! dyld chained fixups: making `__DATA` pointers readable on a modern Mach-O.
//!
//! Before macOS 12, a pointer sitting in `__DATA_CONST` held the address it pointed at, and
//! any tool could read it straight out of the file. `LC_DYLD_CHAINED_FIXUPS` replaced that:
//! the slot now holds a packed *chain entry* — a target encoded in 36 bits, an offset to the
//! next fixup on the same page, and a flag saying whether this is a rebase (a pointer into
//! this image) or a bind (an import to be resolved). Read it naively and you get a plausible-
//! looking 64-bit number that points nowhere.
//!
//! That is exactly what defeats structure walking — Objective-C class tables, Swift metadata,
//! vtables — on anything built in the last few years. This module decodes the packing so
//! those walks work again, and says which slots are imports rather than inventing an address
//! for them.
//!
//! Decoding is on demand rather than by walking every chain: the caller has a slot address
//! and the raw word it read, and all this needs to supply is the pointer format in force for
//! that segment. Walking the page chains would visit every fixup in the binary to answer a
//! question about one.

use crate::mmap::MappedFile;
use goblin::mach::MachO;
use goblin::mach::load_command::CommandVariant;

/// What a chain entry turned out to mean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fixup {
    /// A pointer into this image, as an unslid virtual address.
    Rebase(u64),
    /// An import. The address is decided by the loader, so there is none to report; the
    /// ordinal indexes the imports table, and the name is resolved where one is available.
    Bind { ordinal: u32, name: Option<String> },
}

/// One segment's fixup encoding. Formats can differ per segment, so the range matters.
#[derive(Clone, Debug)]
struct SegmentFormat {
    va_start: u64,
    va_end: u64,
    pointer_format: u16,
}

/// The chained-fixup information for an image.
#[derive(Clone, Debug, Default)]
pub struct ChainedFixups {
    segments: Vec<SegmentFormat>,
    /// Import names, indexed by ordinal.
    imports: Vec<String>,
    /// The image base, needed by the offset-relative pointer formats.
    image_base: u64,
}

// Pointer formats. Only the 64-bit ones matter here: redbg lays structures over 64-bit
// images, and the 32-bit formats appear on watchOS and firmware redbg does not walk.
const DYLD_CHAINED_PTR_ARM64E: u16 = 1;
const DYLD_CHAINED_PTR_64: u16 = 2;
const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
const DYLD_CHAINED_PTR_ARM64E_USERLAND: u16 = 9;
const DYLD_CHAINED_PTR_ARM64E_USERLAND24: u16 = 12;

impl ChainedFixups {
    /// Whether this image uses chained fixups at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// Decode the raw word read from the pointer slot at `va`.
    ///
    /// `None` when `va` is in no segment that carries fixups, which means the word is an
    /// ordinary pointer and the caller should use it as it stands.
    #[must_use]
    pub fn decode(&self, va: u64, raw: u64) -> Option<Fixup> {
        let format = self
            .segments
            .iter()
            .find(|s| va >= s.va_start && va < s.va_end)?
            .pointer_format;

        match format {
            DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET => {
                if raw >> 63 & 1 == 1 {
                    // bind: ordinal in the low 24 bits.
                    let ordinal = u32::try_from(raw & 0x00ff_ffff).ok()?;
                    return Some(Fixup::Bind {
                        ordinal,
                        name: self.imports.get(ordinal as usize).cloned(),
                    });
                }
                // rebase: 36-bit target, plus the top 8 bits carried separately.
                let target = raw & 0x0000_000f_ffff_ffff;
                let high8 = (raw >> 36) & 0xff;
                let value = target | (high8 << 56);
                Some(Fixup::Rebase(if format == DYLD_CHAINED_PTR_64_OFFSET {
                    self.image_base.wrapping_add(value)
                } else {
                    value
                }))
            }
            DYLD_CHAINED_PTR_ARM64E
            | DYLD_CHAINED_PTR_ARM64E_USERLAND
            | DYLD_CHAINED_PTR_ARM64E_USERLAND24 => {
                let is_bind = raw >> 62 & 1 == 1;
                if is_bind {
                    // arm64e userland24 widens the ordinal to 24 bits; the others use 16.
                    let bits = if format == DYLD_CHAINED_PTR_ARM64E_USERLAND24 {
                        0x00ff_ffff
                    } else {
                        0x0000_ffff
                    };
                    let ordinal = u32::try_from(raw & bits).ok()?;
                    return Some(Fixup::Bind {
                        ordinal,
                        name: self.imports.get(ordinal as usize).cloned(),
                    });
                }
                // An authenticated rebase keeps only the low 32 bits as a runtime offset;
                // a plain one carries a 43-bit target.
                let authenticated = raw >> 63 & 1 == 1;
                let value = if authenticated {
                    self.image_base.wrapping_add(raw & 0xffff_ffff)
                } else {
                    let target = raw & 0x0000_07ff_ffff_ffff;
                    let high8 = (raw >> 43) & 0xff;
                    let combined = target | (high8 << 56);
                    // The userland formats store an offset from the base; the original
                    // arm64e format stores the address itself.
                    if format == DYLD_CHAINED_PTR_ARM64E {
                        combined
                    } else {
                        self.image_base.wrapping_add(combined)
                    }
                };
                Some(Fixup::Rebase(value))
            }
            // A format redbg does not decode: better to say nothing than to invent an
            // address, so the caller falls back to treating the word as opaque.
            _ => None,
        }
    }

    /// Parse the `LC_DYLD_CHAINED_FIXUPS` blob, if the image has one.
    pub(crate) fn parse(
        file: &MappedFile,
        macho: &MachO,
        slice_offset: u64,
        image_base: u64,
    ) -> Self {
        let Some(cmd) = macho.load_commands.iter().find_map(|lc| match lc.command {
            CommandVariant::DyldChainedFixups(c) => Some(c),
            _ => None,
        }) else {
            return Self::default();
        };
        let start = slice_offset.saturating_add(u64::from(cmd.dataoff));
        let len = usize::try_from(cmd.datasize).unwrap_or(0);
        let Some(blob) = slice_at(file.bytes(), start, len) else {
            return Self::default();
        };

        // dyld_chained_fixups_header: version, starts, imports, symbols, count, formats.
        let starts_offset = read_u32(blob, 4);
        let imports_offset = read_u32(blob, 8);
        let symbols_offset = read_u32(blob, 12);
        let imports_count = read_u32(blob, 16);
        let imports_format = read_u32(blob, 20);

        let imports = read_imports(
            blob,
            imports_offset,
            symbols_offset,
            imports_count,
            imports_format,
        );
        let segments = read_segments(blob, starts_offset, macho, image_base);

        Self {
            segments,
            imports,
            image_base,
        }
    }
}

/// `dyld_chained_starts_in_image` → each segment's pointer format.
fn read_segments(
    blob: &[u8],
    starts_offset: u32,
    macho: &MachO,
    image_base: u64,
) -> Vec<SegmentFormat> {
    let base = starts_offset as usize;
    let seg_count = read_u32(blob, base) as usize;
    // The segments here are indexed the same as the Mach-O's own, which is what gives each
    // format an address range.
    let vm_ranges: Vec<(u64, u64)> = macho
        .segments
        .iter()
        .map(|s| (s.vmaddr, s.vmaddr.saturating_add(s.vmsize)))
        .collect();

    let mut out = Vec::new();
    for i in 0..seg_count {
        let off = read_u32(blob, base + 4 + i * 4);
        // Zero means the segment has no fixups at all.
        if off == 0 {
            continue;
        }
        let seg = base.saturating_add(off as usize);
        // dyld_chained_starts_in_segment: size, page_size, pointer_format, …
        let pointer_format = read_u16(blob, seg + 6);
        let Some(&(va_start, va_end)) = vm_ranges.get(i) else {
            continue;
        };
        let _ = image_base;
        out.push(SegmentFormat {
            va_start,
            va_end,
            pointer_format,
        });
    }
    out
}

/// The imports table, resolved against the symbol string pool.
///
/// Three encodings exist; they differ only in how many bits the name offset gets, and all
/// three put it at the top of a 32- or 64-bit word.
fn read_imports(
    blob: &[u8],
    imports_offset: u32,
    symbols_offset: u32,
    count: u32,
    format: u32,
) -> Vec<String> {
    const DYLD_CHAINED_IMPORT: u32 = 1;
    const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
    const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;

    let base = imports_offset as usize;
    let symbols = symbols_offset as usize;
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let name_offset = match format {
            DYLD_CHAINED_IMPORT => {
                // lib_ordinal:8, weak_import:1, name_offset:23
                let word = read_u32(blob, base + i * 4);
                word >> 9
            }
            DYLD_CHAINED_IMPORT_ADDEND => {
                let word = read_u32(blob, base + i * 8);
                word >> 9
            }
            // lib_ordinal:16, weak_import:1, reserved:15, name_offset:32
            DYLD_CHAINED_IMPORT_ADDEND64 => read_u32(blob, base + i * 16 + 4),
            _ => 0,
        };
        out.push(read_cstr(
            blob,
            symbols.saturating_add(name_offset as usize),
        ));
    }
    out
}

fn slice_at(bytes: &[u8], start: u64, len: usize) -> Option<&[u8]> {
    let start = usize::try_from(start).ok()?;
    bytes.get(start..start.checked_add(len)?)
}

fn read_u32(blob: &[u8], at: usize) -> u32 {
    blob.get(at..at + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, u32::from_le_bytes)
}

fn read_u16(blob: &[u8], at: usize) -> u16 {
    blob.get(at..at + 2)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map_or(0, u16::from_le_bytes)
}

fn read_cstr(blob: &[u8], at: usize) -> String {
    let rest = blob.get(at..).unwrap_or_default();
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(rest.get(..end).unwrap_or_default()).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixups(format: u16, base: u64) -> ChainedFixups {
        ChainedFixups {
            segments: vec![SegmentFormat {
                va_start: 0x1_0000_0000,
                va_end: 0x1_0001_0000,
                pointer_format: format,
            }],
            imports: vec!["_NSObject".to_string(), "_puts".to_string()],
            image_base: base,
        }
    }

    #[test]
    fn a_plain_64_bit_rebase_yields_the_target_address() {
        let f = fixups(DYLD_CHAINED_PTR_64, 0x1_0000_0000);
        // target in the low 36 bits, bind bit clear, `next` in 12..24 which must be ignored.
        let raw = 0x1_0000_5678 | (0x40 << 51);
        assert_eq!(
            f.decode(0x1_0000_1000, raw),
            Some(Fixup::Rebase(0x1_0000_5678))
        );
    }

    #[test]
    fn the_offset_format_is_relative_to_the_image_base() {
        let f = fixups(DYLD_CHAINED_PTR_64_OFFSET, 0x1_0000_0000);
        // A target of 0x5678 means image_base + 0x5678.
        assert_eq!(
            f.decode(0x1_0000_1000, 0x5678),
            Some(Fixup::Rebase(0x1_0000_5678))
        );
    }

    #[test]
    fn a_bind_reports_the_import_rather_than_an_address() {
        let f = fixups(DYLD_CHAINED_PTR_64, 0x1_0000_0000);
        let raw = (1u64 << 63) | 1; // bind, ordinal 1
        assert_eq!(
            f.decode(0x1_0000_1000, raw),
            Some(Fixup::Bind {
                ordinal: 1,
                name: Some("_puts".to_string()),
            })
        );
    }

    #[test]
    fn an_address_outside_every_fixed_up_segment_decodes_to_nothing() {
        // The caller then treats the word as an ordinary pointer, which is what it is.
        let f = fixups(DYLD_CHAINED_PTR_64, 0x1_0000_0000);
        assert_eq!(f.decode(0x2_0000_0000, 0x1234), None);
        assert!(ChainedFixups::default().decode(0x1_0000_1000, 1).is_none());
    }

    #[test]
    fn an_unknown_pointer_format_declines_rather_than_guessing() {
        let f = fixups(0xffff, 0x1_0000_0000);
        assert_eq!(f.decode(0x1_0000_1000, 0x1234), None);
    }
}
