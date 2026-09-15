//! Header decoding, shared across the formats.
//!
//! Each format builds its own groups — they have nothing in common but the shape — and
//! all of them end with the same whole-file signature scan, which is the one question that
//! does not care what the container is.

use redbg_model::{FileOffset, HeaderGroup};

/// How many signature hits to report before giving up.
///
/// A file full of `PK\x03\x04` is a zip of zips, and listing ten thousand of them helps
/// nobody. The count in the summary stays honest about what was cut.
const MAX_HITS: usize = 256;

/// Magic bytes worth reporting, longest match first at any given offset.
///
/// Four bytes or more, with two exceptions that earn their place: `MZ`, which is only
/// counted when the `e_lfanew` it carries points at a real PE header, and the three-byte
/// gzip magic, which is common enough to be worth one false positive per 16 MB.
const MAGICS: &[(&[u8], &str)] = &[
    (b"MZ", "DOS/PE executable"),
    (b"PE\0\0", "PE header"),
    (b"\x7fELF", "ELF object"),
    (b"\xfe\xed\xfa\xce", "Mach-O, 32-bit"),
    (b"\xfe\xed\xfa\xcf", "Mach-O, 64-bit"),
    (b"\xce\xfa\xed\xfe", "Mach-O, 32-bit byte-swapped"),
    (b"\xcf\xfa\xed\xfe", "Mach-O, 64-bit byte-swapped"),
    (b"\xca\xfe\xba\xbe", "universal binary or Java class"),
    (b"!<arch>\n", "ar archive"),
    (b"PK\x03\x04", "zip entry"),
    (b"PK\x05\x06", "zip end of central directory"),
    (b"\x1f\x8b\x08", "gzip stream"),
    (b"BZh9", "bzip2 stream"),
    (b"\xfd7zXZ\x00", "xz stream"),
    (b"7z\xbc\xaf\x27\x1c", "7-zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\x28\xb5\x2f\xfd", "zstd stream"),
    (b"\x04\x22\x4d\x18", "LZ4 frame"),
    (b"MSCF", "cabinet archive"),
    (b"SQLite format 3\0", "SQLite database"),
    (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"GIF89a", "GIF image"),
    (b"\xff\xd8\xff\xe0", "JPEG image"),
    (b"-----BEGIN ", "PEM block"),
];

/// Every known magic anywhere in the file, not just at offset zero.
///
/// The point is the bytes the container does not declare: an installer's payload, a
/// certificate, an appended archive past the last section. One pass, gated on a table of
/// first bytes, so a large file costs a read rather than a search per signature.
pub(crate) fn magic_scan(bytes: &[u8]) -> HeaderGroup {
    let mut wanted = [false; 256];
    for (magic, _) in MAGICS {
        if let Some(slot) = magic.first().and_then(|b| wanted.get_mut(usize::from(*b))) {
            *slot = true;
        }
    }

    let mut hits = Vec::new();
    let mut truncated = false;
    for (at, byte) in bytes.iter().enumerate() {
        if wanted.get(usize::from(*byte)) != Some(&true) {
            continue;
        }
        let Some(rest) = bytes.get(at..) else {
            continue;
        };
        for (magic, label) in MAGICS {
            if !rest.starts_with(magic) || (*magic == b"MZ" && !points_at_pe(bytes, at)) {
                continue;
            }
            if hits.len() >= MAX_HITS {
                truncated = true;
            } else {
                hits.push((at, *label));
            }
            break;
        }
        if truncated {
            break;
        }
    }

    let summary = match (hits.len(), truncated) {
        (0, _) => "nothing recognised".to_string(),
        (n, false) => format!("{n} found"),
        (n, true) => format!("{n}+ found, stopped counting"),
    };
    let mut group = HeaderGroup::new("file signatures", summary);
    for (at, label) in hits {
        group.push_at(
            format!("{at:#010x}"),
            label,
            FileOffset(u64::try_from(at).unwrap_or(u64::MAX)),
        );
    }
    group
}

/// Does the `MZ` at `at` carry an `e_lfanew` that lands on a PE header?
///
/// Two bytes match by chance every 64 KB, so an unchecked `MZ` turns the list into noise.
fn points_at_pe(bytes: &[u8], at: usize) -> bool {
    let Some(field) = at
        .checked_add(0x3c)
        .and_then(|o| o.checked_add(4).and_then(|e| bytes.get(o..e)))
    else {
        return false;
    };
    let Ok(raw) = <[u8; 4]>::try_from(field) else {
        return false;
    };
    let Ok(rva) = usize::try_from(u32::from_le_bytes(raw)) else {
        return false;
    };
    at.checked_add(rva)
        .and_then(|o| o.checked_add(4).and_then(|e| bytes.get(o..e)))
        == Some(b"PE\0\0")
}

/// Bytes as unbroken lowercase hex — a build id, a uuid, a digest.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Which flag bits are set, alongside the raw value.
pub(crate) fn flags(value: u64, names: &[(u64, &str)]) -> String {
    let set: Vec<&str> = names
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if set.is_empty() {
        format!("{value:#x}")
    } else {
        format!("{value:#x}  {}", set.join(" "))
    }
}

/// A COFF `time_date_stamp` as a UTC date, which is what the field is actually read for.
pub(crate) fn timestamp(secs: u32) -> String {
    let Some((year, month, day)) = civil(secs) else {
        return "0  (not set)".to_string();
    };
    let tod = secs % 86_400;
    format!(
        "{secs:#x}  {year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        tod / 3600,
        tod / 60 % 60,
        tod % 60
    )
}

/// Just the day, for a one-line summary that has no room for the rest.
pub(crate) fn date(secs: u32) -> String {
    civil(secs).map_or_else(
        || "no timestamp".to_string(),
        |(year, month, day)| format!("{year:04}-{month:02}-{day:02}"),
    )
}

/// Seconds since 1970 to a civil date, by Howard Hinnant's shift to a March-based year:
/// with the leap day last, the month lengths form a repeating pattern that closes.
fn civil(secs: u32) -> Option<(i64, i64, i64)> {
    if secs == 0 {
        return None;
    }
    let z = i64::from(secs / 86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    Some((yoe + era * 400 + i64::from(month <= 2), month, day))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_decode_to_utc() {
        assert!(timestamp(0).contains("not set"));
        assert_eq!(date(0), "no timestamp");
        assert_eq!(date(1_740_528_000), "2025-02-26");
        // 2025-02-26T00:00:00Z, the date on the IDA release this was written against.
        assert!(timestamp(1_740_528_000).contains("2025-02-26 00:00:00Z"));
        assert!(timestamp(1).contains("1970-01-01 00:00:01Z"));
    }

    #[test]
    fn a_bare_mz_is_not_a_pe() {
        let mut bytes = vec![0u8; 0x80];
        bytes.splice(0..2, *b"MZ");
        assert!(magic_scan(&bytes).is_empty());
    }

    #[test]
    fn signatures_are_found_away_from_offset_zero() {
        let mut bytes = vec![0u8; 4096];
        bytes.splice(1000..1008, *b"\x89PNG\r\n\x1a\n");
        let group = magic_scan(&bytes);
        assert_eq!(group.fields.len(), 1);
        assert_eq!(
            group.fields.first().map(|f| f.value.as_str()),
            Some("PNG image")
        );
    }
}
