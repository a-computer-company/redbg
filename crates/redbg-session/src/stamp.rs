//! UTC timestamps for session directory names.
//!
//! Session directories are named `<utc-stamp>_<name>_<hash8>` (PLAN.md §7.1), so
//! `ls ~/.redbg/sessions` reads as a work log. That needs a civil date from a Unix
//! timestamp and nothing else — no timezones, no parsing, no locale — so it is 30 lines of
//! arithmetic rather than a dependency.

/// `YYYYMMDDTHHMMSSZ` for the given Unix timestamp.
pub fn format_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// The current time, or the epoch if the clock is before 1970 (which we do not dignify).
pub fn now_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_utc(i64::try_from(secs).unwrap_or(0))
}

/// Howard Hinnant's `civil_from_days`: days since the Unix epoch to (year, month, day).
///
/// Correct across the whole proleptic Gregorian range, which is more than we need but costs
/// nothing — and it gets the century leap rule right, which is where hand-rolled date code
/// usually goes wrong.
fn civil_from_days(epoch_days: i64) -> (i64, u32, u32) {
    // Shift the epoch to 0000-03-01 so that leap day lands at the end of the year.
    let shifted = epoch_days + 719_468;
    let era = shifted.div_euclid(146_097); // 400-year cycle
    let day_of_era = shifted.rem_euclid(146_097); // [0, 146_096]
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153; // [0, 11], March = 0
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1; // [1, 31]
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    }; // [1, 12]

    // Both are bounded by the arithmetic above; the fallbacks cannot trigger and exist only
    // because Law 7 forbids a panicking conversion anywhere near untrusted input.
    (
        if month <= 2 { year + 1 } else { year },
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn known_timestamps() {
        assert_eq!(format_utc(0), "19700101T000000Z");
        assert_eq!(format_utc(1_000_000_000), "20010909T014640Z");
        // 2026-09-12T08:21:00Z (cross-checked against `date -u -r 1789201260`)
        assert_eq!(format_utc(1_789_201_260), "20260912T082100Z");
    }

    #[test]
    fn leap_day_is_handled() {
        // 2024-02-29T00:00:00Z
        assert_eq!(format_utc(1_709_164_800), "20240229T000000Z");
        // 2000-02-29 — the century leap year that trips naive implementations.
        assert_eq!(format_utc(951_782_400), "20000229T000000Z");
    }

    #[test]
    fn year_and_month_boundaries() {
        assert_eq!(format_utc(1_735_689_599), "20241231T235959Z");
        assert_eq!(format_utc(1_735_689_600), "20250101T000000Z");
    }

    #[test]
    fn sort_order_matches_chronological_order() {
        let mut stamps: Vec<String> = [1_789_201_260i64, 0, 1_000_000_000]
            .iter()
            .map(|t| format_utc(*t))
            .collect();
        stamps.sort();
        assert_eq!(
            stamps.first().map(String::as_str),
            Some(format_utc(0).as_str())
        );
        assert_eq!(
            stamps.last().map(String::as_str),
            Some(format_utc(1_789_201_260).as_str())
        );
    }
}
