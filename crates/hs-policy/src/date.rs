//! Calendar dates, as days since 1970-01-01.

use std::time::{SystemTime, UNIX_EPOCH};

/// Today's date in UTC.
#[must_use]
pub fn today() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86_400
}

/// Writes a time in seconds since 1970 as in RFC 3339.
#[must_use]
pub fn rfc3339(seconds: u64) -> String {
    let (days, time) = (seconds / 86_400, seconds % 86_400);
    // Eras of 400 years, with years counted from March.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (month, next) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    format!(
        "{:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        era * 400 + year + next,
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

/// Parses `YYYY-MM-DD`, for dates from 1970 on.
#[must_use]
pub fn days_since_epoch(text: &str) -> Option<u64> {
    let mut parts = text.split('-');
    let mut number = |length: usize| -> Option<u64> {
        let part = parts.next()?;
        let valid = part.len() == length && part.bytes().all(|c| c.is_ascii_digit());
        valid.then(|| part.parse().ok())?
    };
    let (year, month, day) = (number(4)?, number(2)?, number(2)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let length = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if parts.next().is_some() || year < 1970 || !(1..=length).contains(&day) {
        return None;
    }
    // Counting years from March puts the leap day at the end.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leap_days = year / 4 - year / 100 + year / 400;
    Some(365 * year + leap_days + (153 * month + 2) / 5 + day - 1 - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_days() {
        // Checked with `date -u -d DATE +%s`, divided by 86400.
        for (text, expected) in [
            ("1970-01-01", 0),
            ("2000-03-01", 11_017),
            ("2024-02-29", 19_782),
            ("2026-12-28", 20_815),
        ] {
            assert_eq!(days_since_epoch(text), Some(expected), "{text}");
            let time = expected * 86_400 + 3 * 3600 + 4 * 60 + 5;
            assert_eq!(rfc3339(time), format!("{text}T03:04:05Z"));
        }
        for bad in [
            "",
            "2026",
            "2026-1-01",
            "2026-13-01",
            "2026-02-29",
            "2026-04-31",
            "2026-00-10",
            "2026-01-00",
            "1969-12-31",
            "2026-01-01-01",
            "+026-01-01",
            "2026-01-01T00:00",
        ] {
            assert_eq!(days_since_epoch(bad), None, "{bad}");
        }
    }
}
