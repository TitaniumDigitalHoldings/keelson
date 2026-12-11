//! Metadata timestamps.
//!
//! TUF and Uptane metadata write expiry times as `YYYY-MM-DDTHH:MM:SSZ`.
//! We accept exactly that form and nothing looser, so two parsers can never
//! disagree about when a file expires.

use std::fmt;

const SECONDS_PER_DAY: i64 = 86_400;
const FIRST_YEAR: i64 = 1970;
const LAST_YEAR: i64 = 9999;
/// 9999-12-31T23:59:59Z, the latest time `parse` can produce.
const LAST_SECOND: i64 = 253_402_300_799;

/// A point in time, in whole seconds since 1970-01-01T00:00:00Z.
///
/// The verifier compares metadata expiry against a `UtcTime` the caller
/// supplies from a secure time source (Uptane 2.1.0 section 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTime(i64);

impl UtcTime {
    /// Builds a time from seconds since the Unix epoch.
    pub const fn from_unix_seconds(seconds: i64) -> Self {
        Self(seconds)
    }

    /// Seconds since the Unix epoch.
    pub const fn unix_seconds(self) -> i64 {
        self.0
    }

    /// Parses `YYYY-MM-DDTHH:MM:SSZ` with a year from 1970 to 9999.
    ///
    /// Returns `None` for any other form, including fractional seconds,
    /// time zone offsets, leap seconds and impossible dates.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 20 {
            return None;
        }
        let separators = [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'Z'),
        ];
        if separators
            .iter()
            .any(|&(index, expected)| bytes.get(index) != Some(&expected))
        {
            return None;
        }
        let year = digits(bytes, 0, 4)?;
        let month = digits(bytes, 5, 2)?;
        let day = digits(bytes, 8, 2)?;
        let hour = digits(bytes, 11, 2)?;
        let minute = digits(bytes, 14, 2)?;
        let second = digits(bytes, 17, 2)?;
        if !(FIRST_YEAR..=LAST_YEAR).contains(&year)
            || !(1..=12).contains(&month)
            || day < 1
            || day > days_in_month(year, month)?
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }
        let mut days: i64 = 0;
        for y in FIRST_YEAR..year {
            days = days.checked_add(days_in_year(y)?)?;
        }
        for m in 1..month {
            days = days.checked_add(days_in_month(year, m)?)?;
        }
        days = days.checked_add(day.checked_sub(1)?)?;
        let seconds = days
            .checked_mul(SECONDS_PER_DAY)?
            .checked_add(hour.checked_mul(3600)?)?
            .checked_add(minute.checked_mul(60)?)?
            .checked_add(second)?;
        Some(Self(seconds))
    }

    fn to_civil(self) -> Option<[i64; 6]> {
        // Outside the range `parse` accepts, so a caller-supplied time
        // cannot make formatting loop for billions of years.
        if !(0..=LAST_SECOND).contains(&self.0) {
            return None;
        }
        let mut days = self.0.checked_div(SECONDS_PER_DAY)?;
        let mut rest = self.0.checked_rem(SECONDS_PER_DAY)?;
        let mut year = FIRST_YEAR;
        loop {
            let length = days_in_year(year)?;
            if days < length {
                break;
            }
            days = days.checked_sub(length)?;
            year = year.checked_add(1)?;
        }
        let mut month = 1;
        loop {
            let length = days_in_month(year, month)?;
            if days < length {
                break;
            }
            days = days.checked_sub(length)?;
            month = month.checked_add(1)?;
        }
        let hour = rest.checked_div(3600)?;
        rest = rest.checked_rem(3600)?;
        let minute = rest.checked_div(60)?;
        let second = rest.checked_rem(60)?;
        Some([year, month, days.checked_add(1)?, hour, minute, second])
    }
}

impl fmt::Display for UtcTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_civil() {
            Some([year, month, day, hour, minute, second]) => write!(
                f,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
            ),
            None => write!(f, "{} seconds since 1970", self.0),
        }
    }
}

fn digits(bytes: &[u8], start: usize, count: usize) -> Option<i64> {
    let end = start.checked_add(count)?;
    bytes.get(start..end)?.iter().try_fold(0_i64, |acc, &b| {
        if b.is_ascii_digit() {
            acc.checked_mul(10)?
                .checked_add(i64::from(b.checked_sub(b'0')?))
        } else {
            None
        }
    })
}

fn is_leap_year(year: i64) -> Option<bool> {
    let by4 = year.checked_rem(4)? == 0;
    let by100 = year.checked_rem(100)? == 0;
    let by400 = year.checked_rem(400)? == 0;
    Some(by4 && (!by100 || by400))
}

fn days_in_year(year: i64) -> Option<i64> {
    Some(if is_leap_year(year)? { 366 } else { 365 })
}

fn days_in_month(year: i64, month: i64) -> Option<i64> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year)? { 29 } else { 28 }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::UtcTime;

    #[test]
    fn parses_epoch_and_known_instants() {
        assert_eq!(
            UtcTime::parse("1970-01-01T00:00:00Z").map(UtcTime::unix_seconds),
            Some(0)
        );
        // 2026-12-15T19:00:00Z is the contest deadline, 1:00 PM CST.
        assert_eq!(
            UtcTime::parse("2026-12-15T19:00:00Z").map(UtcTime::unix_seconds),
            Some(1_797_361_200)
        );
        assert_eq!(
            UtcTime::parse("2000-02-29T23:59:59Z").map(UtcTime::unix_seconds),
            Some(951_868_799)
        );
    }

    #[test]
    fn display_round_trips() {
        for text in [
            "1970-01-01T00:00:00Z",
            "2024-02-29T12:34:56Z",
            "2100-12-31T23:59:59Z",
            "9999-12-31T23:59:59Z",
        ] {
            let parsed = UtcTime::parse(text).map(|t| t.to_string());
            assert_eq!(parsed.as_deref(), Some(text));
        }
    }

    #[test]
    fn rejects_every_other_form() {
        for text in [
            "",
            "2026-12-15",
            "2026-12-15T19:00:00",
            "2026-12-15T19:00:00.5Z",
            "2026-12-15T19:00:00+00:00",
            "2026-12-15 19:00:00Z",
            "2026-12-15t19:00:00z",
            "1969-12-31T23:59:59Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-15T24:00:00Z",
            "2026-12-15T23:60:00Z",
            "2026-12-31T23:59:60Z",
            "+026-12-15T19:00:00Z",
            "2026-1a-15T19:00:00Z",
        ] {
            assert_eq!(UtcTime::parse(text), None, "{text:?} should be rejected");
        }
    }

    #[test]
    fn display_outside_the_parse_range_falls_back_to_seconds() {
        assert_eq!(
            UtcTime::from_unix_seconds(i64::MAX).to_string(),
            "9223372036854775807 seconds since 1970"
        );
        assert_eq!(
            UtcTime::from_unix_seconds(-1).to_string(),
            "-1 seconds since 1970"
        );
        assert_eq!(
            UtcTime::from_unix_seconds(253_402_300_799).to_string(),
            "9999-12-31T23:59:59Z"
        );
    }

    #[test]
    fn orders_by_instant() {
        let earlier = UtcTime::parse("2026-12-14T19:00:00Z");
        let later = UtcTime::parse("2026-12-15T19:00:00Z");
        assert!(earlier < later);
    }
}
