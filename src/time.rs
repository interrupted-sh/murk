// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Timestamps: the RFC 3339 instants murk writes into vaults, key files and
//! output, and reads back.
//!
//! Murk writes one form, `YYYY-MM-DDTHH:MM:SSZ` (UTC, whole seconds, the
//! fraction truncated). It reads the RFC 3339 grammar older murk versions
//! accepted: a `T`, `t` or space separator, any number of fraction digits
//! (digits past the ninth are dropped), a second of `60`, and an offset of
//! `Z`, `z` or `±HH:MM` up to 23:59 (the sign may be U+2212). Years have
//! exactly four digits. Nothing else parses; in particular no `±HHMM`, `±HH`,
//! or bracketed time zone annotation.
//!
//! An instant is held as a UTC civil datetime rather than a
//! [`jiff::Timestamp`], whose range ends on 9999-12-30: a vault can carry
//! `9999-12-31T23:59:59Z` (`--expires 9999-12-31`), and that must still parse,
//! compare and print unchanged.

use jiff::civil::{Date, DateTime, Time};
use jiff::tz::Offset;
use jiff::{SignedDuration, Timestamp};

/// An instant in UTC, at nanosecond precision.
///
/// Ordering is chronological. A leap second (`:60`) reads as the last
/// nanosecond of the second before it. An instant past
/// 9999-12-31T23:59:59.999999999Z (a year-9999 time with a negative offset)
/// reads as that maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTime(DateTime);

impl UtcTime {
    /// The current time.
    pub fn now() -> Self {
        Self::from(Timestamp::now())
    }

    /// Parse an RFC 3339 timestamp (see the module docs for the grammar).
    pub fn parse(s: &str) -> Option<Self> {
        match parse(s)? {
            Parsed::InRange(t) => Some(t),
            Parsed::PastMax => Some(Self(DateTime::MAX)),
        }
    }

    /// Like [`UtcTime::parse`], but `None` for an instant outside years
    /// 0000–9999 in UTC, which cannot be written back as a four-digit year.
    pub fn parse_in_range(s: &str) -> Option<Self> {
        match parse(s)? {
            Parsed::InRange(t) if t.0.year() >= 0 => Some(t),
            _ => None,
        }
    }

    /// Format as `YYYY-MM-DDTHH:MM:SSZ`, truncating any fraction. A year
    /// before 0000 (reachable only through a positive offset on 0000-01-01)
    /// prints with a sign, e.g. `-0001`.
    pub fn format(self) -> String {
        let dt = self.0;
        let year = dt.year();
        let sign = if year < 0 { "-" } else { "" };
        format!(
            "{sign}{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            year.unsigned_abs(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        )
    }

    /// `self + d`, or `None` past the representable range (year 9999).
    pub fn checked_add(self, d: SignedDuration) -> Option<Self> {
        self.0.checked_add(d).ok().map(Self)
    }

    /// `self - earlier`: negative when `earlier` is after `self`.
    pub fn duration_since(self, earlier: Self) -> SignedDuration {
        self.0.duration_since(earlier.0)
    }
}

impl From<Timestamp> for UtcTime {
    fn from(ts: Timestamp) -> Self {
        Self(Offset::UTC.to_datetime(ts))
    }
}

/// Whole days in `d`, truncated toward zero.
pub(crate) fn whole_days(d: SignedDuration) -> i64 {
    d.as_secs() / 86_400
}

/// A calendar date in the `YYYY-MM-DD` shape older murk read for
/// `--expires`: a year of up to four digits, or any number of digits after a
/// `+` or `-` sign; a month and a day of one or two digits; whitespace allowed
/// before each number. `None` outside years 0000–9999, which cannot be
/// written back as a four-digit year.
pub fn parse_date(s: &str) -> Option<Date> {
    /// Up to `max` leading ASCII digits (at least one), and the rest.
    fn digits(s: &str, max: usize) -> Option<(i64, &str)> {
        let n = s.bytes().take(max).take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        let v = s.as_bytes()[..n].iter().try_fold(0i64, |v, c| {
            v.checked_mul(10)?.checked_add(i64::from(c - b'0'))
        })?;
        Some((v, &s[n..]))
    }
    let s = s.trim_start();
    let (year, rest) = if let Some(unsigned) = s.strip_prefix('-') {
        let (v, rest) = digits(unsigned, usize::MAX)?;
        (-v, rest)
    } else if let Some(unsigned) = s.strip_prefix('+') {
        digits(unsigned, usize::MAX)?
    } else {
        digits(s, 4)?
    };
    let (month, rest) = digits(rest.strip_prefix('-')?.trim_start(), 2)?;
    let (day, rest) = digits(rest.strip_prefix('-')?.trim_start(), 2)?;
    if !rest.is_empty() || !(0..=9999).contains(&year) {
        return None;
    }
    Date::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
    )
    .ok()
}

enum Parsed {
    InRange(UtcTime),
    PastMax,
}

/// Two ASCII digits at `i`, as a number.
fn two_digits(b: &[u8], i: usize) -> Option<i8> {
    match (b.get(i)?, b.get(i + 1)?) {
        (h @ b'0'..=b'9', l @ b'0'..=b'9') => Some(((h - b'0') * 10 + (l - b'0')) as i8),
        _ => None,
    }
}

fn parse(s: &str) -> Option<Parsed> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let year = i16::from(two_digits(b, 0)?) * 100 + i16::from(two_digits(b, 2)?);
    if b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let date = Date::new(year, two_digits(b, 5)?, two_digits(b, 8)?).ok()?;
    let (hour, minute, second) = (two_digits(b, 11)?, two_digits(b, 14)?, two_digits(b, 17)?);
    let mut rest = &b[19..];
    let mut nanos: i32 = 0;
    if let Some((b'.', frac)) = rest.split_first() {
        let digits = frac.iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        for (i, c) in frac[..digits].iter().enumerate() {
            if i < 9 {
                nanos = nanos * 10 + i32::from(c - b'0');
            }
        }
        for _ in digits..9 {
            nanos *= 10;
        }
        rest = &frac[digits..];
    }
    let time = match second {
        // A leap second: the last representable instant of the second before.
        60 => Time::new(hour, minute, 59, 999_999_999).ok()?,
        _ => Time::new(hour, minute, second, nanos).ok()?,
    };
    let offset_secs = parse_offset(rest)?;
    let local = DateTime::from_parts(date, time);
    Some(
        match local.checked_sub(SignedDuration::from_secs(offset_secs)) {
            Ok(utc) => Parsed::InRange(UtcTime(utc)),
            // Only a negative offset can push a valid four-digit date past the
            // top of the range; the bottom (year -9999) is out of reach.
            Err(_) => Parsed::PastMax,
        },
    )
}

/// `Z`, `z`, or `±HH:MM` (sign `+`, `-` or U+2212, hours to 23, minutes to
/// 59), and nothing after it. Seconds east of UTC.
fn parse_offset(b: &[u8]) -> Option<i64> {
    if let [b'Z' | b'z'] = b {
        return Some(0);
    }
    let (negative, rest) = match b {
        [b'+', rest @ ..] => (false, rest),
        // `-` or U+2212 MINUS SIGN.
        [b'-', rest @ ..] | [0xE2, 0x88, 0x92, rest @ ..] => (true, rest),
        _ => return None,
    };
    let [_, _, b':', _, _] = rest else {
        return None;
    };
    let (hours, minutes) = (two_digits(rest, 0)?, two_digits(rest, 3)?);
    if hours > 23 || minutes > 59 {
        return None;
    }
    let secs = i64::from(hours) * 3600 + i64::from(minutes) * 60;
    Some(if negative { -secs } else { secs })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> String {
        UtcTime::parse(s)
            .unwrap_or_else(|| panic!("{s:?} should parse"))
            .format()
    }

    #[test]
    fn format_is_whole_second_utc_with_z() {
        let t = UtcTime::from(Timestamp::from_second(1_781_575_200).unwrap());
        assert_eq!(t.format(), "2026-06-16T02:00:00Z");
        let t = UtcTime::from(Timestamp::new(1_781_575_200, 999_999_999).unwrap());
        assert_eq!(t.format(), "2026-06-16T02:00:00Z", "fraction truncates");
        let t = UtcTime::from(Timestamp::from_nanosecond(-500_000_000).unwrap());
        assert_eq!(
            t.format(),
            "1969-12-31T23:59:59Z",
            "truncates toward the past"
        );
        assert_eq!(p("0001-01-01T00:00:00Z"), "0001-01-01T00:00:00Z");
        assert_eq!(p("0000-01-01T00:00:00+01:00"), "-0001-12-31T23:00:00Z");
        assert_eq!(p("9999-12-31T23:59:59Z"), "9999-12-31T23:59:59Z");
        assert_eq!(
            UtcTime::parse(&t.format()),
            Some(UtcTime::from(Timestamp::from_second(-1).unwrap()))
        );
        let now = crate::now_utc();
        assert_eq!(now.len(), 20);
        assert!(now.ends_with('Z') && !now.contains('.'));
    }

    #[test]
    fn parse_date_reads_what_older_murk_read() {
        for (input, date) in [
            ("2026-09-01", "2026-09-01"),
            ("2026-9-1", "2026-09-01"),
            ("2026- 9- 1", "2026-09-01"),
            (" 2026-09-01", "2026-09-01"),
            ("26-09-01", "0026-09-01"),
            ("+2026-09-01", "2026-09-01"),
            ("+002026-09-01", "2026-09-01"),
            ("-0-01-01", "0000-01-01"),
            ("9999-12-31", "9999-12-31"),
            ("2024-02-29", "2024-02-29"),
        ] {
            assert_eq!(
                parse_date(input).map(|d| d.to_string()).as_deref(),
                Some(date),
                "{input:?}"
            );
        }
        for bad in [
            "",
            "2026",
            "2026-09",
            "2026-09-01 ",
            "2026-09-01T00:00:00Z",
            "20260-09-01",
            "2026-009-01",
            "2026/09/01",
            "- 2026-09-01",
            "2026 -09-01",
            "2026-13-01",
            "2026-02-29",
            "2026-09-00",
            "+12026-09-01",
            "-1-01-01",
            "+99999999999999999999-01-01",
        ] {
            assert_eq!(parse_date(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn parses_every_form_older_murk_accepted() {
        for (input, utc) in [
            ("2026-06-16T02:00:00Z", "2026-06-16T02:00:00Z"),
            ("2026-06-16t02:00:00z", "2026-06-16T02:00:00Z"),
            ("2026-06-16 02:00:00Z", "2026-06-16T02:00:00Z"),
            ("2026-06-16T02:00:00+00:00", "2026-06-16T02:00:00Z"),
            ("2026-06-16T02:00:00-00:00", "2026-06-16T02:00:00Z"),
            ("2026-06-16T04:30:00+02:30", "2026-06-16T02:00:00Z"),
            ("2026-06-15T22:00:00-04:00", "2026-06-16T02:00:00Z"),
            ("2026-06-15T22:00:00\u{2212}04:00", "2026-06-16T02:00:00Z"),
            ("2026-06-16T23:59:00+23:59", "2026-06-16T00:00:00Z"),
            ("2026-06-16T00:00:00-23:59", "2026-06-16T23:59:00Z"),
            ("2026-06-16T02:00:00.5Z", "2026-06-16T02:00:00Z"),
            ("2026-06-16T02:00:00.123456789123Z", "2026-06-16T02:00:00Z"),
            (
                "2026-06-16T02:00:00.000000000+01:00",
                "2026-06-16T01:00:00Z",
            ),
            ("2026-06-30T23:59:60Z", "2026-06-30T23:59:59Z"),
            ("2026-06-16T12:34:60.25Z", "2026-06-16T12:34:59Z"),
            ("2024-02-29T00:00:00Z", "2024-02-29T00:00:00Z"),
            ("0000-01-01T00:00:00Z", "0000-01-01T00:00:00Z"),
        ] {
            assert_eq!(p(input), utc, "{input:?}");
        }
    }

    #[test]
    fn fraction_keeps_nanoseconds_and_drops_the_rest() {
        let base = UtcTime::parse("2026-06-16T02:00:00Z").unwrap();
        for (input, nanos) in [
            ("2026-06-16T02:00:00.5Z", 500_000_000),
            ("2026-06-16T02:00:00.000000001Z", 1),
            ("2026-06-16T02:00:00.0000000019Z", 1),
            ("2026-06-16T02:00:00.123456789Z", 123_456_789),
        ] {
            let t = UtcTime::parse(input).unwrap();
            assert_eq!(
                t.duration_since(base),
                SignedDuration::new(0, nanos),
                "{input:?}"
            );
        }
    }

    #[test]
    fn leap_second_orders_between_its_neighbours() {
        let leap = UtcTime::parse("2026-06-30T23:59:60Z").unwrap();
        assert!(UtcTime::parse("2026-06-30T23:59:59.999Z").unwrap() < leap);
        assert!(leap < UtcTime::parse("2026-07-01T00:00:00Z").unwrap());
    }

    #[test]
    fn rejects_what_older_murk_rejected() {
        for bad in [
            "",
            "soon",
            "2026-06-16",
            "2026-06-16T02:00:00",
            "2026-06-16T02:00Z",
            "2026-06-16T02:00:00ZZ",
            "2026-06-16T02:00:00Z ",
            " 2026-06-16T02:00:00Z",
            "2026-06-16_02:00:00Z",
            "2026-6-16T02:00:00Z",
            "+2026-06-16T02:00:00Z",
            "20260-06-16T02:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-06-31T00:00:00Z",
            "2026-06-16T24:00:00Z",
            "2026-06-16T02:60:00Z",
            "2026-06-16T02:00:61Z",
            "2026-06-16T02:00:00.Z",
            "2026-06-16T02:00:00,5Z",
            "2026-06-16T02:00:00+0200",
            "2026-06-16T02:00:00+02",
            "2026-06-16T02:00:00+2:00",
            "2026-06-16T02:00:00+24:00",
            "2026-06-16T02:00:00+02:60",
            "2026-06-16T02:00:00+02:00:00",
            "2026-06-16T02:00:00UTC",
            "2026-06-16T02:00:00Z[UTC]",
            "2026-06-16T02:00:00+00:00[UTC]",
            "２０２６-06-16T02:00:00Z",
        ] {
            assert_eq!(UtcTime::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn past_year_9999_saturates_or_refuses() {
        let late = "9999-12-31T23:00:00-01:00";
        assert_eq!(p(late), "9999-12-31T23:59:59Z");
        assert_eq!(UtcTime::parse_in_range(late), None);
        assert!(UtcTime::parse("9999-12-31T23:59:59Z").unwrap() < UtcTime::parse(late).unwrap());
        assert_eq!(
            UtcTime::parse_in_range("9999-12-31T23:59:59Z").map(UtcTime::format),
            Some("9999-12-31T23:59:59Z".into())
        );
    }

    #[test]
    fn arithmetic() {
        let t = UtcTime::parse("2026-06-16T02:00:00Z").unwrap();
        let later = t.checked_add(SignedDuration::from_hours(24 * 365)).unwrap();
        assert_eq!(later.format(), "2027-06-16T02:00:00Z");
        assert_eq!(whole_days(later.duration_since(t)), 365);
        assert_eq!(whole_days(t.duration_since(later)), -365);
        assert_eq!(whole_days(SignedDuration::from_secs(86_399)), 0);
        assert_eq!(whole_days(SignedDuration::from_secs(-86_399)), 0);
        let max = UtcTime::parse("9999-12-31T00:00:00Z").unwrap();
        assert_eq!(max.checked_add(SignedDuration::from_hours(24)), None);
    }
}
