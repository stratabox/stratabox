//! Zero-dependency proleptic Gregorian calendar arithmetic (Howard Hinnant's `civil_from_days`
//! and `days_from_civil`), AWS SigV4 UTC timestamp formatting, and strict ISO-8601 / RFC3339
//! cutoff timestamp parsing.

const NS_PER_MS: i128 = 1_000_000;
const NS_PER_SEC: i128 = 1_000_000_000;
const SECS_PER_DAY: i64 = 86_400;

/// Returns `true` iff `year` is a leap year in the proleptic Gregorian calendar.
#[inline]
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Returns the number of days (`28..=31`) in `month` (`1..=12`) of `year`, or `0` if `month` is
/// out of range.
#[inline]
pub const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's `civil_from_days` algorithm: convert days since `1970-01-01` (`0`) into
/// `(year, month, day)` in the proleptic Gregorian calendar (`month` in `1..=12`, `day` in `1..=31`).
#[inline]
pub const fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

/// Howard Hinnant's `days_from_civil` algorithm: convert `(year, month, day)` into days since
/// `1970-01-01` (`0`).
#[inline]
pub const fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Format UNIX epoch seconds into `(amz_datetime, date_stamp)` = `("YYYYMMDDTHHMMSSZ", "YYYYMMDD")`
/// in UTC for AWS Signature Version 4.
pub fn format_amz_datetime(epoch_secs: u64) -> (String, String) {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_datetime = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_datetime, date_stamp)
}

/// Strictly parse an ISO-8601 / RFC3339 date or timestamp into UTC UNIX epoch milliseconds.
///
/// - When `date_only_end_of_day` is `true`, bare `"YYYY-MM-DD"` resolves inclusively to the end
///   of that UTC day (`23:59:59.999Z`); when `false`, it resolves to `00:00:00.000Z`.
/// - Supports `Z`/`z`, `±HH:MM`, `±HHMM`, `±HH`, naive UTC, and fractional seconds (`.` or `,`).
/// - Strictly rejects invalid leap years (`2025-02-29`, `1900-02-29`), invalid month/day lengths,
///   out-of-range clock components (`24:00:00`, `:60`), and trailing garbage.
pub fn parse_iso8601_cutoff_epoch_ms(
    raw: &str,
    date_only_end_of_day: bool,
) -> Result<i64, String> {
    let ns = parse_iso8601_epoch_ns(raw, date_only_end_of_day, false)?;
    Ok(ns.div_euclid(NS_PER_MS) as i64)
}

/// Nanosecond-precision variant of [`parse_iso8601_cutoff_epoch_ms`].
///
/// Setting `allow_leap_second = true` clamps `:60` leap seconds in upstream registry metadata
/// to `:59.999999999` instead of rejecting them.
pub fn parse_iso8601_epoch_ns(
    raw: &str,
    date_only_end_of_day: bool,
    allow_leap_second: bool,
) -> Result<i128, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("timestamp must not be empty".to_string());
    }
    let b = s.as_bytes();
    if b.len() < 10 {
        return Err("expected at least 'YYYY-MM-DD'".to_string());
    }
    if b[4] != b'-' || b[7] != b'-' {
        return Err("expected '-' date separators in 'YYYY-MM-DD'".to_string());
    }

    let year_u = parse_fixed_digits(&b[0..4]).ok_or_else(|| "invalid 4-digit year".to_string())?;
    if year_u == 0 {
        return Err("year must be >= 0001".to_string());
    }
    let year = year_u as i32;
    let month = parse_fixed_digits(&b[5..7]).ok_or_else(|| "invalid 2-digit month".to_string())?;
    let day = parse_fixed_digits(&b[8..10]).ok_or_else(|| "invalid 2-digit day".to_string())?;

    if !(1..=12).contains(&month) {
        return Err(format!("month {month:02} out of range 01..=12"));
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(format!(
            "day {day:02} out of range 01..={max_day:02} for {year:04}-{month:02}"
        ));
    }

    let days = days_from_civil(year, month, day);
    let day_start_secs = days
        .checked_mul(SECS_PER_DAY)
        .ok_or_else(|| "timestamp overflow".to_string())?;

    if b.len() == 10 {
        let epoch_ns = if date_only_end_of_day {
            i128::from(day_start_secs) * NS_PER_SEC + (i128::from(SECS_PER_DAY) * NS_PER_SEC - 1)
        } else {
            i128::from(day_start_secs) * NS_PER_SEC
        };
        return Ok(epoch_ns);
    }

    let sep = b[10];
    if sep != b'T' && sep != b't' && sep != b' ' {
        return Err("expected 'T' or space separator after date".to_string());
    }

    let rest = &b[11..];
    if rest.len() < 8 || rest[2] != b':' || rest[5] != b':' {
        return Err("expected 'HH:MM:SS' time component".to_string());
    }

    let hour = parse_fixed_digits(&rest[0..2]).ok_or_else(|| "invalid 2-digit hour".to_string())?;
    let minute =
        parse_fixed_digits(&rest[3..5]).ok_or_else(|| "invalid 2-digit minute".to_string())?;
    let raw_sec =
        parse_fixed_digits(&rest[6..8]).ok_or_else(|| "invalid 2-digit second".to_string())?;

    if hour > 23 {
        return Err(format!("hour {hour:02} out of range 00..=23"));
    }
    if minute > 59 {
        return Err(format!("minute {minute:02} out of range 00..=59"));
    }
    let max_sec = if allow_leap_second { 60 } else { 59 };
    if raw_sec > max_sec {
        return Err(format!("second {raw_sec:02} out of range 00..={max_sec:02}"));
    }

    let (second, clamped_leap_ns) = if raw_sec == 60 {
        (59u32, Some(999_999_999i128))
    } else {
        (raw_sec, None)
    };

    let mut idx = 8usize;
    let mut subsec_ns = 0i128;

    if idx < rest.len() && (rest[idx] == b'.' || rest[idx] == b',') {
        idx += 1;
        let frac_start = idx;
        let mut scale = 100_000_000i128;
        while idx < rest.len() && rest[idx].is_ascii_digit() {
            if scale > 0 {
                subsec_ns += i128::from(rest[idx] - b'0') * scale;
                scale /= 10;
            }
            idx += 1;
        }
        if idx == frac_start {
            return Err("fractional seconds separator must be followed by digits".to_string());
        }
    }
    if let Some(leap_ns) = clamped_leap_ns {
        subsec_ns = leap_ns;
    }

    let tz = &rest[idx..];
    let offset_secs: i64 = if tz.is_empty()
        || tz == b"Z"
        || tz == b"z"
        || tz == b"+00:00"
        || tz == b"-00:00"
        || tz == b"+0000"
        || tz == b"-0000"
    {
        0
    } else if tz[0] == b'+' || tz[0] == b'-' {
        let sign: i64 = if tz[0] == b'+' { 1 } else { -1 };
        let off_digits = &tz[1..];
        let (off_h, off_m) = match off_digits.len() {
            5 if off_digits[2] == b':' => {
                let h = parse_fixed_digits(&off_digits[0..2])
                    .ok_or_else(|| "invalid timezone offset hour".to_string())?;
                let m = parse_fixed_digits(&off_digits[3..5])
                    .ok_or_else(|| "invalid timezone offset minute".to_string())?;
                (h, m)
            }
            4 => {
                let h = parse_fixed_digits(&off_digits[0..2])
                    .ok_or_else(|| "invalid timezone offset hour".to_string())?;
                let m = parse_fixed_digits(&off_digits[2..4])
                    .ok_or_else(|| "invalid timezone offset minute".to_string())?;
                (h, m)
            }
            2 => {
                let h = parse_fixed_digits(&off_digits[0..2])
                    .ok_or_else(|| "invalid timezone offset hour".to_string())?;
                (h, 0)
            }
            _ => {
                return Err(format!(
                    "invalid timezone designator '{}'",
                    String::from_utf8_lossy(tz)
                ));
            }
        };
        if off_h > 23 || off_m > 59 {
            return Err(format!(
                "timezone offset {off_h:02}:{off_m:02} out of valid range"
            ));
        }
        sign * (i64::from(off_h) * 3600 + i64::from(off_m) * 60)
    } else {
        return Err(format!(
            "unexpected trailing characters '{}'",
            String::from_utf8_lossy(tz)
        ));
    };

    let time_of_day_secs = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let utc_secs = day_start_secs + time_of_day_secs - offset_secs;
    Ok(i128::from(utc_secs) * NS_PER_SEC + subsec_ns)
}

fn parse_fixed_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_and_days_roundtrip_across_eras_and_leap_years() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(1970, 1, 1), 0);

        for days in [-365_242, -1, 0, 1, 10_957, 15_849, 20_148, 100_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }

        let (amz_dt, date_stamp) = format_amz_datetime(1_369_353_600);
        assert_eq!(amz_dt, "20130524T000000Z");
        assert_eq!(date_stamp, "20130524");
    }

    #[test]
    fn iso8601_cutoff_epoch_ms_date_only_timezones_and_validation() {
        assert_eq!(
            parse_iso8601_cutoff_epoch_ms("2025-03-01", true).unwrap(),
            1_740_873_599_999
        );
        assert_eq!(
            parse_iso8601_cutoff_epoch_ms("2025-03-01", false).unwrap(),
            1_740_787_200_000
        );
        let utc = parse_iso8601_cutoff_epoch_ms("2025-03-01T12:00:00Z", true).unwrap();
        assert_eq!(utc, 1_740_830_400_000);
        assert_eq!(
            parse_iso8601_cutoff_epoch_ms("2025-03-01T20:00:00+08:00", true).unwrap(),
            utc
        );
        assert_eq!(
            parse_iso8601_cutoff_epoch_ms("2025-03-01T07:00:00-05:00", true).unwrap(),
            utc
        );
        assert_eq!(
            parse_iso8601_cutoff_epoch_ms("2025-03-01T17:30:00+0530", true).unwrap(),
            utc
        );
        assert!(parse_iso8601_cutoff_epoch_ms("2024-02-29", true).is_ok());
        assert!(parse_iso8601_cutoff_epoch_ms("2000-02-29", true).is_ok());

        for bad in [
            "",
            "   ",
            "not-a-date",
            "2025-02-29",
            "1900-02-29",
            "2100-02-29",
            "2025-04-31",
            "2025-13-01",
            "2025-00-10",
            "2025-03-00",
            "2025-03-32",
            "2025-3-1",
            "2025/03/01",
            "2025-03-01T24:00:00Z",
            "2025-03-01T12:60:00Z",
            "2025-03-01T12:00:60Z",
            "2025-03-01T12:00:00+25:00",
            "2025-03-01T12:00:00+08:60",
            "2025-03-01T12:00:00.",
            "2025-03-01 garbage",
        ] {
            assert!(
                parse_iso8601_cutoff_epoch_ms(bad, true).is_err(),
                "expected error for '{bad}'"
            );
        }
    }
}
