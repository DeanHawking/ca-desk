//! Current time, and dates and periods as text.

use time::OffsetDateTime;

/// Seconds in a day.
pub const DAY: i64 = 86_400;

/// Current time as seconds since 1970.
pub fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// Whole days from now until `ts`. Negative for the past.
pub fn days_left(ts: i64) -> i64 {
    (ts - now()).div_euclid(DAY)
}

/// Date as YYYY-MM-DD.
pub fn format_date(ts: i64) -> String {
    match OffsetDateTime::from_unix_timestamp(ts) {
        Ok(t) => format!("{:04}-{:02}-{:02}", t.year(), t.month() as u8, t.day()),
        Err(_) => "?".into(),
    }
}

/// "less than a day", "1 day" or "5 days".
pub fn count_days(days: i64) -> String {
    match days {
        0 => "less than a day".into(),
        1 => "1 day".into(),
        _ => format!("{days} days"),
    }
}
