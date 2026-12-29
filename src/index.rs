//! Reads `index.txt`, the database of OpenSSL.
//! It tells which certificates the CA has issued and which are revoked.

use time::{Date, Month, PrimitiveDateTime, Time};

/// One line of the database: one certificate.
pub struct IndexRow {
    pub revoked: bool,
    pub not_after: i64,
    pub revoked_at: Option<i64>,
    pub reason: Option<String>,
    pub serial: String,
    pub cn: String,
}

impl IndexRow {
    /// Parses "flag TAB expiry TAB revocation TAB serial TAB file TAB subject".
    pub fn parse(line: &str) -> Option<Self> {
        let fields: Vec<&str> = line.split('\t').collect();
        let [flag, expiry, revocation, serial, _file, subject] = fields[..] else {
            return None;
        };
        // "date" or "date,reason".
        let mut revocation = revocation.splitn(2, ',');
        let revoked_at = revocation.next().and_then(asn1_time);
        let reason = revocation.next().map(str::to_owned);
        let serial = match serial.trim_start_matches("00") {
            "" => "00",
            serial => serial,
        };
        let cn = subject.split('/').find_map(|p| p.strip_prefix("CN="));
        Some(IndexRow {
            revoked: flag == "R",
            not_after: asn1_time(expiry)?,
            revoked_at,
            reason,
            serial: serial.to_owned(),
            cn: cn.unwrap_or(subject).to_owned(),
        })
    }
}

/// Parses YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ.
fn asn1_time(value: &str) -> Option<i64> {
    let digits = value.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match digits.len() {
        12 => {
            let short: i32 = digits[..2].parse().ok()?;
            let century = if short < 50 { 2000 } else { 1900 };
            (century + short, &digits[2..])
        }
        14 => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    // Month, day, hour, minute and second, two digits each.
    let part = |i: usize| rest[i * 2..i * 2 + 2].parse::<u8>().ok();
    let date = Date::from_calendar_date(year, Month::try_from(part(0)?).ok()?, part(1)?).ok()?;
    let time = Time::from_hms(part(2)?, part(3)?, part(4)?).ok()?;
    let moment = PrimitiveDateTime::new(date, time).assume_utc();
    Some(moment.unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::format_date;

    #[test]
    fn rows() {
        let r = IndexRow::parse(
            "R\t290326143909Z\t261222143910Z,superseded\t1EC2\tunknown\t/C=US/CN=bob",
        )
        .unwrap();
        assert!(r.revoked);
        assert_eq!((r.serial.as_str(), r.cn.as_str()), ("1EC2", "bob"));
        assert_eq!(r.reason.as_deref(), Some("superseded"));
        assert_eq!(format_date(r.not_after), "2029-03-26");
        assert_eq!(format_date(r.revoked_at.unwrap()), "2026-12-22");
        assert!(IndexRow::parse("garbage").is_none());
    }

    #[test]
    fn dates_after_2050() {
        assert_eq!(
            format_date(asn1_time("20551231000000Z").unwrap()),
            "2055-12-31"
        );
        assert_eq!(asn1_time("99Z"), None);
    }
}
