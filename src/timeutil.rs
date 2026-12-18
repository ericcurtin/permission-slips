//! Small time helpers (UTC only).

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "unknown".into())
}

pub fn now_epoch() -> f64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    d.as_secs_f64()
}

pub fn epoch_to_rfc3339(epoch: f64) -> String {
    let nanos = (epoch * 1e9) as i128;
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| "unknown".into())
}

pub fn parse_rfc3339(s: &str) -> Option<f64> {
    OffsetDateTime::parse(s, &Rfc3339)
        .ok()
        .map(|t| t.unix_timestamp_nanos() as f64 / 1e9)
}

/// Parse the date line of `llmman log`, for example `Thu Dec 17 01:20:47 2026 +0000`.
pub fn parse_llmman_date(s: &str) -> Option<f64> {
    use time::{Date, Month, PrimitiveDateTime, Time};
    let t: Vec<&str> = s.split_whitespace().collect();
    if t.len() < 5 {
        return None;
    }
    let month = match t[1] {
        "Jan" => Month::January,
        "Feb" => Month::February,
        "Mar" => Month::March,
        "Apr" => Month::April,
        "May" => Month::May,
        "Jun" => Month::June,
        "Jul" => Month::July,
        "Aug" => Month::August,
        "Sep" => Month::September,
        "Oct" => Month::October,
        "Nov" => Month::November,
        "Dec" => Month::December,
        _ => return None,
    };
    let day: u8 = t[2].parse().ok()?;
    let hms: Vec<u8> = t[3].split(':').filter_map(|x| x.parse().ok()).collect();
    if hms.len() != 3 {
        return None;
    }
    let year: i32 = t[4].parse().ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms(hms[0], hms[1], hms[2]).ok()?;
    let mut epoch = PrimitiveDateTime::new(date, time)
        .assume_utc()
        .unix_timestamp() as f64;
    if let Some(off) = t.get(5) {
        if off.len() == 5 {
            let sign = if off.starts_with('-') { -1.0 } else { 1.0 };
            let h: f64 = off[1..3].parse().ok()?;
            let m: f64 = off[3..5].parse().ok()?;
            epoch -= sign * (h * 3600.0 + m * 60.0);
        }
    }
    Some(epoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llmman_date_parses() {
        let e = parse_llmman_date("Thu Dec 17 01:20:47 2026 +0000").unwrap();
        assert_eq!(epoch_to_rfc3339(e), "2026-12-17T01:20:47Z");
    }

    #[test]
    fn rfc3339_round_trip() {
        let e = parse_rfc3339("2026-12-17T01:20:47Z").unwrap();
        assert_eq!(epoch_to_rfc3339(e), "2026-12-17T01:20:47Z");
    }
}
