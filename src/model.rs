use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Debug,
    Info,
    Notice,
    Warn,
    Error,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Debug => "debug",
            Severity::Info => "info",
            Severity::Notice => "notice",
            Severity::Warn => "warn",
            Severity::Error => "error",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "debug" | "trace" => Severity::Debug,
            "notice" => Severity::Notice,
            "warn" | "warning" => Severity::Warn,
            "error" | "err" => Severity::Error,
            "crit" | "critical" | "alert" | "emerg" => Severity::Critical,
            _ => Severity::Info,
        }
    }

    pub fn from_status(status: u16) -> Self {
        if status >= 500 {
            Severity::Error
        } else if status >= 400 {
            Severity::Warn
        } else {
            Severity::Info
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub timestamp: String,
    pub epoch: i64,
    pub actor: String,
    pub action: String,
    pub source: String,
    pub severity: Severity,
    pub message: String,
    pub format: String,
}

impl Event {
    pub fn new(
        timestamp: String,
        epoch: i64,
        actor: String,
        action: String,
        source: String,
        severity: Severity,
        message: String,
        format: &str,
    ) -> Self {
        Event {
            timestamp,
            epoch,
            actor,
            action,
            source,
            severity,
            message,
            format: format.to_string(),
        }
    }
}

pub fn month_number(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    let short = if lower.len() >= 3 {
        &lower[..3]
    } else {
        &lower[..]
    };
    match short {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = year - if month <= 2 { 1 } else { 0 };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = month as i64 + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn epoch_from_parts(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    offset_seconds: i64,
) -> i64 {
    let days = days_from_civil(year, month, day);
    days * 86_400 + hour as i64 * 3_600 + minute as i64 * 60 + second as i64 - offset_seconds
}

fn parse_time_part(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split(':');
    let hour = parts.next()?.parse::<u32>().ok()?;
    let minute = parts.next()?.parse::<u32>().ok()?;
    let second = parts.next()?.parse::<u32>().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some((hour, minute, second))
}

pub fn parse_rfc3339(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.len() < 20 || text.as_bytes().get(10) != Some(&b'T') {
        return None;
    }
    let year = text.get(0..4)?.parse::<i64>().ok()?;
    let month = text.get(5..7)?.parse::<u32>().ok()?;
    let day = text.get(8..10)?.parse::<u32>().ok()?;
    let (hour, minute, second) = parse_time_part(text.get(11..19)?)?;
    let suffix = &text[19..];
    let offset_seconds = match suffix.as_bytes().first() {
        Some(b'Z') | Some(b'z') => 0,
        Some(b'+') | Some(b'-') if suffix.len() >= 3 => {
            let sign = if suffix.starts_with('-') { -1 } else { 1 };
            let digits = suffix.get(1..)?;
            let base = if digits.contains(':') {
                digits.replace(':', "")
            } else {
                digits.to_string()
            };
            if base.len() != 4 {
                return None;
            }
            let hours = base.get(0..2)?.parse::<i64>().ok()?;
            let minutes = base.get(2..4)?.parse::<i64>().ok()?;
            sign * (hours * 3_600 + minutes * 60)
        }
        _ => return None,
    };
    Some(epoch_from_parts(
        year,
        month,
        day,
        hour,
        minute,
        second,
        offset_seconds,
    ))
}

pub fn parse_syslog_time(value: &str, year: i64) -> Option<i64> {
    let parts = value.split_whitespace().collect::<Vec<_>>();
    if parts.len() < 3 {
        return None;
    }
    let month = month_number(parts[0])?;
    let day = parts[1].parse::<u32>().ok()?;
    let (hour, minute, second) = parse_time_part(parts[2])?;
    Some(epoch_from_parts(year, month, day, hour, minute, second, 0))
}

pub fn parse_combined_time(value: &str) -> Option<i64> {
    let clean = value.trim_start_matches('[').trim_end_matches(']');
    let mut pieces = clean.split_whitespace();
    let date_time = pieces.next()?;
    let offset = pieces.next().unwrap_or("+0000");
    let split = date_time.rfind(':')?;
    let date_with_hour = &date_time[..split];
    let second = date_time[split + 1..].parse::<u32>().ok()?;
    let split = date_with_hour.rfind(':')?;
    let date_with_minute = &date_with_hour[..split];
    let minute = date_with_hour[split + 1..].parse::<u32>().ok()?;
    let split = date_with_minute.rfind(':')?;
    let date = &date_with_minute[..split];
    let hour = date_with_minute[split + 1..].parse::<u32>().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let date_fields = date.split('/').collect::<Vec<_>>();
    if date_fields.len() != 3 {
        return None;
    }
    let day = date_fields[0].parse::<u32>().ok()?;
    let month = month_number(date_fields[1])?;
    let year = date_fields[2].parse::<i64>().ok()?;
    let sign = match offset.as_bytes().first() {
        Some(b'-') => -1,
        _ => 1,
    };
    let digits = offset.trim_start_matches(['+', '-']);
    if digits.len() != 4 {
        return None;
    }
    let hours = digits.get(0..2)?.parse::<i64>().ok()?;
    let minutes = digits.get(2..4)?.parse::<i64>().ok()?;
    let offset_seconds = sign * (hours * 3_600 + minutes * 60);
    Some(epoch_from_parts(
        year,
        month,
        day,
        hour,
        minute,
        second,
        offset_seconds,
    ))
}

pub fn hour_of_day(epoch: i64) -> u32 {
    ((epoch.rem_euclid(86_400)) / 3_600) as u32
}

pub fn severity_counts(events: &[Event]) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for event in events {
        *counts
            .entry(event.severity.as_str().to_string())
            .or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_round_trip() {
        assert_eq!(Severity::parse("WARN"), Severity::Warn);
        assert_eq!(Severity::parse("critical"), Severity::Critical);
        assert_eq!(Severity::Info.as_str(), "info");
    }

    #[test]
    fn severity_from_status() {
        assert_eq!(Severity::from_status(200), Severity::Info);
        assert_eq!(Severity::from_status(404), Severity::Warn);
        assert_eq!(Severity::from_status(503), Severity::Error);
    }

    #[test]
    fn month_number_is_case_insensitive() {
        assert_eq!(month_number("Nov"), Some(11));
        assert_eq!(month_number("JAN"), Some(1));
        assert_eq!(month_number("xyz"), None);
    }

    #[test]
    fn parses_rfc3339_utc() {
        assert_eq!(parse_rfc3339("2026-11-28T08:20:00Z"), Some(1_795_854_000));
    }

    #[test]
    fn parses_rfc3339_offset() {
        let utc = parse_rfc3339("2026-11-28T08:20:00Z").unwrap();
        let offset = parse_rfc3339("2026-11-28T10:20:00+02:00").unwrap();
        assert_eq!(utc, offset);
    }

    #[test]
    fn rejects_bad_rfc3339() {
        assert!(parse_rfc3339("2026-11-28 08:20:00Z").is_none());
    }

    #[test]
    fn parses_syslog_time() {
        let expected = parse_rfc3339("2026-11-28T08:12:01Z").unwrap();
        assert_eq!(parse_syslog_time("Nov 28 08:12:01", 2026), Some(expected));
    }

    #[test]
    fn parses_combined_time() {
        let expected = parse_rfc3339("2026-11-28T08:15:01Z").unwrap();
        let value = "28/Nov/2026:08:15:01 +0000";
        assert_eq!(parse_combined_time(value), Some(expected));
    }

    #[test]
    fn combined_time_honors_offset() {
        let expected = parse_rfc3339("2026-11-28T08:15:01Z").unwrap();
        let value = "28/Nov/2026:10:15:01 +0200";
        assert_eq!(parse_combined_time(value), Some(expected));
    }

    #[test]
    fn hour_of_day_handles_utc() {
        let epoch = parse_rfc3339("2026-11-28T23:10:00Z").unwrap();
        assert_eq!(hour_of_day(epoch), 23);
    }

    #[test]
    fn severity_counts_are_stable() {
        let event = Event::new(
            "2026-11-28T08:00:00Z".to_string(),
            0,
            "a".to_string(),
            "login".to_string(),
            "console".to_string(),
            Severity::Warn,
            "failed".to_string(),
            "test",
        );
        let counts = severity_counts(&[event]);
        assert_eq!(counts.get("warn"), Some(&1));
    }
}
