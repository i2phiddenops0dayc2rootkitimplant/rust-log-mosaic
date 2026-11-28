pub mod combined;
pub mod jsonl;
pub mod keyvalue;
pub mod syslog;

use crate::model::Event;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Syslog,
    Combined,
    JsonLines,
    KeyValue,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Syslog => "syslog",
            Format::Combined => "combined",
            Format::JsonLines => "jsonl",
            Format::KeyValue => "keyvalue",
        }
    }
}

pub fn detect(line: &str) -> Format {
    let trimmed = line.trim_start();
    let first = trimmed.split_whitespace().next().unwrap_or("");
    if crate::model::month_number(first).is_some() {
        Format::Syslog
    } else if trimmed.starts_with('{') {
        Format::JsonLines
    } else if trimmed.contains(" - - [") && trimmed.contains("HTTP/") {
        Format::Combined
    } else if trimmed.split_whitespace().any(|token| token.contains('=')) {
        Format::KeyValue
    } else {
        Format::Syslog
    }
}

pub fn parse_line(line: &str, year: i64) -> Option<Event> {
    match detect(line) {
        Format::Syslog => syslog::parse_syslog_line(line, year),
        Format::Combined => combined::parse_combined_line(line),
        Format::JsonLines => jsonl::parse_json_line(line),
        Format::KeyValue => keyvalue::parse_key_value_line(line),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_syslog() {
        assert_eq!(
            detect("Nov 28 08:00:00 host sshd[1]: message"),
            Format::Syslog
        );
    }

    #[test]
    fn detects_combined() {
        let line =
            "192.0.2.10 - - [28/Nov/2026:08:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"ua\"";
        assert_eq!(detect(line), Format::Combined);
    }

    #[test]
    fn detects_json_and_keyvalue() {
        assert_eq!(detect("{\"a\":1}"), Format::JsonLines);
        assert_eq!(detect("a=1 b=2"), Format::KeyValue);
    }

    #[test]
    fn dispatches_each_format() {
        let lines = [
            "Nov 28 08:00:00 host sshd[1]: Accepted password for alice from 192.0.2.10 port 1 ssh2",
            "{\"timestamp\":\"2026-11-28T08:20:00Z\",\"actor\":\"a\"}",
            "timestamp=2026-11-28T08:30:00Z actor=a action=x source=console severity=info",
        ];
        let events = lines
            .iter()
            .filter_map(|line| parse_line(line, 2026))
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].format, "syslog");
        assert_eq!(events[1].format, "jsonl");
        assert_eq!(events[2].format, "keyvalue");
    }

    #[test]
    fn format_names_are_stable() {
        assert_eq!(Format::KeyValue.as_str(), "keyvalue");
        assert_eq!(Format::Combined.as_str(), "combined");
    }
}
