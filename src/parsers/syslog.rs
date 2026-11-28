use crate::model::{parse_syslog_time, Event, Severity};

fn between(text: &str, start: &str, end: &str) -> Option<String> {
    let begin = text.find(start)? + start.len();
    let tail = &text[begin..];
    let length = if end.is_empty() {
        tail.len()
    } else {
        tail.find(end).unwrap_or(tail.len())
    };
    Some(tail[..length].trim().to_string())
}

fn first_token_after(text: &str, marker: &str) -> Option<String> {
    let begin = text.find(marker)? + marker.len();
    text[begin..]
        .split_whitespace()
        .next()
        .map(|value| value.trim_matches(|ch| ch == ',' || ch == ':').to_string())
}

pub fn parse_syslog_line(line: &str, year: i64) -> Option<Event> {
    let fields = line.splitn(5, ' ').collect::<Vec<_>>();
    if fields.len() < 5 {
        return None;
    }
    let time_text = format!("{} {} {}", fields[0], fields[1], fields[2]);
    let epoch = parse_syslog_time(&time_text, year)?;
    let host = fields[3].trim();
    let rest = fields[4];
    let (process, message) = split_process(rest);
    let (actor, action, source, severity) = interpret_message(message, &process);
    let timestamp = format!("{}T{}Z", date_prefix(year, fields[0], fields[1]), fields[2]);
    Some(Event::new(
        timestamp,
        epoch,
        actor,
        action,
        if source.is_empty() {
            host.to_string()
        } else {
            source
        },
        severity,
        message.to_string(),
        "syslog",
    ))
}

fn split_process(rest: &str) -> (String, &str) {
    if let Some(position) = rest.find(": ") {
        let head = &rest[..position];
        let process = head.split('[').next().unwrap_or(head).trim().to_string();
        (process, &rest[position + 2..])
    } else {
        (
            rest.split_whitespace()
                .next()
                .unwrap_or("syslog")
                .to_string(),
            rest,
        )
    }
}

fn date_prefix(year: i64, month: &str, day: &str) -> String {
    let month_number = crate::model::month_number(month).unwrap_or(1);
    format!(
        "{:04}-{:02}-{:02}",
        year,
        month_number,
        day.parse::<u32>().unwrap_or(1)
    )
}

fn interpret_message(message: &str, process: &str) -> (String, String, String, Severity) {
    let lower = message.to_ascii_lowercase();
    if lower.contains("failed password") {
        let actor = first_token_after(message, " for ").unwrap_or_else(|| "unknown".to_string());
        let source = first_token_after(message, " from ").unwrap_or_else(|| "unknown".to_string());
        (actor, "auth_failure".to_string(), source, Severity::Warn)
    } else if lower.contains("accepted password") || lower.contains("accepted publickey") {
        let actor = first_token_after(message, " for ").unwrap_or_else(|| "unknown".to_string());
        let source = first_token_after(message, " from ").unwrap_or_else(|| "unknown".to_string());
        (actor, "auth_success".to_string(), source, Severity::Notice)
    } else if lower.contains("invalid user") {
        let actor = first_token_after(message, " user ").unwrap_or_else(|| "unknown".to_string());
        let source = first_token_after(message, " from ").unwrap_or_else(|| "unknown".to_string());
        (actor, "invalid_user".to_string(), source, Severity::Warn)
    } else if lower.contains("command=") || lower.contains("sudo") {
        let actor = message
            .split(':')
            .next()
            .unwrap_or("unknown")
            .trim()
            .to_string();
        let command = between(message, "COMMAND=", "").unwrap_or_else(|| "command".to_string());
        (
            actor,
            format!("command {}", command),
            "console".to_string(),
            Severity::Notice,
        )
    } else {
        (
            "system".to_string(),
            process.to_string(),
            String::new(),
            if lower.contains("error") {
                Severity::Error
            } else {
                Severity::Info
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YEAR: i64 = 2026;

    #[test]
    fn parses_failed_password_line() {
        let line = "Nov 28 08:12:01 host-a sshd[123]: Failed password for alice from 192.0.2.10 port 40210 ssh2";
        let event = parse_syslog_line(line, YEAR).expect("auth line");
        assert_eq!(event.actor, "alice");
        assert_eq!(event.action, "auth_failure");
        assert_eq!(event.source, "192.0.2.10");
        assert_eq!(event.severity, Severity::Warn);
        assert!(event.timestamp.starts_with("2026-11-28T08:12:01"));
    }

    #[test]
    fn parses_accepted_password_line() {
        let line = "Nov 28 08:12:03 host-a sshd[123]: Accepted password for alice from 192.0.2.10 port 40212 ssh2";
        let event = parse_syslog_line(line, YEAR).expect("auth line");
        assert_eq!(event.action, "auth_success");
        assert_eq!(event.severity, Severity::Notice);
    }

    #[test]
    fn parses_invalid_user_line() {
        let line = "Nov 28 08:14:00 host-a sshd[9]: Invalid user guest from 192.0.2.30 port 1";
        let event = parse_syslog_line(line, YEAR).expect("auth line");
        assert_eq!(event.actor, "guest");
        assert_eq!(event.action, "invalid_user");
    }

    #[test]
    fn parses_sudo_command_line() {
        let line = "Nov 28 08:13:10 host-a sudo: bob : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/id";
        let event = parse_syslog_line(line, YEAR).expect("sudo line");
        assert_eq!(event.actor, "bob");
        assert!(event.action.contains("id"));
        assert_eq!(event.source, "console");
    }

    #[test]
    fn parses_generic_syslog_line() {
        let line = "Nov 28 08:20:00 host-a kernel: disk error detected";
        let event = parse_syslog_line(line, YEAR).expect("generic line");
        assert_eq!(event.actor, "system");
        assert_eq!(event.severity, Severity::Error);
        assert_eq!(event.source, "host-a");
    }

    #[test]
    fn rejects_short_line() {
        assert!(parse_syslog_line("Nov 28 host-a message", YEAR).is_none());
    }

    #[test]
    fn between_uses_empty_end() {
        assert_eq!(between("x=abc", "x=", "").as_deref(), Some("abc"));
    }
}
