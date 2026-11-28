use crate::model::{month_number, parse_combined_time, Event, Severity};

fn quoted_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let bytes = line.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            index += 1;
            let start = index;
            while index < bytes.len() && bytes[index] != b'"' {
                index += 1;
            }
            fields.push(line[start..index].to_string());
        }
        index += 1;
    }
    fields
}

pub fn parse_combined_line(line: &str) -> Option<Event> {
    let open = line.find('[')?;
    let close = line.find(']')?;
    if close <= open {
        return None;
    }
    let epoch = parse_combined_time(&line[open..=close])?;
    let raw_time = line[open + 1..close]
        .split_whitespace()
        .next()?
        .split(':')
        .collect::<Vec<_>>();
    if raw_time.len() != 4 {
        return None;
    }
    let date = raw_time[0].split('/').collect::<Vec<_>>();
    if date.len() != 3 {
        return None;
    }
    let month = month_number(date[1])?;
    let timestamp = format!(
        "{}-{:02}-{:02}T{}:{}:{}Z",
        date[2], month, date[0], raw_time[1], raw_time[2], raw_time[3]
    );
    let fields = quoted_fields(line);
    let request = fields.first()?.as_str();
    let status_start = line
        .find('"')
        .and_then(|first| {
            line[first + 1..]
                .find('"')
                .map(|second| first + 1 + second + 1)
        })
        .unwrap_or(0);
    let status = line[status_start..]
        .trim_start()
        .split_whitespace()
        .next()?
        .parse::<u16>()
        .ok()?;
    let source = line.split_whitespace().next()?.to_string();
    let mut request_parts = request.split_whitespace();
    let method = request_parts.next().unwrap_or("REQUEST").to_string();
    let path = request_parts.next().unwrap_or("/").to_string();
    Some(Event::new(
        timestamp,
        epoch,
        source.clone(),
        format!("{} {}", method, path),
        source,
        Severity::from_status(status),
        format!("status {} request {}", status, request),
        "combined",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_combined_success() {
        let line = "192.0.2.10 - - [28/Nov/2026:08:15:01 +0000] \"GET /index.html HTTP/1.1\" 200 512 \"-\" \"probe/1\"";
        let event = parse_combined_line(line).expect("combined line");
        assert_eq!(event.actor, "192.0.2.10");
        assert_eq!(event.action, "GET /index.html");
        assert_eq!(event.severity, Severity::Info);
    }

    #[test]
    fn parses_combined_failure() {
        let line = "192.0.2.30 - - [28/Nov/2026:08:15:02 +0000] \"POST /login HTTP/1.1\" 401 128 \"-\" \"probe/1\"";
        let event = parse_combined_line(line).expect("combined line");
        assert_eq!(event.severity, Severity::Warn);
        assert!(event.message.contains("status 401"));
    }

    #[test]
    fn parses_combined_error() {
        let line = "192.0.2.30 - - [28/Nov/2026:08:15:09 +0000] \"GET /fail HTTP/1.1\" 503 0 \"-\" \"probe/1\"";
        let event = parse_combined_line(line).expect("combined line");
        assert_eq!(event.severity, Severity::Error);
    }

    #[test]
    fn quoted_fields_extracts_two_values() {
        let fields = quoted_fields("\"GET / HTTP/1.1\" 200 \"-\" \"ua\"");
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], "GET / HTTP/1.1");
    }

    #[test]
    fn rejects_line_without_brackets() {
        assert!(parse_combined_line("192.0.2.10 GET / HTTP/1.1 200").is_none());
    }
}
