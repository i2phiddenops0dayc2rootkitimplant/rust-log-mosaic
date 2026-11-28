use crate::model::{parse_rfc3339, Event, Severity};

fn split_assignments(line: &str) -> Vec<(String, String)> {
    let tokens = line.split_whitespace();
    let mut fields = Vec::new();
    let mut pending: Option<(String, String)> = None;
    for token in tokens {
        if let Some(position) = token.find('=') {
            if let Some(field) = pending.take() {
                fields.push(field);
            }
            let key = token[..position].to_string();
            let value = token[position + 1..].to_string();
            if value.starts_with('"') && !value.ends_with('"') {
                pending = Some((key, value));
            } else {
                fields.push((key, value.trim_matches('"').to_string()));
            }
        } else if let Some((key, value)) = pending.as_mut() {
            value.push(' ');
            value.push_str(token);
            if token.ends_with('"') {
                fields.push((key.clone(), value.trim_matches('"').to_string()));
                pending = None;
            }
        }
    }
    if let Some(field) = pending {
        fields.push((field.0, field.1.trim_matches('"').to_string()));
    }
    fields
}

fn field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

pub fn parse_key_value_line(line: &str) -> Option<Event> {
    let fields = split_assignments(line);
    if fields.len() < 4 {
        return None;
    }
    let timestamp = field(&fields, "timestamp")?;
    let epoch = parse_rfc3339(timestamp)?;
    Some(Event::new(
        timestamp.to_string(),
        epoch,
        field(&fields, "actor").unwrap_or("unknown").to_string(),
        field(&fields, "action").unwrap_or("event").to_string(),
        field(&fields, "source").unwrap_or("local").to_string(),
        Severity::parse(field(&fields, "severity").unwrap_or("info")),
        field(&fields, "message").unwrap_or("").to_string(),
        "keyvalue",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_basic_assignments() {
        let fields = split_assignments("a=1 b=2");
        assert_eq!(fields.len(), 2);
        assert_eq!(field(&fields, "a"), Some("1"));
    }

    #[test]
    fn splits_quoted_value() {
        let line = "timestamp=2026-11-28T08:30:00Z actor=dave message=\"hello world\"";
        let fields = split_assignments(line);
        assert_eq!(field(&fields, "message"), Some("hello world"));
    }

    #[test]
    fn parses_key_value_event() {
        let line = "timestamp=2026-11-28T08:30:00Z actor=dave action=config_change source=console severity=notice";
        let event = parse_key_value_line(line).expect("kv line");
        assert_eq!(event.actor, "dave");
        assert_eq!(event.severity, Severity::Notice);
        assert_eq!(event.format, "keyvalue");
    }

    #[test]
    fn rejects_missing_timestamp() {
        let line = "actor=dave action=config_change source=console severity=notice";
        assert!(parse_key_value_line(line).is_none());
    }

    #[test]
    fn rejects_short_record() {
        assert!(parse_key_value_line("a=1 b=2").is_none());
    }
}
