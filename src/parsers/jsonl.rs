use crate::model::{parse_rfc3339, Event, Severity};

fn skip_ws(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\r' | b'\n') {
        index += 1;
    }
    index
}

fn read_string(bytes: &[u8], index: &mut usize) -> Option<String> {
    let mut cursor = skip_ws(bytes, *index);
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    cursor += 1;
    let mut value = String::new();
    while cursor < bytes.len() {
        let byte = bytes[cursor];
        if byte == b'"' {
            *index = cursor + 1;
            return Some(value);
        }
        if byte == b'\\' && cursor + 1 < bytes.len() {
            cursor += 1;
            match bytes[cursor] {
                b'n' => value.push('\n'),
                b'r' => value.push('\r'),
                b't' => value.push('\t'),
                other => value.push(other as char),
            }
        } else {
            value.push(byte as char);
        }
        cursor += 1;
    }
    None
}

fn expect(bytes: &[u8], index: &mut usize, expected: u8) -> bool {
    let cursor = skip_ws(bytes, *index);
    if bytes.get(cursor) == Some(&expected) {
        *index = cursor + 1;
        true
    } else {
        false
    }
}

pub fn parse_object(text: &str) -> Option<Vec<(String, String)>> {
    let bytes = text.as_bytes();
    let mut index = skip_ws(bytes, 0);
    if !expect(bytes, &mut index, b'{') {
        return None;
    }
    let mut fields = Vec::new();
    loop {
        let cursor = skip_ws(bytes, index);
        if bytes.get(cursor) == Some(&b'}') {
            return Some(fields);
        }
        if !fields.is_empty() && !expect(bytes, &mut index, b',') {
            return None;
        }
        let key = read_string(bytes, &mut index)?;
        if !expect(bytes, &mut index, b':') {
            return None;
        }
        let value = read_string(bytes, &mut index)?;
        fields.push((key, value));
    }
}

fn field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

pub fn parse_json_line(line: &str) -> Option<Event> {
    let fields = parse_object(line)?;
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
        "jsonl",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "{\"timestamp\":\"2026-11-28T08:20:00Z\",\"actor\":\"alice\",\"action\":\"token_issue\",\"source\":\"192.0.2.10\",\"severity\":\"info\"}";

    #[test]
    fn parses_simple_object() {
        let fields = parse_object(LINE).expect("object");
        assert_eq!(fields.len(), 5);
        assert_eq!(field(&fields, "actor"), Some("alice"));
    }

    #[test]
    fn parses_json_event() {
        let event = parse_json_line(LINE).expect("json line");
        assert_eq!(event.actor, "alice");
        assert_eq!(event.action, "token_issue");
        assert_eq!(event.format, "jsonl");
    }

    #[test]
    fn parses_escaped_string() {
        let fields = parse_object(r#"{"message":"a\tb"}"#).expect("object");
        assert_eq!(field(&fields, "message"), Some("a\tb"));
    }

    #[test]
    fn rejects_non_object() {
        assert!(parse_object("[]").is_none());
    }

    #[test]
    fn rejects_bad_json() {
        assert!(parse_json_line("{\"timestamp\":\"bad\"}").is_none());
    }

    #[test]
    fn defaults_missing_fields() {
        let line = "{\"timestamp\":\"2026-11-28T08:20:00Z\"}";
        let event = parse_json_line(line).expect("json line");
        assert_eq!(event.actor, "unknown");
        assert_eq!(event.severity, Severity::Info);
    }
}
