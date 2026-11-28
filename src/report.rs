use crate::anomaly::Finding;
use crate::correlate::Timeline;
use crate::model::{severity_counts, Event};

#[derive(Clone, Debug)]
pub struct ReportData {
    pub inputs: Vec<String>,
    pub events: Vec<Event>,
    pub timelines: Vec<Timeline>,
    pub findings: Vec<Finding>,
    pub skipped: usize,
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn to_json(data: &ReportData) -> String {
    let mut out = String::new();
    out.push_str("{\n  \"inputs\": [\n");
    for (index, input) in data.inputs.iter().enumerate() {
        out.push_str(&format!(
            "    \"{}\"{}",
            json_escape(input),
            if index + 1 < data.inputs.len() {
                ","
            } else {
                ""
            }
        ));
        out.push('\n');
    }
    out.push_str("  ],\n");
    out.push_str(&format!("  \"events\": {},\n", data.events.len()));
    out.push_str(&format!("  \"timelines\": {},\n", data.timelines.len()));
    out.push_str(&format!("  \"findings\": {},\n", data.findings.len()));
    out.push_str(&format!("  \"skipped\": {},\n", data.skipped));
    out.push_str("  \"evidence\": [\n");
    for (index, finding) in data.findings.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"actor\": \"{}\",\n",
            json_escape(&finding.actor)
        ));
        out.push_str(&format!(
            "      \"source\": \"{}\",\n",
            json_escape(&finding.source)
        ));
        out.push_str(&format!("      \"score\": {},\n", finding.score));
        out.push_str("      \"reasons\": [\n");
        for (reason_index, reason) in finding.reasons.iter().enumerate() {
            out.push_str(&format!(
                "        {{\"label\": \"{}\", \"points\": {}}}{}",
                json_escape(&reason.label),
                reason.points,
                if reason_index + 1 < finding.reasons.len() {
                    ","
                } else {
                    ""
                }
            ));
            out.push('\n');
        }
        out.push_str("      ]\n    }");
        if index + 1 < data.findings.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

pub fn to_markdown(data: &ReportData) -> String {
    let mut out = String::new();
    out.push_str("# Log report\n\n");
    out.push_str("Inputs: ");
    out.push_str(
        &data
            .inputs
            .iter()
            .map(|value| format!("`{}`", value))
            .collect::<Vec<_>>()
            .join(", "),
    );
    out.push_str("\n\n");
    out.push_str(&format!("Events: {}  \n", data.events.len()));
    out.push_str(&format!("Timelines: {}  \n", data.timelines.len()));
    out.push_str(&format!("Findings: {}  \n", data.findings.len()));
    out.push_str(&format!("Skipped lines: {}\n\n", data.skipped));

    let counts = severity_counts(&data.events);
    out.push_str("## Severities\n\n");
    out.push_str("| Severity | Count |\n|---|---:|\n");
    for severity in ["debug", "info", "notice", "warn", "error", "critical"] {
        if let Some(count) = counts.get(severity) {
            out.push_str(&format!("| {} | {} |\n", severity, count));
        }
    }

    out.push_str("\n## Events\n\n");
    out.push_str(
        "| Timestamp | Actor | Action | Source | Severity | Format |\n|---|---|---|---|---|---|\n",
    );
    for event in &data.events {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            event.timestamp,
            event.actor,
            event.action,
            event.source,
            event.severity.as_str(),
            event.format
        ));
    }

    out.push_str("\n## Timelines\n\n");
    out.push_str("| Actor | Source | Events | Span |\n|---|---|---:|---:|\n");
    for timeline in &data.timelines {
        out.push_str(&format!(
            "| {} | {} | {} | {}s |\n",
            timeline.actor,
            timeline.source,
            timeline.events.len(),
            timeline.span_seconds
        ));
    }

    out.push_str("\n## Findings\n\n");
    out.push_str("| Actor | Source | Score | Reasons |\n|---|---|---:|---|\n");
    for finding in &data.findings {
        let reasons = finding
            .reasons
            .iter()
            .map(|reason| format!("{} (+{})", reason.label, reason.points))
            .collect::<Vec<_>>()
            .join("; ");
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            finding.actor, finding.source, finding.score, reasons
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn report_data() -> ReportData {
        let event = Event::new(
            "2026-11-28T08:00:00Z".to_string(),
            0,
            "alice".to_string(),
            "auth_failure".to_string(),
            "192.0.2.10".to_string(),
            Severity::Warn,
            "failed".to_string(),
            "syslog",
        );
        ReportData {
            inputs: vec!["sample.log".to_string()],
            events: vec![event],
            timelines: Vec::new(),
            findings: Vec::new(),
            skipped: 1,
        }
    }

    #[test]
    fn json_reports_counts() {
        let report = to_json(&report_data());
        assert!(report.contains("\"events\": 1"));
        assert!(report.contains("\"skipped\": 1"));
    }

    #[test]
    fn markdown_reports_severity() {
        let report = to_markdown(&report_data());
        assert!(report.contains("| warn | 1 |"));
        assert!(report.contains("Skipped lines: 1"));
    }

    #[test]
    fn json_escape_handles_quotes() {
        assert_eq!(json_escape("a\"b"), "a\\\"b");
    }

    #[test]
    fn markdown_event_row_present() {
        let report = to_markdown(&report_data());
        assert!(report.contains("| 2026-11-28T08:00:00Z | alice |"));
    }
}
