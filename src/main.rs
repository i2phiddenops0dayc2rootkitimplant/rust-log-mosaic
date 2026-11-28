use std::env;
use std::fs;
use std::process::ExitCode;

use rust_log_mosaic::{anomaly, correlate, parsers, report};

const VERSION: &str = "0.1.0";

fn usage() -> &'static str {
    "rust-log-mosaic 0.1.0\n\
Usage:\n\
  rust-log-mosaic normalize --input <FILE> [--input <FILE> ...] [--format <json|markdown>] [--year <YYYY>]\n\
  rust-log-mosaic --help\n\
  rust-log-mosaic --version\n"
}

fn values_after(args: &[String], flag: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        if args[index] == flag {
            if let Some(value) = args.get(index + 1) {
                values.push(value.clone());
                index += 1;
            }
        }
        index += 1;
    }
    values
}

fn single_value(args: &[String], flag: &str, default: &str) -> String {
    values_after(args, flag)
        .into_iter()
        .last()
        .unwrap_or_else(|| default.to_string())
}

fn normalize(args: &[String]) -> Result<String, (u8, String)> {
    let inputs = values_after(args, "--input");
    if inputs.is_empty() {
        return Err((2, "at least one --input file is required".to_string()));
    }
    let format = single_value(args, "--format", "json");
    if format != "json" && format != "markdown" {
        return Err((2, "format must be json or markdown".to_string()));
    }
    let year_text = single_value(args, "--year", "2026");
    let year = year_text
        .parse::<i64>()
        .map_err(|_| (2, "year must be an integer".to_string()))?;
    if !(1970..=9999).contains(&year) {
        return Err((2, "year must be between 1970 and 9999".to_string()));
    }

    let mut events = Vec::new();
    let mut skipped = 0usize;
    for input in &inputs {
        let content = fs::read_to_string(input)
            .map_err(|error| (1, format!("cannot read {}: {}", input, error)))?;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            match parsers::parse_line(line, year) {
                Some(event) => events.push(event),
                None => skipped += 1,
            }
        }
    }
    let timelines = correlate::build_timelines(&events);
    let findings = anomaly::analyze(&timelines, 7, 20);
    let data = report::ReportData {
        inputs,
        events,
        timelines,
        findings,
        skipped,
    };
    Ok(if format == "json" {
        report::to_json(&data)
    } else {
        report::to_markdown(&data)
    })
}

fn run() -> Result<String, (u8, String)> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.iter().any(|item| item == "--help" || item == "-h") {
        return Ok(usage().to_string());
    }
    if args.iter().any(|item| item == "--version" || item == "-V") {
        return Ok(format!("rust-log-mosaic {}\n", VERSION));
    }
    match args.first().map(String::as_str) {
        Some("normalize") => normalize(&args[1..]),
        Some(other) => Err((2, format!("unknown command '{}'", other))),
        None => Err((2, format!("missing command\n{}", usage()))),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(text) => {
            print!("{}", text);
            ExitCode::SUCCESS
        }
        Err((code, error)) => {
            eprintln!("rust-log-mosaic: {}", error);
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_lists_normalize() {
        assert!(usage().contains("normalize"));
    }

    #[test]
    fn values_after_collects_repeated_flags() {
        let args = vec![
            "--input".to_string(),
            "a".to_string(),
            "--input".to_string(),
            "b".to_string(),
        ];
        assert_eq!(values_after(&args, "--input"), vec!["a", "b"]);
    }

    #[test]
    fn single_value_uses_default() {
        let args: Vec<String> = Vec::new();
        assert_eq!(single_value(&args, "--format", "json"), "json");
    }

    #[test]
    fn normalize_rejects_missing_input() {
        let args: Vec<String> = Vec::new();
        assert_eq!(normalize(&args).unwrap_err().0, 2);
    }

    #[test]
    fn normalize_rejects_bad_year() {
        let args = vec![
            "--input".to_string(),
            "examples/auth.log".to_string(),
            "--year".to_string(),
            "bad".to_string(),
        ];
        assert!(normalize(&args)
            .unwrap_err()
            .1
            .contains("year must be an integer"));
    }

    #[test]
    fn version_is_stable() {
        assert_eq!(VERSION, "0.1.0");
    }
}
