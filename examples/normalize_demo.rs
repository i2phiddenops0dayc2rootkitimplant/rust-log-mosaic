use rust_log_mosaic::{anomaly, correlate, parsers};

fn main() {
    let source = std::fs::read_to_string("examples/auth.log").expect("read example log");
    let events = source
        .lines()
        .filter_map(|line| parsers::parse_line(line, 2026))
        .collect::<Vec<_>>();
    let timelines = correlate::build_timelines(&events);
    let findings = anomaly::analyze(&timelines, 7, 20);
    println!(
        "normalized {} events, {} findings",
        events.len(),
        findings.len()
    );
}
