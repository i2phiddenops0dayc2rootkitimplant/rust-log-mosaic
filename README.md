# rust-log-mosaic

`rust-log-mosaic` reads local log files, normalizes several formats into one event model, groups events into actor and source timelines, and scores anomalies with named rules. It uses the Rust standard library only and makes no network calls.

## Build and use

```sh
cargo build --release
cargo test
./target/debug/rust-log-mosaic --help
./target/debug/rust-log-mosaic normalize --input examples/combined.log --format markdown
```

The `normalize` command accepts one or more `--input` files. Add `--format json` for machine-readable output. `--year` supplies the year for syslog lines, which do not carry one; the default is 2026.

## Input formats

- Syslog and auth.log lines, including common authentication messages and sudo records.
- Combined web access records with a bracketed timestamp and quoted request field.
- JSON lines with `timestamp`, `actor`, `action`, `source`, `severity`, and `message` keys.
- Generic key=value records with the same field names.

Format detection is per line, so one file can hold several formats. Lines that cannot be normalized are counted and skipped.

## Normalized event

Every event carries a timestamp, actor, action, source, severity, message, and source format. Timestamps are converted to a comparable UTC value without external date libraries. Syslog timestamps use the configured year. Access-log offsets are honored.

## Timelines and anomalies

Timelines group events by actor and source, then sort by timestamp. Anomaly rules are explicit:

- burst activity: five or more events within a short window;
- off-hours activity: events outside the configured daytime bounds;
- repeated failures: several failed actions from the same actor and source;
- new source: an actor observed from a source not seen earlier in the same run.

Each finding lists the rules that fired and the points added. Scores are capped and ordered, with the most active timeline first.

## Reports

JSON reports preserve all normalized fields and the rule evidence. Markdown reports render events, timelines, and findings as tables, followed by a skipped-line count.

## Examples and tests

`examples/` holds small mixed-format fixtures. Unit tests use inline fixture strings for every parser, timestamp handling, correlation, each anomaly rule, and both report formats.

Maintainer: Kali Linux Community
