use std::collections::{HashMap, HashSet};

use crate::correlate::Timeline;
use crate::model::{hour_of_day, Event};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    pub label: String,
    pub points: u32,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub actor: String,
    pub source: String,
    pub score: u32,
    pub reasons: Vec<Reason>,
}

fn is_failure(event: &Event) -> bool {
    let lower = event.action.to_ascii_lowercase();
    lower.contains("fail")
        || lower.contains("invalid")
        || lower.contains("401")
        || lower.contains("403")
        || event.severity.as_str() == "error"
}

fn burst_count(events: &[Event], window: i64) -> usize {
    let mut best = 0usize;
    for (index, event) in events.iter().enumerate() {
        let count = events[index..]
            .iter()
            .take_while(|other| other.epoch - event.epoch <= window)
            .count();
        best = best.max(count);
    }
    best
}

pub fn analyze(timelines: &[Timeline], off_hours_start: u32, off_hours_end: u32) -> Vec<Finding> {
    let mut first_source: HashMap<String, String> = HashMap::new();
    let mut findings = Vec::new();
    for timeline in timelines {
        let mut reasons = Vec::new();
        let burst = burst_count(&timeline.events, 60);
        if burst >= 5 {
            reasons.push(Reason {
                label: format!("{} events within 60 seconds", burst),
                points: 35,
            });
        }
        let off_hours = timeline
            .events
            .iter()
            .filter(|event| {
                let hour = hour_of_day(event.epoch);
                hour < off_hours_start || hour >= off_hours_end
            })
            .count();
        if off_hours > 0 {
            reasons.push(Reason {
                label: format!("{} event(s) outside daytime bounds", off_hours),
                points: 15,
            });
        }
        let failures = timeline
            .events
            .iter()
            .filter(|event| is_failure(event))
            .count();
        if failures >= 3 {
            reasons.push(Reason {
                label: format!("{} failed action(s)", failures),
                points: 25,
            });
        }
        let entry = first_source
            .entry(timeline.actor.clone())
            .or_insert_with(|| timeline.source.clone());
        if entry != &timeline.source && timeline.events.len() <= 2 {
            reasons.push(Reason {
                label: "source is new for this actor".to_string(),
                points: 10,
            });
        }
        if reasons.is_empty() {
            continue;
        }
        let score = reasons
            .iter()
            .map(|reason| reason.points)
            .sum::<u32>()
            .min(100);
        findings.push(Finding {
            actor: timeline.actor.clone(),
            source: timeline.source.clone(),
            score,
            reasons,
        });
    }
    findings.sort_by(|a, b| b.score.cmp(&a.score).then(a.actor.cmp(&b.actor)));
    findings
}

pub fn distinct_sources(events: &[Event]) -> HashMap<String, HashSet<String>> {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    for event in events {
        map.entry(event.actor.clone())
            .or_default()
            .insert(event.source.clone());
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::build_timelines;
    use crate::model::Severity;

    fn event(actor: &str, source: &str, epoch: i64, action: &str) -> Event {
        Event::new(
            format!("t{}", epoch),
            epoch,
            actor.to_string(),
            action.to_string(),
            source.to_string(),
            Severity::Warn,
            String::new(),
            "test",
        )
    }

    fn timeline(events: Vec<Event>) -> Timeline {
        let mut groups = build_timelines(&events);
        groups.remove(0)
    }

    #[test]
    fn no_rules_gives_no_finding() {
        let timeline = timeline(vec![event("a", "s", 36_000, "login")]);
        assert!(analyze(&[timeline], 7, 20).is_empty());
    }

    #[test]
    fn burst_rule_fires() {
        let events = (0..5)
            .map(|index| event("a", "s", 36_000 + index, "login"))
            .collect();
        let findings = analyze(&[timeline(events)], 7, 20);
        assert_eq!(findings[0].score, 35);
        assert!(findings[0].reasons[0].label.contains("60 seconds"));
    }

    #[test]
    fn off_hours_rule_fires() {
        let events = vec![event("a", "s", 23 * 3_600, "login")];
        let findings = analyze(&[timeline(events)], 7, 20);
        assert_eq!(findings[0].score, 15);
        assert!(findings[0].reasons[0].label.contains("daytime"));
    }

    #[test]
    fn repeated_failures_rule_fires() {
        let events = (0..3)
            .map(|index| event("a", "s", 36_000 + index, "auth_failure"))
            .collect();
        let findings = analyze(&[timeline(events)], 7, 20);
        assert_eq!(findings[0].score, 25);
        assert!(findings[0].reasons[0].label.contains("failed"));
    }

    #[test]
    fn new_source_rule_fires() {
        let first = timeline(vec![
            event("a", "s1", 36_000, "login"),
            event("a", "s1", 36_010, "login"),
        ]);
        let second = timeline(vec![event("a", "s2", 36_020, "login")]);
        let findings = analyze(&[first, second], 7, 20);
        assert!(findings.iter().any(|finding| finding.score == 10));
    }

    #[test]
    fn score_is_capped() {
        let events = (0..5)
            .map(|index| event("a", "s", 23 * 3_600 + index, "auth_failure"))
            .collect();
        let findings = analyze(&[timeline(events)], 7, 20);
        assert_eq!(findings[0].score, 75);
    }

    #[test]
    fn distinct_sources_tracks_actor() {
        let map = distinct_sources(&[event("a", "s1", 1, "x"), event("a", "s2", 2, "x")]);
        assert_eq!(map.get("a").map(|set| set.len()), Some(2));
    }
}
