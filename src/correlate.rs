use crate::model::Event;

#[derive(Clone, Debug)]
pub struct Timeline {
    pub actor: String,
    pub source: String,
    pub events: Vec<Event>,
    pub span_seconds: i64,
}

pub fn build_timelines(events: &[Event]) -> Vec<Timeline> {
    let mut groups: Vec<Timeline> = Vec::new();
    for event in events {
        if let Some(group) = groups
            .iter_mut()
            .find(|item| item.actor == event.actor && item.source == event.source)
        {
            group.events.push(event.clone());
        } else {
            groups.push(Timeline {
                actor: event.actor.clone(),
                source: event.source.clone(),
                events: vec![event.clone()],
                span_seconds: 0,
            });
        }
    }
    for group in groups.iter_mut() {
        group.events.sort_by_key(|event| event.epoch);
        let first = group.events.first().map(|event| event.epoch).unwrap_or(0);
        let last = group.events.last().map(|event| event.epoch).unwrap_or(0);
        group.span_seconds = last - first;
    }
    groups.sort_by(|a, b| {
        b.events
            .len()
            .cmp(&a.events.len())
            .then(a.actor.cmp(&b.actor))
    });
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn event(actor: &str, source: &str, epoch: i64) -> Event {
        Event::new(
            format!("t{}", epoch),
            epoch,
            actor.to_string(),
            "action".to_string(),
            source.to_string(),
            Severity::Info,
            String::new(),
            "test",
        )
    }

    #[test]
    fn groups_by_actor_and_source() {
        let events = vec![
            event("alice", "192.0.2.10", 1),
            event("bob", "192.0.2.10", 2),
            event("alice", "192.0.2.10", 3),
        ];
        let timelines = build_timelines(&events);
        assert_eq!(timelines.len(), 2);
        assert_eq!(timelines[0].events.len(), 2);
    }

    #[test]
    fn sorts_events_by_epoch() {
        let events = vec![event("a", "s", 10), event("a", "s", 1)];
        let timelines = build_timelines(&events);
        assert_eq!(timelines[0].events[0].epoch, 1);
    }

    #[test]
    fn computes_span() {
        let events = vec![event("a", "s", 10), event("a", "s", 40)];
        let timelines = build_timelines(&events);
        assert_eq!(timelines[0].span_seconds, 30);
    }

    #[test]
    fn empty_input_gives_no_timelines() {
        assert!(build_timelines(&[]).is_empty());
    }

    #[test]
    fn keeps_distinct_sources_separate() {
        let events = vec![event("a", "s1", 1), event("a", "s2", 2)];
        assert_eq!(build_timelines(&events).len(), 2);
    }
}
