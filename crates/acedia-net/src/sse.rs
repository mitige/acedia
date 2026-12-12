#![forbid(unsafe_code)]
//! server-sent event parsing for the recording proxy. events are recorded as
//! they arrive while the bytes continue to the client unchanged.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub event: String,
    pub id: String,
    pub retry: i64,
    pub data: String,
}

/// reads one complete event: its lines end with a blank line. `Ok(None)`
/// means the bytes so far do not hold a whole event.
pub fn parse_event(bytes: &[u8]) -> Option<(Event, usize)> {
    let text = String::from_utf8_lossy(bytes);
    let mut event = Event {
        event: String::new(),
        id: String::new(),
        retry: 0,
        data: String::new(),
    };
    let mut data_lines: Vec<&str> = Vec::new();
    let mut consumed = 0;
    let mut saw_line = false;
    for line in text.split_inclusive('\n') {
        let body = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        consumed += line.len();
        if body.is_empty() {
            // per the specification an event is dispatched only when its data
            // buffer is not empty; a comment or a bare field is skipped.
            if !saw_line || data_lines.is_empty() {
                saw_line = false;
                event = Event {
                    event: String::new(),
                    id: String::new(),
                    retry: 0,
                    data: String::new(),
                };
                continue;
            }
            event.data = data_lines.join("\n");
            return Some((event, consumed));
        }
        saw_line = true;
        if body.starts_with(':') {
            continue;
        }
        let (field, value) = body.split_once(':').unwrap_or((body, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event.event = value.to_owned(),
            "id" => event.id = value.to_owned(),
            "retry" => event.retry = value.trim().parse().unwrap_or(0),
            "data" => data_lines.push(value),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_dispatched_at_blank_lines() {
        let bytes = b": comment\r\nevent: notice\r\nid: 7\r\nretry: 2500\r\ndata: first\r\ndata: second\r\n\r\nnext";
        let (event, used) = parse_event(bytes).unwrap();
        assert_eq!(
            event,
            Event {
                event: "notice".into(),
                id: "7".into(),
                retry: 2500,
                data: "first\nsecond".into()
            }
        );
        assert_eq!(used, bytes.len() - 4);
        // an unfinished event waits for its blank line.
        assert_eq!(parse_event(b"data: pending\n"), None);
        // a block without data is not dispatched: a comment alone is skipped.
        assert_eq!(parse_event(b": comment\n\n"), None);
        assert_eq!(parse_event(b"event: bare\n\n"), None);
        // a line without a colon is a field with an empty value.
        let (event, _) = parse_event(b"data: x\ndata\n\n").unwrap();
        assert_eq!(event.data, "x\n");
    }
}
