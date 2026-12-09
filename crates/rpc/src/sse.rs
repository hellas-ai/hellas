//! Server-sent event framing, shared by usage metering and response decoders.
//! CRLF, LF and bare CR each end a line; an empty line ends an event. A
//! trailing CR waits for the next byte so a split CRLF is one terminator.
//! Callers bound memory with [`SseDecoder::buffered`].

/// One dispatched event. `data` joins its `data` lines with LF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<Vec<u8>>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SseDecoder {
    pending: Vec<u8>,
    scan: usize,
    event: Option<Vec<u8>>,
    data: Option<Vec<u8>>,
}

impl SseDecoder {
    pub fn push(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.pending.extend_from_slice(bytes);
        let mut events = Vec::new();
        self.lines(false, &mut events);
        events
    }

    /// The remaining bytes are the final line, and end the final event.
    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut events = Vec::new();
        self.lines(true, &mut events);
        let last = std::mem::take(&mut self.pending);
        self.scan = 0;
        if !last.is_empty() {
            line(&last, &mut self.event, &mut self.data, &mut events);
        }
        line(b"", &mut self.event, &mut self.data, &mut events);
        events
    }

    /// Bytes held for the event being read: its fields and its unended line.
    pub fn buffered(&self) -> usize {
        let field = |value: &Option<Vec<u8>>| value.as_ref().map_or(0, Vec::len);
        let waiting_cr = usize::from(self.pending.last() == Some(&b'\r'));
        field(&self.event) + field(&self.data) + self.pending.len() - waiting_cr
    }

    fn lines(&mut self, eof: bool, events: &mut Vec<SseEvent>) {
        let mut consumed = 0;
        let mut scan = self.scan;
        loop {
            let Some(offset) = self.pending[scan..]
                .iter()
                .position(|b| matches!(b, b'\n' | b'\r'))
            else {
                scan = self.pending.len();
                break;
            };
            let end = scan + offset;
            if !eof && self.pending[end] == b'\r' && end + 1 == self.pending.len() {
                scan = end;
                break;
            }
            let crlf = self.pending[end] == b'\r' && self.pending.get(end + 1) == Some(&b'\n');
            line(
                &self.pending[consumed..end],
                &mut self.event,
                &mut self.data,
                events,
            );
            consumed = end + 1 + usize::from(crlf);
            scan = consumed;
        }
        self.pending.drain(..consumed);
        self.scan = scan - consumed;
    }
}

fn line(
    line: &[u8],
    event: &mut Option<Vec<u8>>,
    data: &mut Option<Vec<u8>>,
    events: &mut Vec<SseEvent>,
) {
    if line.is_empty() {
        let name = event.take();
        if let Some(data) = data.take() {
            events.push(SseEvent { event: name, data });
        }
        return;
    }
    if line[0] == b':' {
        return;
    }
    let (field, value) = match line.iter().position(|b| *b == b':') {
        Some(colon) => {
            let value = &line[colon + 1..];
            (&line[..colon], value.strip_prefix(b" ").unwrap_or(value))
        }
        None => (line, &b""[..]),
    };
    // `id`, `retry` and unknown fields cannot change what an event says.
    match field {
        b"event" => *event = Some(value.to_vec()),
        b"data" => match data {
            Some(data) => {
                data.push(b'\n');
                data.extend_from_slice(value);
            }
            None => *data = Some(value.to_vec()),
        },
        _ => {}
    }
}
