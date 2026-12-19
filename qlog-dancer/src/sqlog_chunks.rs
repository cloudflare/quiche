// Copyright (C) 2025, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use qlog::reader::Event;

#[derive(Default)]
enum Record {
    #[default]
    Preamble,
    Header,
    Event,
    Complete,
}

#[derive(Default)]
pub(crate) struct SqlogChunks {
    record: Record,
    partial: Vec<u8>,
    pub(crate) events: Vec<Event>,
}

impl SqlogChunks {
    pub(crate) fn process_chunk(&mut self, chunk: &[u8]) {
        for (i, part) in chunk.split(|&b| b == 0x1e).enumerate() {
            // Only a record separator starts a new record. The first part
            // of a chunk continues the previous one, even across many reads.
            if i != 0 {
                self.record = match self.record {
                    Record::Preamble | Record::Header => Record::Header,
                    Record::Event | Record::Complete => Record::Event,
                };
                self.partial.clear();
            }

            match self.record {
                Record::Header => {
                    // The browser only needs to know that a header was present.
                    if !part.trim_ascii().is_empty() {
                        self.record = Record::Complete;
                    }
                    continue;
                },
                Record::Preamble | Record::Complete => continue,
                Record::Event => (),
            }

            // Borrow complete records directly from the chunk. Only join
            // slices when the event started in a previous read.
            let bytes = if self.partial.is_empty() {
                part
            } else {
                self.partial.extend_from_slice(part);
                &self.partial
            };

            // There is no EOF signal. A closing brace can also end a nested
            // value, so keep the fragment if parsing is still incomplete.
            if part.trim_ascii_end().ends_with(b"}") {
                if let Some(event) = parse_event(bytes) {
                    self.events.push(event);
                    self.partial.clear();
                    self.record = Record::Complete;
                    continue;
                }
            }
            if self.partial.is_empty() {
                self.partial.extend_from_slice(part);
            }
        }
    }

    pub(crate) fn try_read_event(&mut self, buf: &[u8]) -> Result<(), String> {
        let event = parse_event(buf).ok_or_else(|| "not read".to_string())?;
        self.events.push(event);
        Ok(())
    }
}

fn parse_event(buf: &[u8]) -> Option<Event> {
    serde_json::from_slice(buf)
        .map(Event::Qlog)
        .or_else(|_| serde_json::from_slice(buf).map(Event::Json))
        .ok()
}

#[test]
fn events_are_independent_of_chunk_size() {
    let log = concat!(
        "\x1e{}\n",
        "\x1e{\"time\":1,\"name\":\"quic:recovery_metrics_updated\",",
        "\"data\":{\"smoothed_rtt\":42}}\n",
        "\x1e{\"time\":2,\"name\":\"test:note\",",
        "\"data\":{\"nested\":{\"text\":\"café\"}}}",
    );
    for size in (1..=log.len()).rev() {
        let mut decoder = SqlogChunks::default();
        for chunk in log.as_bytes().chunks(size) {
            decoder.process_chunk(chunk);
        }
        let [Event::Qlog(_), Event::Json(note)] = decoder.events.as_slice()
        else {
            panic!("unexpected events for chunk size {size}");
        };
        assert_eq!(note.data["nested"]["text"], "café");
    }
}

#[test]
fn skips_invalid_records_and_repeated_separators() {
    let mut decoder = SqlogChunks::default();
    decoder.process_chunk(b"\x1e\x1e{}\x1e{");
    decoder.process_chunk(b"broken\x1e\x1e");
    let event = br#"{"time":1,"name":"test:note","data":{}}"#;
    decoder.process_chunk(event);
    assert_eq!(decoder.events.len(), 1);
    assert!(decoder.try_read_event(b"{").is_err());
    decoder.try_read_event(event).unwrap();
    assert_eq!(decoder.events.len(), 2);
}

#[test]
fn only_fragmented_events_need_buffering() {
    let mut decoder = SqlogChunks::default();
    decoder.process_chunk(b"preamble\x1e{");
    decoder.process_chunk(b"}\n\x1e");
    let event = br#"{"time":1,"name":"test:note","data":{}}"#;
    decoder.process_chunk(event);
    assert_eq!(decoder.events.len(), 1);
    assert_eq!(decoder.partial.capacity(), 0);

    decoder.process_chunk(b"\x1e");
    decoder.process_chunk(&event[..10]);
    assert_eq!(decoder.partial, &event[..10]);
    decoder.process_chunk(&event[10..]);
    assert_eq!(decoder.events.len(), 2);
    assert!(decoder.partial.is_empty());
}
