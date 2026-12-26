use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::{AdaptorError, AdaptorResult};

pub type WireHeaders = BTreeMap<String, String>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderContext {
    pub response_id: String,
    pub message_id: String,
    pub created_at: i64,
}

impl RenderContext {
    pub fn new(
        response_id: impl Into<String>,
        message_id: impl Into<String>,
        created_at: i64,
    ) -> Self {
        Self {
            response_id: response_id.into(),
            message_id: message_id.into(),
            created_at,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WireResponse {
    pub status: u16,
    pub headers: WireHeaders,
    pub body: WireBody,
}

impl WireResponse {
    pub fn json(status: u16, body: JsonValue) -> Self {
        let mut headers = WireHeaders::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        Self {
            status,
            headers,
            body: WireBody::Json(body),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum WireBody {
    Json(JsonValue),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WireStreamEvent {
    pub name: Option<String>,
    pub data: WireEventData,
}

impl WireStreamEvent {
    pub fn json(name: impl Into<Option<String>>, data: JsonValue) -> Self {
        Self {
            name: name.into(),
            data: WireEventData::Json(data),
        }
    }

    pub fn text(name: impl Into<Option<String>>, data: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            data: WireEventData::Text(data.into()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum WireEventData {
    Json(JsonValue),
    Text(String),
    Bytes(Vec<u8>),
}

/// Bounded SSE decoding for upstream responses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SseDecoder {
    frames: hellas_fetch::sse::SseDecoder,
    received_bytes: usize,
    events: u64,
}

/// Maximum raw bytes in a complete SSE response accepted by the built-in
/// Fetch HTTP drivers: the driver contract's stream bound, sized for the
/// largest streamed event count.
///
/// This is part of the built-in Fetch driver contract: changing it requires a
/// new driver identity in the Fetch environment manifest.
pub const MAX_SSE_RESPONSE_BYTES: usize = hellas_rpc::fetch::MAX_FETCH_STREAM_BYTES;

const MAX_SSE_DELIMITER_BYTES: usize = 4;

/// Maximum bytes held for one SSE event, excluding line terminators.
///
/// Responses lifecycle terminals may repeat the complete generated output in
/// one frame. Reserving only the longest delimiter keeps a complete maximum
/// frame inside the response-wide byte bound. The semantic projector still
/// applies Hellas's smaller signed-payload bound.
pub const MAX_SSE_FRAME_BYTES: usize = MAX_SSE_RESPONSE_BYTES - MAX_SSE_DELIMITER_BYTES;

/// Maximum semantic data events in one SSE response: two per signed output
/// event, room for the vendor's bookkeeping events beside each delta. Comment
/// keepalives and empty frames do not consume this budget; the response-wide
/// byte ceiling bounds those raw frames instead.
pub const MAX_SSE_EVENTS: u64 = 2 * hellas_rpc::fetch::MAX_FETCH_OUTPUT_EVENTS as u64;

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) -> AdaptorResult<Vec<WireStreamEvent>> {
        self.read(Some(bytes)).into_iter().collect()
    }

    pub fn finish(&mut self) -> AdaptorResult<Vec<WireStreamEvent>> {
        self.read(None).into_iter().collect()
    }

    /// The frames `bytes`, or the end of the stream, completes. Each is read
    /// alone, so one that is invalid, or a limit passed after it, does not
    /// take the frames before it along.
    pub(crate) fn read(&mut self, bytes: Option<&[u8]>) -> Vec<AdaptorResult<WireStreamEvent>> {
        let (frames, limit) = match bytes {
            Some(bytes) => {
                let room = MAX_SSE_RESPONSE_BYTES - self.received_bytes;
                let within = &bytes[..bytes.len().min(room)];
                self.received_bytes += within.len();
                let over = (bytes.len() > room).then(|| {
                    AdaptorError::invalid_response(format!(
                        "SSE response exceeds the {MAX_SSE_RESPONSE_BYTES}-byte limit"
                    ))
                });
                let frames = self.frames.push(within);
                let long = self.frames.buffered() > MAX_SSE_FRAME_BYTES;
                (frames, over.or(long.then(sse_frame_limit_error)))
            }
            None => {
                let long = self.frames.buffered() > MAX_SSE_FRAME_BYTES;
                (self.frames.finish(), long.then(sse_frame_limit_error))
            }
        };
        let mut read: Vec<_> = frames.into_iter().map(|frame| self.wire(frame)).collect();
        read.extend(limit.map(Err));
        read
    }

    fn wire(&mut self, event: hellas_fetch::sse::SseEvent) -> AdaptorResult<WireStreamEvent> {
        let text = |bytes: Vec<u8>| {
            String::from_utf8(bytes).map_err(|source| {
                AdaptorError::invalid_response(format!("invalid UTF-8 in SSE stream: {source}"))
            })
        };
        if self.events == MAX_SSE_EVENTS {
            return Err(AdaptorError::invalid_response(format!(
                "SSE response exceeds the {MAX_SSE_EVENTS}-event limit"
            )));
        }
        self.events += 1;
        Ok(WireStreamEvent::text(
            event.event.map(text).transpose()?,
            text(event.data)?,
        ))
    }
}

fn sse_frame_limit_error() -> AdaptorError {
    AdaptorError::invalid_response(format!(
        "SSE frame exceeds the {MAX_SSE_FRAME_BYTES}-byte limit"
    ))
}

#[cfg(test)]
mod tests;
