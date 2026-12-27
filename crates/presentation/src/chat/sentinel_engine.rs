// Adapted from catgrad-llm ac0e432 (MIT).
//! Paired-sentinel parsing shared by Qwen3 JSON and Qwen3.5 XML tool calls.
//! A complete call is validated before any of its events leave the engine.

use super::parser::SentinelMatcher;
use super::tool_spec::ToolDirectory;
use anyhow::{Context, Result, ensure};
use hellas_adaptors::{
    OutputEvent, StopReason, TextChannel, ToolCallArgumentsDelta, ToolCallEnd, ToolCallStart,
};
use serde_json::Value as JsonValue;
use std::sync::Arc;
use thiserror::Error;

/// Cap on the bytes buffered inside an open block: large enough for any
/// plausible structured call, small enough to bound a runaway generation.
pub const MAX_TOOL_CALL_PAYLOAD_BYTES: usize = 64 * 1024;

/// One candidate call extracted from a payload by a [`PayloadCodec`].
/// The engine still has to validate it against the offered tools.
#[derive(Debug, Clone)]
pub struct DecodedCall {
    pub name: String,
    pub args: JsonValue,
}

/// Why a payload between sentinels is not a list of calls.
#[derive(Debug, Error)]
pub enum ParserError {
    #[error("malformed tool-call payload: {0}")]
    Malformed(String),
    #[error("unterminated tool-call payload (missing closing sentinel)")]
    Unterminated,
    #[error("tool-call payload missing required field `{0}`")]
    MissingField(&'static str),
    #[error("invalid JSON in tool-call payload: {0}")]
    Json(#[from] serde_json::Error),
    /// The payload itself is left out of the message.
    #[error("tool-call payload exceeded maximum size of {MAX_TOOL_CALL_PAYLOAD_BYTES} bytes")]
    PayloadTooLarge,
}

/// Bytes between sentinels to candidate calls. Codecs are stateless.
pub trait PayloadCodec: Send {
    fn parse(&self, payload: &str) -> Result<Vec<DecodedCall>, ParserError>;
}

/// Output text.
pub(super) fn text_delta(delta: String) -> OutputEvent {
    OutputEvent::TextDelta {
        index: 0,
        delta,
        channel: TextChannel::Output,
    }
}

enum State {
    /// Watching for the opening sentinel.
    Outside(SentinelMatcher),
    /// Buffering a call until its closing sentinel arrives.
    Inside {
        close: SentinelMatcher,
        payload: String,
    },
    /// The turn failed: later input is ignored.
    Terminated,
}

pub struct SentinelEngine {
    directory: Arc<ToolDirectory>,
    codec: Box<dyn PayloadCodec>,
    open: &'static str,
    close: &'static str,
    /// Whether the turn may call more than one tool.
    parallel: bool,
    state: State,
    next_index: usize,
    /// Tells this turn's call IDs from another's.
    id: String,
}

impl SentinelEngine {
    pub fn new_pair(
        directory: Arc<ToolDirectory>,
        codec: Box<dyn PayloadCodec>,
        open: &'static str,
        close: &'static str,
        parallel: bool,
    ) -> Self {
        Self {
            directory,
            codec,
            open,
            close,
            parallel,
            state: State::Outside(SentinelMatcher::new(open)),
            next_index: 0,
            id: uuid::Uuid::new_v4().simple().to_string(),
        }
    }

    /// Whether the turn has called a tool.
    pub fn called(&self) -> bool {
        self.next_index > 0
    }

    /// The events `text` completes. Partial sentinels are held back. The
    /// first bad call fails the feed whole and ends the turn.
    pub fn feed(&mut self, text: &str) -> Result<Vec<OutputEvent>> {
        let mut events = Vec::new();
        let result = self.advance(text.to_owned(), &mut events);
        self.settle(result.map(|()| events))
    }

    /// Release held-back text once generation stopped for `reason`; a call
    /// still open then is an error.
    pub fn finish(&mut self, reason: StopReason) -> Result<Vec<OutputEvent>> {
        let result = match &mut self.state {
            State::Outside(matcher) => Ok(Some(matcher.finish())
                .filter(|text| !text.is_empty())
                .map(text_delta)
                .into_iter()
                .collect()),
            State::Inside { .. } => {
                let error = self.undecodable(ParserError::Unterminated);
                Err(match reason {
                    StopReason::MaxOutputTokens => {
                        error.context("the output token limit cut a tool call short")
                    }
                    _ => error,
                })
            }
            State::Terminated => Ok(Vec::new()),
        };
        self.settle(result)
    }

    fn settle<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            self.state = State::Terminated;
        }
        result
    }

    fn undecodable(&self, error: ParserError) -> anyhow::Error {
        anyhow::Error::new(error).context(format!(
            "model tool call at {} could not be decoded",
            self.open
        ))
    }

    fn advance(&mut self, mut input: String, events: &mut Vec<OutputEvent>) -> Result<()> {
        loop {
            match &mut self.state {
                State::Outside(matcher) => {
                    matcher.push(&input);
                    let matched = matcher.try_match();
                    let (text, rest) = match matched {
                        Some((before, after)) => (before, Some(after)),
                        None => (matcher.flush_safe_text(), None),
                    };
                    if !text.is_empty() {
                        events.push(text_delta(text));
                    }
                    let Some(rest) = rest else { return Ok(()) };
                    self.state = State::Inside {
                        close: SentinelMatcher::new(self.close),
                        payload: String::new(),
                    };
                    input = rest;
                }
                State::Inside { close, payload } => {
                    close.push(&input);
                    let matched = close.try_match();
                    let (text, rest) = match matched {
                        Some((before, after)) => (before, Some(after)),
                        None => (close.flush_safe_text(), None),
                    };
                    payload.push_str(&text);
                    if payload.len() > MAX_TOOL_CALL_PAYLOAD_BYTES {
                        return Err(self.undecodable(ParserError::PayloadTooLarge));
                    }
                    let Some(rest) = rest else { return Ok(()) };
                    let payload = std::mem::take(payload);
                    self.state = State::Outside(SentinelMatcher::new(self.open));
                    self.emit(&payload, events)?;
                    input = rest;
                }
                State::Terminated => return Ok(()),
            }
        }
    }

    /// Each call of `payload`, once validated, as its start, whole arguments
    /// and end.
    fn emit(&mut self, payload: &str, events: &mut Vec<OutputEvent>) -> Result<()> {
        let calls = self
            .codec
            .parse(payload)
            .map_err(|error| self.undecodable(error))?;
        for DecodedCall { name, args } in calls {
            self.directory.check(&name, &args)?;
            ensure!(
                self.parallel || !self.called(),
                "model produced parallel tool calls but `parallel_tool_calls` is false"
            );
            let index = self.next_index;
            self.next_index += 1;
            events.extend([
                OutputEvent::ToolCallStart(ToolCallStart {
                    index,
                    name,
                    id: Some(format!("call_{}_{index}", self.id)),
                }),
                OutputEvent::ToolCallArgumentsDelta(ToolCallArgumentsDelta {
                    index,
                    delta: serde_json::to_string(&args).context("tool call arguments")?,
                }),
                OutputEvent::ToolCallEnd(ToolCallEnd {
                    index,
                    arguments: args,
                    namespace: None,
                    incomplete: false,
                }),
            ]);
        }
        Ok(())
    }
}
