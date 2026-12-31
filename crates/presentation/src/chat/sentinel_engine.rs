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

/// What every supported model writes around a call.
const OPEN: &str = "<tool_call>";
const CLOSE: &str = "</tool_call>";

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
}

/// Bytes between sentinels to candidate calls. Codecs are stateless.
pub trait PayloadCodec: Send {
    fn parse(&self, payload: &str) -> Result<Vec<DecodedCall>, ParserError>;
}

fn undecodable(error: ParserError) -> anyhow::Error {
    anyhow::Error::new(error).context(format!("model tool call at {OPEN} could not be decoded"))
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
}

pub struct SentinelEngine {
    directory: Arc<ToolDirectory>,
    codec: Box<dyn PayloadCodec>,
    /// Whether the turn may call more than one tool.
    parallel: bool,
    /// Whether the turn must call a tool.
    required: bool,
    state: State,
    next_index: usize,
    /// Tells this turn's call IDs from another's.
    id: String,
}

impl SentinelEngine {
    pub fn new(
        directory: Arc<ToolDirectory>,
        codec: Box<dyn PayloadCodec>,
        parallel: bool,
        required: bool,
    ) -> Self {
        Self {
            directory,
            codec,
            parallel,
            required,
            state: State::Outside(SentinelMatcher::new(OPEN)),
            next_index: 0,
            id: uuid::Uuid::new_v4().simple().to_string(),
        }
    }

    fn called(&self) -> bool {
        self.next_index > 0
    }

    /// The events `text` completes. Partial sentinels are held back. The
    /// first bad call fails the feed whole.
    pub fn feed(&mut self, text: &str) -> Result<Vec<OutputEvent>> {
        let mut events = Vec::new();
        let mut input = text.to_owned();
        loop {
            let (State::Outside(matcher) | State::Inside { close: matcher, .. }) = &mut self.state;
            matcher.push(&input);
            let (text, rest) = match matcher.try_match() {
                Some((before, after)) => (before, Some(after)),
                None => (matcher.flush_safe_text(), None),
            };
            match &mut self.state {
                State::Inside { payload, .. } => payload.push_str(&text),
                State::Outside(_) if text.is_empty() => {}
                State::Outside(_) => events.push(text_delta(text)),
            }
            let Some(rest) = rest else { return Ok(events) };
            input = rest;
            let next = match self.state {
                State::Outside(_) => State::Inside {
                    close: SentinelMatcher::new(CLOSE),
                    payload: String::new(),
                },
                State::Inside { .. } => State::Outside(SentinelMatcher::new(OPEN)),
            };
            if let State::Inside { payload, .. } = std::mem::replace(&mut self.state, next) {
                self.emit(&payload, &mut events)?;
            }
        }
    }

    /// The text still held back once generation stopped for `reason`, and why
    /// the turn ended. A call still open then is left out if the output limit
    /// cut it short, and is an error if the model ended it there.
    pub fn finish(self, reason: StopReason) -> Result<(Option<OutputEvent>, StopReason)> {
        let called = self.called();
        match self.state {
            State::Outside(matcher) => {
                ensure!(
                    !self.required || called,
                    "model did not produce the required tool call"
                );
                let text = matcher.finish();
                let reason = match reason {
                    // Only a turn the model ended itself ended for its calls.
                    StopReason::EndOfText if called => StopReason::ToolCall,
                    reason => reason,
                };
                Ok(((!text.is_empty()).then(|| text_delta(text)), reason))
            }
            State::Inside { .. } if reason == StopReason::MaxOutputTokens => Ok((None, reason)),
            State::Inside { .. } => Err(undecodable(ParserError::Unterminated)),
        }
    }

    /// Each call of `payload`, once validated, as its start, whole arguments
    /// and end.
    fn emit(&mut self, payload: &str, events: &mut Vec<OutputEvent>) -> Result<()> {
        let calls = self.codec.parse(payload).map_err(undecodable)?;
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
