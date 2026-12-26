use serde_json::{Value as JsonValue, json};

use super::{
    done_event, error_event, failed_response, finish_reason_json, stop_strings, usage_json,
};

use crate::{
    AdaptorError, AdaptorResult, CanonicalExecution, ExecutionRequest, ExecutionResult, Input,
    ModelRef, OutputEvent, OutputItem, RawRequest, RenderContext, StopReason, TextChannel,
    WireAdaptor, WireResponse, WireStreamEvent,
    json::{
        attach_hellas, json_to_wire_string, optional_bool, optional_f32, optional_u32, present,
        required_string, structured_delta_string,
    },
};

#[derive(Clone, Copy, Debug, Default)]
pub struct OpenAiCompletionsAdaptor;

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedCompletionRequest {
    pub raw: RawRequest,
    pub model: String,
    pub prompt: String,
    pub max_tokens: Option<u32>,
    pub stream: Option<bool>,
    pub include_usage: bool,
    pub temperature: Option<f32>,
    pub top_p: Option<f32>,
    pub stop: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionStreamState {
    id: String,
    created: i64,
    model: String,
    provenance: Option<crate::Provenance>,
    usage: Option<crate::Usage>,
}

impl WireAdaptor for OpenAiCompletionsAdaptor {
    type ParsedRequest = ParsedCompletionRequest;
    type StreamState = CompletionStreamState;

    fn parse(&self, raw: RawRequest) -> AdaptorResult<Self::ParsedRequest> {
        ParsedCompletionRequest::parse(raw)
    }

    fn to_execution_request(
        &self,
        request: &Self::ParsedRequest,
    ) -> AdaptorResult<ExecutionRequest> {
        request.to_execution_request()
    }

    fn initial_state(
        &self,
        request: &Self::ParsedRequest,
        context: RenderContext,
    ) -> Self::StreamState {
        CompletionStreamState {
            id: context.response_id,
            created: context.created_at,
            model: request.model.clone(),
            provenance: None,
            usage: None,
        }
    }

    fn render_response(
        &self,
        request: &Self::ParsedRequest,
        result: ExecutionResult,
        context: RenderContext,
    ) -> AdaptorResult<WireResponse> {
        if let Some(error) = result.error {
            return Ok(failed_response(error, result.provenance.as_ref()));
        }
        let mut body = json!({
            "id": context.response_id,
            "object": "text_completion",
            "created": context.created_at,
            "model": request.model,
            "choices": [{
                "index": 0,
                "text": output_text(&result.output),
                "finish_reason": finish_reason_json(result.stop_reason),
            }],
        });
        if let Some(usage) = result.usage {
            body["usage"] = usage_json(usage);
        }
        Ok(WireResponse::json(
            200,
            attach_hellas(body, result.provenance.as_ref()),
        ))
    }

    fn attest(&self, state: &mut Self::StreamState, provenance: crate::Provenance) {
        crate::execution::merge_provenance(&mut state.provenance, provenance);
    }

    fn render_stream_event(
        &self,
        request: &Self::ParsedRequest,
        state: &mut Self::StreamState,
        event: OutputEvent,
    ) -> AdaptorResult<Vec<WireStreamEvent>> {
        match event {
            OutputEvent::TextDelta {
                delta,
                channel: TextChannel::Output,
                ..
            } => Ok(vec![text_chunk(state, delta, None)]),
            OutputEvent::StructuredOutputDelta(delta) => Ok(vec![text_chunk(
                state,
                structured_delta_string(delta),
                None,
            )]),
            OutputEvent::ToolCallStart(_)
            | OutputEvent::ToolCallArgumentsDelta(_)
            | OutputEvent::ToolCallEnd(_)
            | OutputEvent::Adaptor(_) => Err(AdaptorError::unsupported(
                "text completions cannot render tool or adaptor-specific events",
            )),
            OutputEvent::Usage(usage) => {
                state.usage = Some(usage);
                Ok(Vec::new())
            }
            // This format has one text, the answer. Its finish reason tells of
            // a refusal.
            OutputEvent::TextDelta { .. }
            | OutputEvent::ProviderItem(_)
            | OutputEvent::StopSequence(_)
            | OutputEvent::TextPart { .. }
            | OutputEvent::TextAnnotation(_)
            | OutputEvent::ReasoningItem(_)
            | OutputEvent::Logprobs(_) => Ok(Vec::new()),
            OutputEvent::Provenance(provenance) => {
                self.attest(state, provenance.into());
                Ok(Vec::new())
            }
            OutputEvent::Error { message, code } => Ok(vec![error_event(message, code)]),
            OutputEvent::Finished { stop_reason, usage } => {
                let mut events = vec![text_chunk(state, String::new(), Some(stop_reason))];
                if request.include_usage
                    && let Some(usage) = usage.or(state.usage)
                {
                    let mut chunk = completion_chunk(state, json!([]));
                    chunk["usage"] = usage_json(usage);
                    events.push(WireStreamEvent::json(None, chunk));
                }
                events.push(done_event());
                Ok(events)
            }
        }
    }

    fn render_stream_start(
        &self,
        _request: &Self::ParsedRequest,
        _state: &mut Self::StreamState,
    ) -> AdaptorResult<Vec<WireStreamEvent>> {
        Ok(Vec::new())
    }

    fn render_error(&self, status: u16, message: String) -> WireResponse {
        super::render_error(status, message)
    }

    fn error_code(&self, _status: u16) -> Option<String> {
        None
    }
}

impl ParsedCompletionRequest {
    fn parse(raw: RawRequest) -> AdaptorResult<Self> {
        let object = raw.value().as_object().ok_or_else(|| {
            AdaptorError::invalid_request("Completions request must be a JSON object")
        })?;
        let model = required_string(object, "model")?;
        let prompt = required_string(object, "prompt")?;
        let max_tokens = optional_u32(object, "max_tokens")?;
        let stream = optional_bool(object, "stream")?;
        let include_usage = super::stream_include_usage(object)?;
        refuse_unsupported(object)?;
        let temperature = optional_f32(object, "temperature")?;
        let top_p = optional_f32(object, "top_p")?;
        let stop = stop_strings(object)?;
        Ok(Self {
            raw,
            model,
            prompt,
            max_tokens,
            stream,
            include_usage,
            temperature,
            top_p,
            stop,
        })
    }

    fn to_execution_request(&self) -> AdaptorResult<ExecutionRequest> {
        let mut canonical = CanonicalExecution::new(
            ModelRef::new(self.model.clone()),
            Input::Text(self.prompt.clone()),
        );
        canonical.sampling.max_output_tokens = self.max_tokens;
        canonical.sampling.temperature = self.temperature;
        canonical.sampling.top_p = self.top_p;
        canonical.sampling.stop = self.stop.clone();
        Ok(ExecutionRequest::new(canonical))
    }
}

/// Controls that would change the answer and that no execution honours. One
/// set to its own default, in its own type, asks for nothing.
fn refuse_unsupported(object: &serde_json::Map<String, JsonValue>) -> AdaptorResult<()> {
    let one = |value: &JsonValue| value.as_u64() == Some(1);
    let zero = |value: &JsonValue| value.as_f64() == Some(0.0);
    let off = |value: &JsonValue| value.as_bool() == Some(false);
    let empty = |value: &JsonValue| value.as_str() == Some("");
    let none = |value: &JsonValue| value.as_object().is_some_and(|bias| bias.is_empty());
    let never = |_: &JsonValue| false;
    type IsDefault = fn(&JsonValue) -> bool;
    let controls: [(&str, IsDefault); 9] = [
        ("n", one),
        ("best_of", one),
        ("presence_penalty", zero),
        ("frequency_penalty", zero),
        ("echo", off),
        ("suffix", empty),
        ("logit_bias", none),
        ("logprobs", never),
        ("seed", never),
    ];
    for (field, is_default) in controls {
        if present(object, field).is_some_and(|value| !is_default(value)) {
            return Err(AdaptorError::unsupported(format!(
                "text completions do not support this `{field}`"
            )));
        }
    }
    Ok(())
}

fn output_text(output: &[OutputItem]) -> String {
    output
        .iter()
        .map(|item| match item {
            OutputItem::Text {
                text,
                channel: TextChannel::Output,
            } => text.clone(),
            OutputItem::StructuredJson(value) | OutputItem::Raw(value) => {
                json_to_wire_string(value)
            }
            OutputItem::Text { .. }
            | OutputItem::SameItem
            | OutputItem::ProviderItem(_)
            | OutputItem::Annotation(_)
            | OutputItem::Reasoning(_)
            | OutputItem::Logprobs(_) => String::new(),
            OutputItem::ToolCall {
                id,
                name,
                arguments,
                ..
            } => json_to_wire_string(&json!({
                "id": id,
                "name": name,
                "arguments": arguments,
            })),
        })
        .collect()
}

fn text_chunk(
    state: &CompletionStreamState,
    text: String,
    stop_reason: Option<StopReason>,
) -> WireStreamEvent {
    let choices = json!([{
        "index": 0,
        "text": text,
        "finish_reason": stop_reason.map(finish_reason_json),
    }]);
    WireStreamEvent::json(None, completion_chunk(state, choices))
}

fn completion_chunk(state: &CompletionStreamState, choices: JsonValue) -> JsonValue {
    attach_hellas(
        json!({
            "id": state.id,
            "object": "text_completion",
            "created": state.created,
            "model": state.model,
            "choices": choices,
        }),
        state.provenance.as_ref(),
    )
}

#[cfg(test)]
mod tests;
