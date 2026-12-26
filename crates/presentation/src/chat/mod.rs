//! Shared model presentation: a turn binds input formatting and output parsing
//! to the same offered tools. The incremental decoder is adapted from
//! catgrad-llm ac0e432; it has no GPU, HTTP server, or payment dependency.

mod codecs {
    pub mod json;
    pub mod xml_function;
}
mod input;
mod parser;
mod sentinel_engine;
mod tool_spec;

use crate::TextPresentation;
use anyhow::{Result, ensure};
use catena_models::spec::ModelArchitecture;
use hellas_adaptors::{CanonicalExecution, Input, InputItem, OutputEvent, StopReason, ToolChoice};
use sentinel_engine::{SentinelEngine, text_delta};
use std::sync::Arc;
use tool_spec::{ToolDirectory, template_tool};

pub struct PreparedChat {
    pub input_ids: Vec<u32>,
    pub turn: ChatTurn,
}

/// A request's model adapter, retained while its token-native execution runs.
pub struct ChatTurn {
    /// Reads tool calls out of the text, if the turn offered any tools.
    engine: Option<SentinelEngine>,
    require_tool: bool,
}

impl TextPresentation {
    pub fn prepare(&self, request: &CanonicalExecution) -> Result<PreparedChat> {
        ensure!(
            request.reasoning.is_none(),
            "reasoning options are not supported by the configured chat template"
        );
        ensure!(
            !text_after_calls(&request.input),
            "text after tool_use cannot be represented by the chat template"
        );
        let offered = input::chat_tools(request)?;
        let require_tool = matches!(
            request.tool_choice,
            ToolChoice::Required | ToolChoice::Tool { .. }
        );
        let engine = if offered.is_empty() {
            None
        } else {
            let directory = Arc::new(ToolDirectory::new(offered.iter().copied())?);
            let codec: Box<dyn sentinel_engine::PayloadCodec> = match self.architecture {
                ModelArchitecture::Qwen3Dense => Box::new(codecs::json::JsonObjectOrArrayCodec),
                ModelArchitecture::Qwen35Dense
                | ModelArchitecture::Qwen35Moe
                | ModelArchitecture::Qwen4Moe
                | ModelArchitecture::Lfm3 => Box::new(codecs::xml_function::XmlFunctionCodec::new(
                    directory.clone(),
                )),
            };
            Some(SentinelEngine::new_pair(
                directory,
                codec,
                "<tool_call>",
                "</tool_call>",
                request.sampling.parallel_tool_calls != Some(false),
            ))
        };
        let tools = offered.into_iter().map(template_tool).collect::<Vec<_>>();
        let input_ids = match &request.input {
            Input::Text(text) if request.instructions.is_none() && tools.is_empty() => {
                self.encode(text)?
            }
            input => {
                let messages = input::text_chat_messages(
                    input,
                    request.instructions.as_deref(),
                    require_tool,
                )?;
                self.encode_chat(&messages, &tools)?
            }
        };
        Ok(PreparedChat {
            input_ids,
            turn: ChatTurn {
                engine,
                require_tool,
            },
        })
    }
}

/// Whether an assistant turn goes on with text after its calls. A chat
/// template puts a turn's text before its calls, and would swap them.
fn text_after_calls(input: &Input) -> bool {
    let Input::Items(items) = input else {
        return false;
    };
    items.windows(2).any(|pair| {
        matches!(pair, [InputItem::Message(before), InputItem::Message(after)]
            if before.role == "assistant" && !before.tool_calls.is_empty()
                && after.role == "assistant" && !after.content.is_empty())
    })
}

impl ChatTurn {
    /// A turn that offered no tools: every delta is text.
    pub fn plain() -> Self {
        Self {
            engine: None,
            require_tool: false,
        }
    }

    pub fn feed(&mut self, text: &str) -> Result<Vec<OutputEvent>> {
        match &mut self.engine {
            Some(engine) => engine.feed(text),
            None if text.is_empty() => Ok(Vec::new()),
            None => Ok(vec![text_delta(text.into())]),
        }
    }

    /// The rest of the turn's output, once generation stopped for `reason`.
    pub fn finish(&mut self, reason: StopReason) -> Result<Vec<OutputEvent>> {
        let events = match &mut self.engine {
            Some(engine) => engine.finish(reason)?,
            None => Vec::new(),
        };
        ensure!(
            !self.require_tool || self.called(),
            "model did not produce the required tool call"
        );
        Ok(events)
    }

    pub fn called(&self) -> bool {
        self.engine.as_ref().is_some_and(SentinelEngine::called)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_adaptors::{
        RawRequest, WireAdaptor, openai::chat_completions::OpenAiChatCompletionsAdaptor,
    };
    use serde_json::json;

    fn request() -> CanonicalExecution {
        let adaptor = OpenAiChatCompletionsAdaptor;
        let request = adaptor.parse(RawRequest::from_value(json!({
            "model": "qwen3", "messages": [{"role": "user", "content": "Inspect disk usage"}],
            "tools": [{"type": "function", "function": {
                "name": "bash", "description": "Run a command",
                "parameters": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}
            }}]
        })).unwrap()).unwrap();
        adaptor.to_execution_request(&request).unwrap().canonical
    }

    fn template_tools(request: &CanonicalExecution) -> Vec<serde_json::Value> {
        let offered = input::chat_tools(request).unwrap();
        offered.into_iter().map(template_tool).collect()
    }

    fn presentation() -> TextPresentation {
        TextPresentation {
            tokenizer: crate::tests::tokenizer(
                r#"{"version":"1.0","truncation":null,"padding":null,"added_tokens":[],"normalizer":null,"pre_tokenizer":null,"post_processor":null,"decoder":null,"model":{"type":"WordLevel","vocab":{"<unk>":0},"unk_token":"<unk>"}}"#,
            ),
            chat_template: crate::tests::template(false),
            architecture: ModelArchitecture::Qwen3Dense,
        }
    }

    #[test]
    fn fragmented_tool_turn_round_trips_through_shared_adapter() {
        let mut turn = presentation().prepare(&request()).unwrap().turn;
        let mut events = Vec::new();
        for character in "Checking 😊<tool_call>\n{\"name\":\"bash\",\"arguments\":{\"command\":\"df -h\"}}\n</tool_call>".chars() {
            events.extend(turn.feed(&character.to_string()).unwrap());
        }
        events.extend(turn.finish(hellas_adaptors::StopReason::EndOfText).unwrap());
        assert!(turn.called());
        let text: String = events
            .iter()
            .filter_map(|event| match event {
                OutputEvent::TextDelta { delta, .. } => Some(delta.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(text, "Checking 😊");
        let name = events
            .iter()
            .find_map(|event| match event {
                OutputEvent::ToolCallStart(call) => Some(&call.name),
                _ => None,
            })
            .unwrap();
        let arguments = events
            .iter()
            .find_map(|event| match event {
                OutputEvent::ToolCallEnd(call) => Some(&call.arguments),
                _ => None,
            })
            .unwrap();
        assert_eq!(name, "bash");
        assert_eq!(arguments, &json!({"command": "df -h"}));
        let input = Input::Items(vec![
            hellas_adaptors::InputItem::Raw(
                json!({"role": "user", "content": "Inspect disk usage"}),
            ),
            hellas_adaptors::InputItem::Raw(json!({"role": "assistant", "content": null,
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": name, "arguments": arguments.to_string()}}]})),
            hellas_adaptors::InputItem::Raw(
                json!({"role": "tool", "tool_call_id": "call_1", "content": "/home: 74% used"}),
            ),
        ]);
        let messages = input::text_chat_messages(&input, None, false).unwrap();
        let rendered = crate::tests::template(false)
            .render(&messages, &template_tools(&request()))
            .unwrap();
        // MiniJinja 3's tojson follows Jinja's spaced JSON separators.
        assert!(
            rendered.contains(
                "<tool_call>\n{\"name\": \"bash\", \"arguments\": {\"command\": \"df -h\"}}\n</tool_call>"
            ),
            "{rendered}"
        );
        assert!(rendered.contains("<tool_response>\n/home: 74% used\n</tool_response>"));
    }

    #[test]
    fn qwen36_fragmented_xml_preserves_string_arguments_and_tool_history() {
        let mut presentation = presentation();
        presentation.chat_template = crate::tests::template(true);
        presentation.architecture = ModelArchitecture::Qwen35Dense;
        for command in ["df -h", "true", "123", "echo café"] {
            let mut turn = presentation.prepare(&request()).unwrap().turn;
            let output = format!(
                "<tool_call>\n<function=bash>\n<parameter=command>\n{command}\n</parameter>\n</function>\n</tool_call>"
            );
            let mut events = Vec::new();
            for character in output.chars() {
                events.extend(turn.feed(&character.to_string()).unwrap());
            }
            events.extend(turn.finish(hellas_adaptors::StopReason::EndOfText).unwrap());
            let arguments = events
                .iter()
                .find_map(|event| match event {
                    OutputEvent::ToolCallEnd(call) => Some(&call.arguments),
                    _ => None,
                })
                .unwrap();
            assert_eq!(arguments, &json!({"command": command}));
            let input = Input::Items(vec![
                hellas_adaptors::InputItem::Raw(
                    json!({"role": "user", "content": "Inspect disk usage"}),
                ),
                hellas_adaptors::InputItem::Raw(json!({"role": "assistant", "content": null,
                    "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "bash", "arguments": arguments.to_string()}}]})),
                hellas_adaptors::InputItem::Raw(
                    json!({"role": "tool", "tool_call_id": "call_1", "content": "/home: 74% used"}),
                ),
            ]);
            let messages = input::text_chat_messages(&input, None, false).unwrap();
            let rendered = crate::tests::template(true)
                .render(&messages, &template_tools(&request()))
                .unwrap();
            assert!(rendered.contains(&output));
            assert!(rendered.ends_with("<|im_start|>user\n<tool_response>\n/home: 74% used\n</tool_response><|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"));
        }
    }

    /// Text beside a number: the number is read as one, and the text keeps
    /// every byte, even where it looks like a JSON string itself and the schema
    /// takes only certain texts together.
    #[test]
    fn mixed_xml_arguments_keep_literal_text() {
        let mut presentation = presentation();
        presentation.chat_template = crate::tests::template(true);
        presentation.architecture = ModelArchitecture::Qwen35Dense;
        let mut request = request();
        let schema = json!({"type": "object", "properties": {
            "content": {"type": "string"}, "count": {"type": "integer"},
            "mode": {"enum": ["w", "a"]}}, "required": ["content", "count"]});
        let pair = |a: &str, b: &str| json!({"properties": {"a": {"const": a}, "b": {"const": b}}});
        let coupled = json!({"type": "object", "properties": {"count": {"type": "integer"}},
            "required": ["a", "b", "count"], "oneOf": [pair("x", "y"), pair("\"x\"", "\"y\"")]});
        let texts = ["    \"hello\"\n", "  \"hello\"", "\"\"", " 7 ", "null\n"];
        let mut cases: Vec<_> = texts
            .iter()
            .map(|text| (&schema, json!({"content": text, "count": 2})))
            .collect();
        cases.push((&coupled, json!({"a": "x", "b": "y", "count": 2})));
        cases.push((&coupled, json!({"a": "\"x\"", "b": "\"y\"", "count": 2})));
        for (parameters, written) in cases {
            request.tools[0].parameters = parameters.clone();
            let call = json!({"name": "bash", "arguments": written});
            let messages = [
                crate::ChatMessage {
                    role: "user".into(),
                    content: "Write it".into(),
                    ..Default::default()
                },
                crate::ChatMessage {
                    role: "assistant".into(),
                    tool_calls: vec![call],
                    ..Default::default()
                },
            ];
            let rendered = presentation.chat_template.render(&messages, &[]).unwrap();
            let start = rendered.rfind("<tool_call>").unwrap();
            let end = rendered.rfind("</tool_call>").unwrap() + "</tool_call>".len();
            let mut turn = presentation.prepare(&request).unwrap().turn;
            let mut events = turn.feed(&rendered[start..end]).unwrap();
            events.extend(turn.finish(StopReason::EndOfText).unwrap());
            let arguments = events.iter().find_map(|event| match event {
                OutputEvent::ToolCallEnd(call) => Some(&call.arguments),
                _ => None,
            });
            assert_eq!(arguments, Some(&written));
        }
        request.tools[0].parameters = schema;
        // Where only the value read out of the text fits, it is still read.
        let mut turn = presentation.prepare(&request).unwrap().turn;
        let events = turn.feed("<tool_call><function=bash><parameter=content>x</parameter><parameter=count>2</parameter><parameter=mode>\"w\"</parameter></function></tool_call>").unwrap();
        assert!(events.iter().any(|event| matches!(event,
            OutputEvent::ToolCallEnd(call) if call.arguments == json!({"content": "x", "count": 2, "mode": "w"}))));
    }

    /// Anthropic expresses "at most one tool call" as
    /// `disable_parallel_tool_use`; dropping it let the turn emit a second call.
    #[test]
    fn anthropic_disable_parallel_tool_use_rejects_a_second_call() {
        use hellas_adaptors::anthropic::AnthropicMessagesAdaptor;

        let parse = |tool_choice: serde_json::Value| {
            AnthropicMessagesAdaptor.parse(
                RawRequest::from_value(json!({
                    "model": "claude-3-5-sonnet",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "Inspect disk usage"}],
                    "tools": [{"name": "bash", "description": "Run a command",
                        "input_schema": {"type": "object", "properties": {
                            "command": {"type": "string"}}, "required": ["command"]}}],
                    "tool_choice": tool_choice
                }))
                .unwrap(),
            )
        };
        let canonical = |tool_choice: serde_json::Value| {
            AnthropicMessagesAdaptor
                .to_execution_request(&parse(tool_choice).unwrap())
                .unwrap()
                .canonical
        };
        let call =
            "<tool_call>\n{\"name\":\"bash\",\"arguments\":{\"command\":\"df -h\"}}\n</tool_call>";
        let mut turn = presentation()
            .prepare(&canonical(json!({
                "type": "any",
                "disable_parallel_tool_use": true
            })))
            .unwrap()
            .turn;
        turn.feed(call).unwrap();
        let error = turn.feed(call).unwrap_err();
        assert!(error.to_string().contains("parallel_tool_calls"), "{error}");

        let mut turn = presentation()
            .prepare(&canonical(json!({"type": "any"})))
            .unwrap()
            .turn;
        turn.feed(call).unwrap();
        let events = turn.feed(call).unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, OutputEvent::ToolCallStart(_)))
                .count(),
            1
        );

        // The flag is a boolean, and only auto/any/tool accept it.
        for invalid in [
            json!({"type": "any", "disable_parallel_tool_use": "yes"}),
            json!({"type": "none", "disable_parallel_tool_use": true}),
        ] {
            assert!(parse(invalid.clone()).is_err(), "accepted {invalid}");
        }
    }

    /// A template would render the text first.
    #[test]
    fn text_after_a_call_is_refused_by_the_template_alone() {
        use hellas_adaptors::{RawRequest, WireAdaptor, anthropic::AnthropicMessagesAdaptor};
        let text = |text: &str| json!({"type": "text", "text": text});
        let call = |id: &str| json!({"type": "tool_use", "id": id, "name": "f", "input": {}});
        for (content, renders) in [
            (json!([text("a"), call("1"), call("2")]), true),
            (json!([text("a"), text("b")]), true),
            (json!([call("1"), text("a")]), false),
            (json!([call("1"), text("a"), call("2")]), false),
        ] {
            let request = json!({"model": "m", "max_tokens": 8, "messages": [
                {"role": "user", "content": "go"},
                {"role": "assistant", "content": content},
                {"role": "user", "content": "on"},
            ]});
            let parsed = AnthropicMessagesAdaptor
                .parse(RawRequest::from_value(request).unwrap())
                .unwrap();
            let request = AnthropicMessagesAdaptor
                .to_execution_request(&parsed)
                .unwrap();
            let prepared = presentation().prepare(&request.canonical);
            match prepared {
                Ok(_) => assert!(renders, "{content}"),
                Err(error) => {
                    assert!(!renders, "{content}: {error}");
                    assert!(error.to_string().contains("text after tool_use"), "{error}");
                }
            }
        }
    }

    #[test]
    fn unsupported_reasoning_is_rejected_for_text_and_chat() {
        let mut request = request();
        request.reasoning = Some(hellas_adaptors::ReasoningOptions {
            effort: Some(hellas_adaptors::ReasoningEffort::High),
            ..Default::default()
        });
        assert!(presentation().prepare(&request).is_err());
        request.input = Input::Text("hello".into());
        request.tools.clear();
        assert!(presentation().prepare(&request).is_err());
    }

    #[test]
    fn xml_string_types_use_schema_validation_including_references() {
        for string_schema in [
            json!({"type": ["string"]}),
            json!({"allOf": [{"type": "string"}]}),
            json!({"$ref": "#/$defs/text"}),
        ] {
            let mut request = request();
            request.tools[0].parameters = json!({
                "type": "object", "$defs": {"text": {"type": "string"}},
                "properties": {"command": string_schema, "count": {"type": "integer"}},
                "required": ["command", "count"], "additionalProperties": false
            });
            let mut presentation = presentation();
            presentation.chat_template = crate::tests::template(true);
            presentation.architecture = ModelArchitecture::Qwen35Dense;
            for text in ["123", "true", "null", "    echo hello\n"] {
                let mut turn = presentation.prepare(&request).unwrap().turn;
                let events = turn.feed(&format!("<tool_call><function=bash><parameter=command>{text}</parameter><parameter=count>2</parameter></function></tool_call>")).unwrap();
                let args = events
                    .iter()
                    .find_map(|event| match event {
                        OutputEvent::ToolCallEnd(call) => Some(&call.arguments),
                        _ => None,
                    })
                    .unwrap();
                assert_eq!(args, &json!({"command": text, "count": 2}));
            }
        }
    }

    #[test]
    fn xml_composed_object_schemas_coerce_multiple_strings_and_numbers() {
        for combinator in ["oneOf", "anyOf"] {
            let mut request = request();
            let properties = json!({"a": {"type": "string"}, "b": {"$ref": "#/$defs/text"}, "c": {"type": "integer"}});
            request.tools[0].parameters = json!({
                "type": "object", "$defs": {"text": {"type": "string"}},
                "properties": properties, "required": ["a", "b", "c"],
                (combinator): [{"properties": properties}]
            });
            let mut presentation = presentation();
            presentation.chat_template = crate::tests::template(true);
            presentation.architecture = ModelArchitecture::Qwen35Dense;
            let mut turn = presentation.prepare(&request).unwrap().turn;
            let events = turn.feed("<tool_call><function=bash><parameter=a>1</parameter><parameter=b>2</parameter><parameter=c>3</parameter></function></tool_call>").unwrap();
            let args = events
                .iter()
                .find_map(|event| match event {
                    OutputEvent::ToolCallEnd(call) => Some(&call.arguments),
                    _ => None,
                })
                .unwrap();
            assert_eq!(args, &json!({"a": "1", "b": "2", "c": 3}));
        }
    }

    #[test]
    fn xml_preserves_a_valid_branch_before_optional_type_coercion() {
        let mut request = request();
        request.tools[0].parameters = json!({
            "type": "object",
            "properties": {"a": {"type": "string"}, "b": {"type": ["integer", "string"]}},
            "required": ["a", "b"],
            "oneOf": [
                {"properties": {"a": {"const": "other"}, "b": {"type": "string"}}},
                {"properties": {"a": {"const": "1"}, "b": {"type": "integer"}}}
            ]
        });
        let mut presentation = presentation();
        presentation.chat_template = crate::tests::template(true);
        presentation.architecture = ModelArchitecture::Qwen35Dense;
        let mut turn = presentation.prepare(&request).unwrap().turn;
        let events = turn.feed("<tool_call><function=bash><parameter=a>1</parameter><parameter=b>2</parameter></function></tool_call>").unwrap();
        let args = events
            .iter()
            .find_map(|event| match event {
                OutputEvent::ToolCallEnd(call) => Some(&call.arguments),
                _ => None,
            })
            .unwrap();
        assert_eq!(args, &json!({"a": "1", "b": 2}));
    }

    /// One feed or many, a batch with a bad call delivers no part of it, and
    /// a turn that failed stays failed.
    #[test]
    fn a_bad_call_in_a_batch_never_leaks_and_ends_the_turn() {
        let good = r#"{"name":"bash","arguments":{"command":"df"}}"#;
        for bad in [
            r#"{"name":"bash","arguments":{"command":1}}"#,
            r#"{"name":"absent","arguments":{}}"#,
            r#"{"arguments":{}}"#,
        ] {
            let mut turn = presentation().prepare(&request()).unwrap().turn;
            let text = turn.feed("é<tool_").unwrap();
            assert_eq!(text, [text_delta("é".into())]);
            assert!(
                turn.feed(&format!("call>[{good},{bad}]</tool_call>tail"))
                    .is_err()
            );
            assert!(turn.feed("more").unwrap().is_empty());
        }
        // A call completed in an earlier feed stays delivered.
        let mut turn = presentation().prepare(&request()).unwrap().turn;
        let events = turn
            .feed(&format!("<tool_call>{good}</tool_call>é<é"))
            .unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[3], text_delta("é<é".into()));
        assert!(turn.feed("<tool_call>{}</tool_call>").is_err());
        assert!(turn.called());
    }

    #[test]
    fn an_output_limit_inside_a_call_says_so() {
        let mut turn = presentation().prepare(&request()).unwrap().turn;
        turn.feed("<tool_call>{\"name\"").unwrap();
        let error = turn.finish(StopReason::MaxOutputTokens).unwrap_err();
        assert!(
            format!("{error:#}").contains("output token limit"),
            "{error:#}"
        );
    }

    #[test]
    fn incomplete_or_invalid_tool_calls_cannot_finish_as_success() {
        for output in [
            "<tool_call>{\"name\":\"bash\",\"arguments\":{",
            "<tool_call>{\"name\":\"bash\",\"arguments\":{\"command\":123}}</tool_call>",
            "<tool_call>{\"name\":\"unavailable\",\"arguments\":{}}</tool_call>",
        ] {
            let mut turn = presentation().prepare(&request()).unwrap().turn;
            let result = turn
                .feed(output)
                .and_then(|_| turn.finish(hellas_adaptors::StopReason::MaxOutputTokens));
            assert!(result.is_err(), "invalid output was accepted: {output}");
        }
    }

    #[test]
    fn integrity_xml_keeps_whitespace_inside_string_arguments() {
        let mut presentation = presentation();
        presentation.chat_template = crate::tests::template(true);
        presentation.architecture = ModelArchitecture::Qwen35Dense;
        for command in ["    pass\n", "x ", "\t"] {
            let mut turn = presentation.prepare(&request()).unwrap().turn;
            let output = format!(
                "<tool_call>\n<function=bash>\n<parameter=command>\n{command}\n</parameter>\n</function>\n</tool_call>"
            );
            let mut events = Vec::new();
            for c in output.chars() {
                events.extend(turn.feed(&c.to_string()).unwrap());
            }
            events.extend(turn.finish(hellas_adaptors::StopReason::EndOfText).unwrap());
            let args = events.iter().find_map(|event| match event {
                OutputEvent::ToolCallEnd(call) => Some(&call.arguments),
                _ => None,
            });
            assert_eq!(args.unwrap()["command"], command);
        }
    }
}
