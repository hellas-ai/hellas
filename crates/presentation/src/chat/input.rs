use crate::ChatMessage;
use anyhow::Context;
use hellas_adaptors::{ContentPart, Input, InputItem, Message, ToolChoice};
use std::collections::HashMap;

pub(super) fn chat_tools(
    request: &hellas_adaptors::CanonicalExecution,
) -> anyhow::Result<Vec<serde_json::Value>> {
    let bad = |message: &str| anyhow::anyhow!("{message}");
    if matches!(request.tool_choice, ToolChoice::Raw(_)) {
        return Err(bad("unsupported tool_choice"));
    }
    if matches!(request.tool_choice, ToolChoice::None) {
        return Ok(Vec::new());
    }
    let mut tools = Vec::new();
    for tool in &request.tools {
        if let ToolChoice::Tool { name } = &request.tool_choice
            && tool.name != *name
        {
            continue;
        }
        if tool.kind != hellas_adaptors::ToolKind::Function {
            return Err(bad("Qwen chat supports function tools"));
        }
        if tool.namespace.is_some() {
            return Err(bad("Qwen chat does not support tool namespaces"));
        }
        tools.push(serde_json::json!({
            "type": "function",
            "function": {"name": tool.name, "description": tool.description, "parameters": tool.parameters}
        }));
    }
    if tools.is_empty()
        && matches!(
            request.tool_choice,
            ToolChoice::Tool { .. } | ToolChoice::Required
        )
    {
        return Err(bad("tool_choice requires an available function tool"));
    }
    Ok(tools)
}

#[derive(Default)]
struct PendingCalls {
    ids: Vec<Option<String>>,
    index: HashMap<String, usize>,
}

impl PendingCalls {
    fn push(&mut self, id: Option<String>) -> anyhow::Result<()> {
        if let Some(id) = &id {
            anyhow::ensure!(
                self.index.insert(id.clone(), self.ids.len()).is_none(),
                "duplicate tool call id {id:?} in assistant turn"
            );
        }
        self.ids.push(id);
        Ok(())
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn correlate(
        self,
        mut results: Vec<(Option<String>, ChatMessage)>,
    ) -> anyhow::Result<Vec<ChatMessage>> {
        anyhow::ensure!(
            !self.ids.is_empty(),
            "tool result has no preceding assistant tool call"
        );
        if self.ids.len() == 1 && results.len() == 1 {
            let (actual, message) = results.pop().expect("single pending result");
            match (self.ids[0].as_deref(), actual.as_deref()) {
                (Some(expected), Some(actual)) => anyhow::ensure!(
                    expected == actual,
                    "tool result call_id {actual:?} does not match pending tool call {expected:?}"
                ),
                (None, Some(actual)) => anyhow::bail!(
                    "tool result call_id {actual:?} cannot be matched to an id-less tool call"
                ),
                (Some(_), None) | (None, None) => {}
            }
            return Ok(vec![message]);
        }
        anyhow::ensure!(
            self.index.len() == self.ids.len(),
            "every tool call requires an id when multiple tool calls or results are present"
        );
        let mut slots: Vec<Option<ChatMessage>> = (0..self.ids.len()).map(|_| None).collect();
        for (id, message) in results {
            let id = id.context(
                "tool result requires tool_call_id when multiple tool calls or results are present",
            )?;
            let &pos = self
                .index
                .get(&id)
                .with_context(|| format!("unmatched tool result call_id {id:?}"))?;
            anyhow::ensure!(
                slots[pos].replace(message).is_none(),
                "duplicate tool result for call_id {id:?}"
            );
        }
        self.ids
            .into_iter()
            .zip(slots)
            .map(|(id, message)| {
                message.with_context(|| {
                    format!("missing tool result for call_id {:?}", id.expect("checked"))
                })
            })
            .collect()
    }
}

#[derive(Default)]
struct Transcript {
    system: Vec<String>,
    messages: Vec<ChatMessage>,
    calls: PendingCalls,
    results: Vec<(Option<String>, ChatMessage)>,
}

impl Transcript {
    fn push(
        &mut self,
        msg: ChatMessage,
        call_ids: Vec<Option<String>>,
        result_id: Option<String>,
    ) -> anyhow::Result<()> {
        if matches!(msg.role.as_str(), "system" | "developer") {
            if !msg.content.is_empty() {
                self.system.push(msg.content);
            }
            return Ok(());
        }
        if msg.role == "tool" {
            self.results.push((result_id, msg));
            return Ok(());
        }
        if !self.results.is_empty() {
            let calls = std::mem::take(&mut self.calls);
            let results = std::mem::take(&mut self.results);
            self.messages.extend(calls.correlate(results)?);
        }
        if msg.role == "assistant" {
            for id in call_ids {
                self.calls.push(id)?;
            }
        } else {
            self.calls.clear();
        }
        self.messages.push(msg);
        Ok(())
    }

    fn finish(mut self) -> anyhow::Result<Vec<ChatMessage>> {
        if !self.results.is_empty() {
            self.messages.extend(self.calls.correlate(self.results)?);
        }
        if !self.system.is_empty() {
            self.messages.insert(
                0,
                ChatMessage {
                    role: "system".into(),
                    content: self.system.join("\n\n"),
                    ..Default::default()
                },
            );
        }
        Ok(self.messages)
    }
}

pub(super) fn text_chat_messages(
    input: &Input,
    instructions: Option<&str>,
    require_tool: bool,
) -> anyhow::Result<Vec<ChatMessage>> {
    let mut out = Transcript::default();
    if require_tool {
        out.system
            .push("Use one of the provided tools to answer this turn.".to_owned());
    }
    if let Some(instructions) = instructions
        && !instructions.is_empty()
    {
        out.system.push(instructions.to_owned());
    }
    let push_msg = |out: &mut Transcript, m: &Message| {
        let ids = m.tool_calls.iter().map(|c| Some(c.id.clone())).collect();
        out.push(text_chat_message(m)?, ids, None)
    };
    let push_raw = |out: &mut Transcript, v: &serde_json::Value| {
        let (msg, ids, res_id) = raw_text_chat_message(v)?;
        out.push(msg, ids, res_id)
    };
    match input {
        Input::Text(text) => out.push(
            ChatMessage {
                role: "user".into(),
                content: text.clone(),
                ..Default::default()
            },
            Vec::new(),
            None,
        )?,
        Input::Messages(input) => {
            for message in input {
                push_msg(&mut out, message)?;
            }
        }
        Input::Items(items) => {
            for item in items {
                match item {
                    InputItem::Message(message) => push_msg(&mut out, message)?,
                    InputItem::Raw(value) => push_raw(&mut out, value)?,
                    InputItem::ToolCall {
                        namespace: Some(_), ..
                    } => anyhow::bail!("Qwen chat does not support tool namespaces"),
                    InputItem::ToolCall {
                        id,
                        name,
                        arguments,
                        ..
                    } => push_raw(
                        &mut out,
                        &serde_json::json!({
                            "role": "assistant", "content": null,
                            "tool_calls": [{"id": id, "function": {"name": name, "arguments": arguments}}]
                        }),
                    )?,
                    InputItem::ToolResult { call_id, output } => {
                        anyhow::ensure!(
                            !call_id.is_empty(),
                            "tool result call_id must not be empty"
                        );
                        let msg = text_chat_message(&Message {
                            role: "tool".into(),
                            content: output.clone(),
                            name: None,
                            tool_calls: Vec::new(),
                        })?;
                        out.push(msg, Vec::new(), Some(call_id.clone()))?;
                    }
                    InputItem::Reasoning(_) => {
                        anyhow::bail!("Qwen chat does not replay reasoning items")
                    }
                }
            }
        }
    }
    out.finish()
}

fn optional_id(value: Option<&serde_json::Value>, field: &str) -> anyhow::Result<Option<String>> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let id = value
        .as_str()
        .with_context(|| format!("{field} must be a string"))?;
    anyhow::ensure!(!id.is_empty(), "{field} must not be empty");
    Ok(Some(id.to_owned()))
}

fn text_chat_message(message: &Message) -> anyhow::Result<ChatMessage> {
    anyhow::ensure!(
        matches!(
            message.role.as_str(),
            "system" | "developer" | "user" | "assistant" | "tool"
        ),
        "unsupported chat role {:?}",
        message.role
    );
    anyhow::ensure!(
        message.name.is_none(),
        "text chat does not support named messages"
    );
    anyhow::ensure!(
        message.tool_calls.is_empty() || message.role == "assistant",
        "only assistant messages may call tools"
    );
    anyhow::ensure!(
        message
            .tool_calls
            .iter()
            .all(|call| call.arguments.is_object()),
        "tool call arguments must be an object"
    );
    anyhow::ensure!(
        message.tool_calls.iter().all(|call| !call.id.is_empty()),
        "tool call id must not be empty"
    );
    let mut content = String::new();
    for part in &message.content {
        match part {
            ContentPart::Text { text, .. } => content.push_str(text),
            _ => anyhow::bail!("text chat requires text content parts"),
        }
    }
    Ok(ChatMessage {
        role: message.role.clone(),
        content,
        tool_calls: message
            .tool_calls
            .iter()
            .map(|call| {
                serde_json::json!({
                    "name": call.name, "arguments": call.arguments
                })
            })
            .collect(),
    })
}

fn raw_text_chat_message(
    value: &serde_json::Value,
) -> anyhow::Result<(ChatMessage, Vec<Option<String>>, Option<String>)> {
    let message = value
        .as_object()
        .context("chat input must be a message object")?;
    for field in ["name", "function_call", "reasoning_content"] {
        if let Some(value) = message.get(field) {
            anyhow::ensure!(
                value.is_null() || value.as_array().is_some_and(Vec::is_empty),
                "text chat does not support message field {field}"
            );
        }
    }
    anyhow::ensure!(
        message.get("type").is_none_or(|kind| kind == "message"),
        "text chat requires message input items"
    );
    let role = message
        .get("role")
        .and_then(serde_json::Value::as_str)
        .context("chat message requires a role")?
        .to_string();
    anyhow::ensure!(
        matches!(
            role.as_str(),
            "system" | "developer" | "user" | "assistant" | "tool"
        ),
        "unsupported chat role {role:?}"
    );
    let tool_call_id = optional_id(message.get("tool_call_id"), "tool_call_id")?;
    anyhow::ensure!(
        tool_call_id.is_none() || role == "tool",
        "only tool messages may set tool_call_id"
    );
    let value = hellas_adaptors::openai::chat_completions::message_content(message)?;
    let content = if value.is_null() {
        String::new()
    } else if let Some(text) = value.as_str() {
        text.to_string()
    } else {
        let parts = value
            .as_array()
            .context("chat message content must be text or text parts")?;
        let mut text = String::new();
        for part in parts {
            anyhow::ensure!(
                matches!(
                    part.get("type").and_then(serde_json::Value::as_str),
                    Some("text" | "input_text" | "output_text")
                ),
                "text chat requires text content parts"
            );
            text.push_str(
                part.get("text")
                    .and_then(serde_json::Value::as_str)
                    .context("chat text part requires a text string")?,
            );
        }
        text
    };
    let mut tool_calls = message
        .get("tool_calls")
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_array()
                .cloned()
                .context("tool_calls must be an array")
        })
        .transpose()?
        .unwrap_or_default();
    anyhow::ensure!(
        tool_calls.is_empty() || role == "assistant",
        "only assistant messages may call tools"
    );
    let mut call_ids = Vec::with_capacity(tool_calls.len());
    for call in &mut tool_calls {
        call_ids.push(optional_id(call.get("id"), "tool call id")?);
        let function = call
            .get_mut("function")
            .context("tool call requires a function")?;
        function
            .get("name")
            .and_then(serde_json::Value::as_str)
            .context("tool call requires a function name")?;
        let arguments = function
            .get_mut("arguments")
            .context("tool call requires arguments")?;
        if let Some(json) = arguments.as_str() {
            *arguments = serde_json::from_str(json).context("tool call arguments must be JSON")?;
        }
        anyhow::ensure!(
            arguments.is_object(),
            "tool call arguments must be an object"
        );
    }
    Ok((
        ChatMessage {
            role,
            content,
            tool_calls,
        },
        call_ids,
        tool_call_id,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chat_adaptor_text_parts_reach_explicit_qwen_template() {
        use hellas_adaptors::{
            RawRequest, WireAdaptor, openai::chat_completions::OpenAiChatCompletionsAdaptor,
        };
        use serde_json::json;

        let adaptor = OpenAiChatCompletionsAdaptor;
        let request = adaptor.parse(RawRequest::from_value(json!({
        "model": "qwen3",
        "messages": [
            {"role": "system", "content": "Be concise."},
            {"role": "user", "content": [{"type": "text", "text": "Say "}, {"type": "text", "text": "hello"}]}
        ]
    })).unwrap()).unwrap();
        let request = adaptor.to_execution_request(&request).unwrap();
        let messages = text_chat_messages(&request.canonical.input, None, false).unwrap();
        assert_eq!(
            crate::tests::template(false)
                .render(&messages, &[])
                .unwrap(),
            concat!(
                "<|im_start|>system\nBe concise.<|im_end|>\n",
                "<|im_start|>user\nSay hello<|im_end|>\n",
                "<|im_start|>assistant\n<think>\n\n</think>\n\n",
            )
        );
        assert!(raw_text_chat_message(&json!({"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://example.com/image.png"}}]})).is_err());
        assert!(
            text_chat_messages(
                &Input::Items(vec![InputItem::Raw(
                    json!({"role": "assistant", "content": "", "tool_calls": [{"id": "call"}]})
                )]),
                None,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn assistant_tool_history_renders_without_text() {
        for content in [None, Some(json!(null)), Some(json!(""))] {
            let mut call = json!({"role": "assistant", "tool_calls": [{
                "id": "a", "type": "function", "function": {"name": "read", "arguments": "{}"}
            }]});
            if let Some(content) = content {
                call["content"] = content;
            }
            let input = Input::Items(vec![
                InputItem::Raw(json!({"role": "user", "content": "Read it"})),
                InputItem::Raw(call),
                InputItem::Raw(json!({"role": "tool", "tool_call_id": "a", "content": "done"})),
                InputItem::Raw(json!({"role": "user", "content": "What next?"})),
            ]);
            let messages = text_chat_messages(&input, None, false).unwrap();
            let prompt = crate::tests::template(false)
                .render(&messages, &[])
                .unwrap();
            assert!(prompt.contains("<tool_call>\n{\"name\": \"read\", \"arguments\": {}}"));
            assert!(prompt.contains("<tool_response>\ndone\n</tool_response>"));
            assert!(prompt.contains("<|im_start|>user\nWhat next?"));
        }
    }

    #[test]
    fn namespaces_and_reasoning_items_are_refused() {
        for item in [
            InputItem::ToolCall {
                id: "call".into(),
                name: "spawn_agent".into(),
                namespace: Some("collaboration".into()),
                arguments: json!({}),
            },
            InputItem::Reasoning(hellas_adaptors::ReasoningItem::Responses(
                json!({"type": "reasoning", "encrypted_content": "gAAA"}),
            )),
        ] {
            assert!(text_chat_messages(&Input::Items(vec![item]), None, false).is_err());
        }
    }
    use hellas_adaptors::{
        HistoricalToolCall, RawRequest, WireAdaptor, anthropic::AnthropicMessagesAdaptor,
    };
    use serde_json::json;

    fn anthropic(content: serde_json::Value, role: &str) -> Input {
        let adaptor = AnthropicMessagesAdaptor;
        let request = adaptor
            .parse(
                RawRequest::from_value(json!({
                    "model":"m", "max_tokens":8, "messages":[{"role":role,"content":content}]
                }))
                .unwrap(),
            )
            .unwrap();
        adaptor
            .to_execution_request(&request)
            .unwrap()
            .canonical
            .input
    }

    #[test]
    fn anthropic_text_blocks_have_the_same_template_message_as_string_input() {
        let a = text_chat_messages(&anthropic(json!("hello world"), "user"), None, false).unwrap();
        let b = text_chat_messages(
            &anthropic(
                json!([
                    {"type":"text","text":"hello"}, {"type":"text","text":" world"}
                ]),
                "user",
            ),
            None,
            false,
        )
        .unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(a[0].role, b[0].role);
        assert_eq!(a[0].content, b[0].content);
        assert_eq!(a[0].tool_calls, b[0].tool_calls);
        for template in [crate::tests::template(false), crate::tests::template(true)] {
            assert_eq!(
                template.render(&a, &[]).unwrap(),
                template.render(&b, &[]).unwrap()
            );
        }
    }

    #[test]
    fn assistant_text_and_calls_lower_to_one_template_turn() {
        let input = anthropic(
            json!([
                {"type":"text","text":"Checking."},
                {"type":"tool_use","id":"a","name":"first","input":{"n":1}},
                {"type":"tool_use","id":"b","name":"second","input":{"n":2}}
            ]),
            "assistant",
        );
        let Input::Items(items) = &input else {
            panic!()
        };
        let InputItem::Message(message) = &items[0] else {
            panic!()
        };
        assert_eq!(
            message
                .tool_calls
                .iter()
                .map(|call| call.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        let messages = text_chat_messages(&input, None, false).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].content, "Checking.");
        for template in [crate::tests::template(false), crate::tests::template(true)] {
            let mut conversation = text_chat_messages(&input, None, false).unwrap();
            conversation.insert(
                0,
                ChatMessage {
                    role: "user".into(),
                    content: "Check both.".into(),
                    ..Default::default()
                },
            );
            let prompt = template.render(&conversation, &[]).unwrap();
            // One historical assistant turn and the generation prompt.
            assert_eq!(prompt.matches("<|im_start|>assistant").count(), 2);
            assert_eq!(prompt.matches("<tool_call>").count(), 2);
        }
        assert_eq!(
            messages[0].tool_calls,
            vec![
                json!({"name":"first","arguments":{"n":1}}),
                json!({"name":"second","arguments":{"n":2}})
            ]
        );
    }

    #[test]
    fn responses_tool_call_items_keep_their_arguments_and_individual_turns() {
        use hellas_adaptors::openai::responses::OpenAiResponsesAdaptor;
        let adaptor = OpenAiResponsesAdaptor;
        let input = |arguments| {
            let request = adaptor.parse(RawRequest::from_value(json!({
                "model":"m", "input":[
                    {"role":"user","content":"Check both."},
                    {"type":"function_call","call_id":"a","name":"first","arguments":arguments},
                    {"type":"function_call","call_id":"b","name":"second","arguments":{"n":2}}
                ]
            })).unwrap()).unwrap();
            adaptor
                .to_execution_request(&request)
                .unwrap()
                .canonical
                .input
        };
        let expected = text_chat_messages(&input(json!({"n":1})), None, false).unwrap();
        let messages = text_chat_messages(&input(json!(r#"{"n":1}"#)), None, false).unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[1].tool_calls.len(), 1);
        assert_eq!(messages[2].tool_calls.len(), 1);
        for template in [crate::tests::template(false), crate::tests::template(true)] {
            let prompt = template.render(&messages, &[]).unwrap();
            assert_eq!(prompt, template.render(&expected, &[]).unwrap());
            assert_eq!(prompt.matches("<tool_call>").count(), 2);
        }
        for arguments in [json!(null), json!([]), json!("[]"), json!("invalid")] {
            assert!(text_chat_messages(&input(arguments), None, false).is_err());
        }
    }

    #[test]
    fn canonical_calls_require_an_assistant_message() {
        let mut message = Message::text("user", "hello");
        message.tool_calls.push(HistoricalToolCall {
            id: "a".into(),
            name: "f".into(),
            arguments: json!({}),
        });
        assert!(text_chat_message(&message).is_err());
    }

    #[test]
    fn mid_conversation_system_messages_render_on_qwen35_for_every_format() {
        use hellas_adaptors::openai::{
            chat_completions::OpenAiChatCompletionsAdaptor, responses::OpenAiResponsesAdaptor,
        };
        let messages = json!([
            {"role":"system","content":"First."},
            {"role":"user","content":"Question"},
            {"role":"system","content":"Second."},
            {"role":"developer","content":"Third."}
        ]);
        let chat = OpenAiChatCompletionsAdaptor;
        let responses = OpenAiResponsesAdaptor;
        let inputs = [
            chat.to_execution_request(
                &chat
                    .parse(
                        RawRequest::from_value(json!({"model":"qwen3.5", "messages":messages}))
                            .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap()
            .canonical
            .input,
            responses
                .to_execution_request(
                    &responses
                        .parse(
                            RawRequest::from_value(json!({"model":"qwen3.5", "input":messages}))
                                .unwrap(),
                        )
                        .unwrap(),
                )
                .unwrap()
                .canonical
                .input,
        ];
        for input in inputs {
            for require_tool in [false, true] {
                let messages =
                    text_chat_messages(&input, Some("Instructions."), require_tool).unwrap();
                assert_eq!(messages.len(), 2);
                let prompt = crate::tests::template(true).render(&messages, &[]).unwrap();
                assert_eq!(prompt.matches("<|im_start|>system").count(), 1);
                assert!(prompt.contains("Instructions.\n\nFirst.\n\nSecond.\n\nThird.<|im_end|>\n<|im_start|>user\nQuestion"));
                assert_eq!(
                    prompt.contains("Use one of the provided tools"),
                    require_tool
                );
            }
        }
    }

    /// Claude Code puts a system-role message after the user's turn and
    /// offers a deferred placeholder tool. Both Qwen formats render the
    /// request with one system prompt ahead of the conversation.
    #[test]
    fn claude_code_requests_render_in_both_qwen_formats() {
        let adaptor = AnthropicMessagesAdaptor;
        let raw = RawRequest::from_slice(include_bytes!(
            "../../../adaptors/tests/fixtures/agents/claude-code-messages.json"
        ))
        .unwrap();
        let canonical = adaptor
            .to_execution_request(&adaptor.parse(raw).unwrap())
            .unwrap()
            .canonical;
        let messages = text_chat_messages(&canonical.input, None, false).unwrap();
        let tools = chat_tools(&canonical).unwrap();
        for template in [crate::tests::template(false), crate::tests::template(true)] {
            let prompt = template.render(&messages, &tools).unwrap();
            assert_eq!(prompt.matches("<|im_start|>system").count(), 1);
            assert!(prompt.starts_with("<|im_start|>system"));
            assert!(!prompt.contains("DeferredToolPlaceholder"));
        }
    }

    #[test]
    fn qa_parallel_results_keep_their_call_association() {
        use hellas_adaptors::openai::{
            chat_completions::OpenAiChatCompletionsAdaptor, responses::OpenAiResponsesAdaptor,
        };
        fn to_in<A: WireAdaptor>(ad: A, v: serde_json::Value) -> Input {
            let p = ad.parse(RawRequest::from_value(v).unwrap()).unwrap();
            ad.to_execution_request(&p).unwrap().canonical.input
        }
        let inputs = |(i1, v1): (&str, &str), (i2, v2): (&str, &str)| {
            [
                to_in(
                    OpenAiChatCompletionsAdaptor,
                    json!({"model":"qwen3","messages":[{"role":"user","content":"Compare."},{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"get_a","arguments":"{}"}},{"id":"b","type":"function","function":{"name":"get_b","arguments":"{}"}}]},{"role":"tool","tool_call_id":i1,"content":v1},{"role":"tool","tool_call_id":i2,"content":v2}]}),
                ),
                to_in(
                    OpenAiResponsesAdaptor,
                    json!({"model":"qwen3","input":[{"role":"user","content":"Compare."},{"type":"function_call","call_id":"a","name":"get_a","arguments":"{}"},{"type":"function_call","call_id":"b","name":"get_b","arguments":"{}"},{"type":"function_call_output","call_id":i1,"output":v1},{"type":"function_call_output","call_id":i2,"output":v2}]}),
                ),
                to_in(
                    AnthropicMessagesAdaptor,
                    json!({"model":"qwen3","max_tokens":16,"messages":[{"role":"user","content":"Compare."},{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"get_a","input":{}},{"type":"tool_use","id":"b","name":"get_b","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":i1,"content":v1},{"type":"tool_result","tool_use_id":i2,"content":v2}]}]}),
                ),
            ]
        };
        let (ords, comps, swaps) = (
            inputs(("a", "100"), ("b", "200")),
            inputs(("b", "200"), ("a", "100")),
            inputs(("b", "100"), ("a", "200")),
        );
        for i in 0..3 {
            for q35 in [false, true] {
                let render = |inp| {
                    let m = text_chat_messages(inp, None, false).unwrap();
                    crate::tests::template(q35).render(&m, &[]).unwrap()
                };
                let (ord, swap) = (render(&ords[i]), render(&swaps[i]));
                assert_eq!(ord, render(&comps[i]));
                assert_ne!(ord, swap);
                assert!(ord.contains(
                    "<tool_response>\n100\n</tool_response>\n<tool_response>\n200\n</tool_response>"
                ));
                assert!(swap.contains(
                    "<tool_response>\n200\n</tool_response>\n<tool_response>\n100\n</tool_response>"
                ));
            }
        }
    }

    #[test]
    fn parallel_tool_correlation_scales_reuses_ids_and_validates_boundaries() {
        let tc = |id: &str| InputItem::ToolCall {
            id: id.into(),
            name: "f".into(),
            namespace: None,
            arguments: json!({}),
        };
        let tr = |id: &str, out: &str| InputItem::ToolResult {
            call_id: id.into(),
            output: vec![ContentPart::Text {
                text: out.into(),
                cache: None,
            }],
        };
        let asst = |ids: &[Option<&str>]| {
            let calls: Vec<_> = ids.iter().map(|id| json!({"id":id,"type":"function","function":{"name":"f","arguments":"{}"}})).collect();
            InputItem::Raw(json!({"role":"assistant","tool_calls":calls}))
        };
        let tool = |id: Option<&str>, out: &str| {
            InputItem::Raw(json!({"role":"tool","tool_call_id":id,"content":out}))
        };
        let u = || InputItem::Message(Message::text("user", "hi"));
        let run = |items| text_chat_messages(&Input::Items(items), None, false);

        // 256-call reversed batch + round-2 ID reuse + mixed raw/canonical + hoisted system.
        let ids: Vec<_> = (0..256).map(|i| format!("c{i}")).collect();
        let refs: Vec<_> = ids.iter().map(|s| Some(s.as_str())).collect();
        let mut items = vec![u(), asst(&refs)];
        items.extend(
            (0..256)
                .rev()
                .map(|i| tool(Some(&ids[i]), &format!("v{i}"))),
        );
        items.extend([
            asst(&[Some("c0")]),
            InputItem::Message(Message::text("system", "Hoist.")),
            tc("c1"),
            tr("c1", "canon"),
            tool(Some("c0"), "raw"),
        ]);
        let msgs = run(items).unwrap();
        assert_eq!(
            (msgs[0].role.as_str(), msgs[0].content.as_str()),
            ("system", "Hoist.")
        );
        let outs: Vec<_> = msgs
            .iter()
            .filter(|m| m.role == "tool")
            .map(|m| m.content.as_str())
            .collect();
        let exp: Vec<_> = (0..256)
            .map(|i| format!("v{i}"))
            .chain(["raw".into(), "canon".into()])
            .collect();
        assert_eq!(outs, exp);

        // Unambiguous single ID-less legacy, Input::Messages, and unanswered groups pass.
        assert_eq!(
            run(vec![u(), asst(&[None]), tool(None, "ok")]).unwrap()[2].content,
            "ok"
        );
        let mut a_msg = Message::text("assistant", "");
        a_msg.tool_calls.push(HistoricalToolCall {
            id: "x".into(),
            name: "f".into(),
            arguments: json!({}),
        });
        let m_in = Input::Messages(vec![
            Message::text("user", "hi"),
            a_msg,
            Message::text("tool", "ok"),
        ]);
        assert_eq!(
            text_chat_messages(&m_in, None, false).unwrap()[2].content,
            "ok"
        );
        assert_eq!(run(vec![u(), tc("a"), tc("b"), u()]).unwrap().len(), 4);

        // Reject unmatched, stray, stale, duplicate, partial, missing-ID, and empty-ID cases.
        let (a, b, c) = (Some("a"), Some("b"), Some("c"));
        for bad in [
            vec![u(), asst(&[a]), tool(b, "1")],
            vec![u(), asst(&[a, b]), tool(a, "1"), tool(c, "2")],
            vec![u(), tool(a, "1")],
            vec![u(), asst(&[a]), u(), tool(a, "1")],
            vec![u(), asst(&[a]), tool(a, "1"), tool(a, "2")],
            vec![u(), asst(&[a, b]), tool(a, "1"), tool(a, "2")],
            vec![u(), asst(&[a, a]), tool(a, "1")],
            vec![u(), tc("dup"), tc("dup")],
            vec![u(), tc("a"), tc("b"), tr("b", "2")],
            vec![u(), tc("a"), tc("b"), tr("a", "1"), u()],
            vec![u(), asst(&[a, None]), tool(a, "1"), tool(b, "2")],
            vec![u(), asst(&[a, b]), tool(a, "1"), tool(None, "2")],
            vec![u(), asst(&[None]), tool(a, "1")],
            vec![u(), asst(&[Some("")]), tool(Some(""), "1")],
        ] {
            assert!(run(bad).is_err());
        }

        // Discarding a large unanswered batch releases PendingCalls capacity.
        let mut pending = PendingCalls::default();
        for i in 0..256 {
            pending.push(Some(format!("big_{i}"))).unwrap();
        }
        assert!(pending.index.capacity() >= 256);
        pending.clear();
        assert_eq!((pending.ids.capacity(), pending.index.capacity()), (0, 0));
        pending.push(Some("small".into())).unwrap();
        assert!(pending.index.capacity() < 32);
    }
}
