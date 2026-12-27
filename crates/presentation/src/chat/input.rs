use crate::ChatMessage;
use anyhow::Context;
use hellas_adaptors::{ContentPart, Input, InputItem, Message, ToolChoice};

/// The function tools this turn may call, in the order offered.
pub(super) fn chat_tools(
    request: &hellas_adaptors::CanonicalExecution,
) -> anyhow::Result<Vec<&hellas_adaptors::ToolSpec>> {
    let bad = |message: &str| anyhow::anyhow!("{message}");
    if matches!(request.tool_choice, ToolChoice::Raw(_)) {
        return Err(bad("unsupported tool_choice"));
    }
    if matches!(request.tool_choice, ToolChoice::None) {
        return Ok(Vec::new());
    }
    let mut tools = Vec::new();
    for tool in &request.tools {
        if let ToolChoice::Tool { name, namespace } = &request.tool_choice
            && (
                &tool.name,
                tool.namespace.as_ref().map(|within| &within.name),
            ) != (name, namespace.as_ref())
        {
            continue;
        }
        if tool.kind != hellas_adaptors::ToolKind::Function {
            return Err(bad("Qwen chat supports function tools"));
        }
        if tool.namespace.is_some() {
            return Err(bad("Qwen chat does not support tool namespaces"));
        }
        tools.push(tool);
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

pub(super) fn text_chat_messages(
    input: &Input,
    instructions: Option<&str>,
    require_tool: bool,
) -> anyhow::Result<Vec<ChatMessage>> {
    let mut messages = Vec::new();
    if let Some(instructions) = instructions {
        messages.push(ChatMessage {
            role: "system".into(),
            content: instructions.into(),
            ..Default::default()
        });
    }
    match input {
        Input::Text(text) => messages.push(ChatMessage {
            role: "user".into(),
            content: text.clone(),
            ..Default::default()
        }),
        Input::Messages(input) => {
            for message in input {
                messages.push(text_chat_message(message)?);
            }
        }
        Input::Items(items) => {
            for item in items {
                messages.push(match item {
                    InputItem::Message(message) => text_chat_message(message)?,
                    InputItem::Raw(value) => raw_text_chat_message(value)?,
                    InputItem::ToolCall {
                        namespace: Some(_), ..
                    } => anyhow::bail!("Qwen chat does not support tool namespaces"),
                    InputItem::ToolCall {
                        name, arguments, ..
                    } => raw_text_chat_message(&serde_json::json!({
                        "role": "assistant", "content": null,
                        "tool_calls": [{"function": {"name": name, "arguments": arguments}}]
                    }))?,
                    InputItem::ToolResult { output, .. } => text_chat_message(&Message {
                        role: "tool".into(),
                        content: output.clone(),
                        name: None,
                        tool_calls: Vec::new(),
                    })?,
                    InputItem::Reasoning(_) => {
                        anyhow::bail!("Qwen chat does not replay reasoning items")
                    }
                });
            }
        }
    }
    let mut system = Vec::new();
    if require_tool {
        system.push("Use one of the provided tools to answer this turn.".to_owned());
    }
    messages.retain(|message| {
        if matches!(message.role.as_str(), "system" | "developer") {
            if !message.content.is_empty() {
                system.push(message.content.clone());
            }
            false
        } else {
            true
        }
    });
    if !system.is_empty() {
        messages.insert(
            0,
            ChatMessage {
                role: "system".into(),
                content: system.join("\n\n"),
                ..Default::default()
            },
        );
    }
    Ok(messages)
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
    let mut content = String::new();
    for part in &message.content {
        match part {
            ContentPart::Text { text, .. } | ContentPart::Refusal(text) => content.push_str(text),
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

fn raw_text_chat_message(value: &serde_json::Value) -> anyhow::Result<ChatMessage> {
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
    let value = hellas_adaptors::openai::chat_completions::message_content(message)?;
    let mut content = if value.is_null() {
        String::new()
    } else if let Some(text) = value.as_str() {
        text.to_string()
    } else {
        let parts = value
            .as_array()
            .context("chat message content must be text or text parts")?;
        let mut text = String::new();
        for part in parts {
            let field = match part.get("type").and_then(serde_json::Value::as_str) {
                Some("text" | "input_text" | "output_text") => "text",
                Some("refusal") => "refusal",
                _ => anyhow::bail!("text chat requires text content parts"),
            };
            text.push_str(
                part.get(field)
                    .and_then(serde_json::Value::as_str)
                    .context("chat text part requires a text string")?,
            );
        }
        text
    };
    if let Some(refusal) = hellas_adaptors::openai::chat_completions::message_refusal(message)? {
        content.push_str(&refusal);
    }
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
    for call in &mut tool_calls {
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
    Ok(ChatMessage {
        role,
        content,
        tool_calls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_adaptors::anthropic::AnthropicMessagesAdaptor;
    use hellas_adaptors::openai::{chat_completions::*, responses::*};
    use hellas_adaptors::{RawRequest, WireAdaptor};
    use serde_json::{Value, json};

    fn j(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }
    fn proj<A: WireAdaptor>(a: A, v: Value) -> Input {
        let p = a.parse(RawRequest::from_value(v).unwrap()).unwrap();
        a.to_execution_request(&p).unwrap().canonical.input
    }
    fn anth(content: Value, role: &str) -> Input {
        let v = json!({"model": "m", "max_tokens": 8, "messages": [{"role": role, "content": content}]});
        proj(AnthropicMessagesAdaptor, v)
    }
    fn raws(vs: Vec<Value>) -> Input {
        Input::Items(vs.into_iter().map(InputItem::Raw).collect())
    }
    fn tcm(inp: &Input) -> anyhow::Result<Vec<ChatMessage>> {
        text_chat_messages(inp, None, false)
    }
    fn ren(xml: bool, ms: &[ChatMessage]) -> String {
        crate::tests::template(xml).render(ms, &[]).unwrap()
    }
    fn same(a: &[ChatMessage], b: &[ChatMessage]) -> bool {
        ren(false, a) == ren(false, b) && ren(true, a) == ren(true, b)
    }

    #[test]
    fn chat_history_refusals_and_rendering() {
        let q = json!({"model": "qwen3", "messages": [{"role": "system", "content": "Be concise."}, {"role": "user", "content": [{"type": "text", "text": "Say "}, {"type": "text", "text": "hello"}]}]});
        let exp = "<|im_start|>system\nBe concise.<|im_end|>\n<|im_start|>user\nSay hello<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n";
        let m0 = tcm(&proj(OpenAiChatCompletionsAdaptor, q)).unwrap();
        assert_eq!(ren(false, &m0), exp);
        let img = json!({"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://e/i.png"}}]});
        let bad = json!({"role": "assistant", "content": "", "tool_calls": [{"id": "c"}]});
        assert!(raw_text_chat_message(&img).is_err() && tcm(&raws(vec![bad])).is_err());

        let u1 = json!({"role": "user", "content": "Do"});
        let u2 = json!({"role": "user", "content": "Why?"});
        let hist = |t| raws(vec![u1.clone(), t, u2.clone()]);
        let refs = "{\"role\":\"assistant\",\"content\":null,\"refusal\":\"No\",\"audio\":null}\n{\"role\":\"assistant\",\"content\":\"\",\"refusal\":\"No\"}\n{\"role\":\"assistant\",\"content\":[{\"type\":\"refusal\",\"refusal\":\"No\"}]}";
        for t in refs.lines() {
            let m = tcm(&hist(j(t))).unwrap();
            assert!(
                ren(false, &m).contains("No<|im_end|>") && ren(true, &m).contains("No<|im_end|>")
            );
        }
        for k in ["audio", "function_call"] {
            let mut t = json!({"role": "assistant", "content": "hi"});
            t[k] = json!({"id": "a1", "name": "f", "arguments": "{}"});
            assert!(tcm(&hist(t)).is_err());
        }
        let ns_tc: InputItem = serde_json::from_value(
            json!({"ToolCall": {"id": "c", "name": "s", "namespace": "n", "arguments": {}}}),
        )
        .unwrap();
        let seal = InputItem::Reasoning(hellas_adaptors::ReasoningItem::Responses(
            json!({"type": "reasoning", "encrypted_content": "x"}),
        ));
        assert!(
            tcm(&Input::Items(vec![ns_tc])).is_err() && tcm(&Input::Items(vec![seal])).is_err()
        );
        let mut user = Message::text("user", "hi");
        user.tool_calls.push(
            serde_json::from_value(json!({"id": "a", "name": "f", "arguments": {}})).unwrap(),
        );
        assert!(text_chat_message(&user).is_err());

        let a = tcm(&anth(json!("hello world"), "user")).unwrap();
        let ps = json!([{"type": "text", "text": "hello"}, {"type": "text", "text": " world"}]);
        let b = tcm(&anth(ps, "user")).unwrap();
        assert!(a.len() == 1 && a[0].content == b[0].content && same(&a, &b));

        let turn = json!([{"type": "text", "text": "Chk"}, {"type": "tool_use", "id": "a", "name": "f1", "input": {"n": 1}}, {"type": "tool_use", "id": "b", "name": "f2", "input": {"n": 2}}]);
        let mut conv = tcm(&anth(turn, "assistant")).unwrap();
        assert!(conv.len() == 1 && conv[0].content == "Chk" && conv[0].tool_calls.len() == 2);
        let mut u = ChatMessage::default();
        (u.role, u.content) = ("user".into(), "Go".into());
        conv.insert(0, u);
        for xml in [false, true] {
            let p = ren(xml, &conv);
            assert!(
                p.matches("<|im_start|>assistant").count() == 2
                    && p.matches("<tool_call>").count() == 2
            );
        }

        let r_in = |args: Value| {
            let v = json!({"model": "m", "input": [{"role": "user", "content": "Go"}, {"type": "function_call", "call_id": "a", "name": "f1", "arguments": args}, {"type": "function_call", "call_id": "b", "name": "f2", "arguments": {"n": 2}}]});
            proj(OpenAiResponsesAdaptor, v)
        };
        let exp = tcm(&r_in(json!({"n": 1}))).unwrap();
        let got = tcm(&r_in(json!(r#"{"n":1}"#))).unwrap();
        assert!(
            got.len() == 3
                && got[1].tool_calls.len() == 1
                && got[2].tool_calls.len() == 1
                && same(&got, &exp)
        );
        for bad in [json!(null), json!([]), json!("[]"), json!("invalid")] {
            assert!(tcm(&r_in(bad)).is_err());
        }

        let sm = json!([{"role": "system", "content": "1."}, {"role": "user", "content": "Q"}, {"role": "system", "content": "2."}, {"role": "developer", "content": "3."}]);
        let c_in = proj(
            OpenAiChatCompletionsAdaptor,
            json!({"model": "qwen3.5", "messages": sm}),
        );
        let p_in = proj(
            OpenAiResponsesAdaptor,
            json!({"model": "qwen3.5", "input": sm}),
        );
        for inp in [c_in, p_in] {
            for req_tool in [false, true] {
                let ms = text_chat_messages(&inp, Some("Inst."), req_tool).unwrap();
                let p = ren(true, &ms);
                assert_eq!(p.matches("<|im_start|>system").count(), 1);
                assert!(p.contains("Inst.\n\n1.\n\n2.\n\n3.<|im_end|>\n<|im_start|>user\nQ"));
                assert_eq!(p.contains("Use one of the provided tools"), req_tool);
            }
        }

        let a = AnthropicMessagesAdaptor;
        let raw = RawRequest::from_slice(include_bytes!(
            "../../../adaptors/tests/fixtures/agents/claude-code-messages.json"
        ))
        .unwrap();
        let can = a
            .to_execution_request(&a.parse(raw).unwrap())
            .unwrap()
            .canonical;
        let ms = tcm(&can.input).unwrap();
        let raw_ts = chat_tools(&can).unwrap();
        let ts: Vec<_> = raw_ts.into_iter().map(crate::chat::template_tool).collect();
        for xml in [false, true] {
            let p = crate::tests::template(xml).render(&ms, &ts).unwrap();
            assert!(p.starts_with("<|im_start|>system") && !p.contains("DeferredToolPlaceholder"));
            assert_eq!(p.matches("<|im_start|>system").count(), 1);
        }
    }
}
