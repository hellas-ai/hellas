use crate::ChatMessage;
use anyhow::Context;
use hellas_adaptors::{ContentPart, Input, InputItem, Message, ToolChoice};
use std::collections::HashMap;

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
                    InputItem::ToolResult {
                        call_id, output, ..
                    } => {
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
    use hellas_adaptors::anthropic::AnthropicMessagesAdaptor;
    use hellas_adaptors::openai::{chat_completions::*, responses::*};
    use hellas_adaptors::{HistoricalToolCall, RawRequest, WireAdaptor};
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
            is_error: None,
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
