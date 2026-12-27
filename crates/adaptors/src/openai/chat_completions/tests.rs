use super::*;
use crate::{ResponseFormat, WireBody, WireEventData};

fn j(s: &str) -> JsonValue {
    serde_json::from_str(s).unwrap()
}
fn parse(v: JsonValue) -> AdaptorResult<ParsedChatCompletionRequest> {
    OpenAiChatCompletionsAdaptor.parse(RawRequest::from_value(v).unwrap())
}
fn jof(ev: &WireStreamEvent) -> &JsonValue {
    let WireEventData::Json(v) = &ev.data else {
        panic!()
    };
    v
}

#[test]
fn parse_project_render_stream_and_decoder() {
    use crate::seller::StreamDecoder;
    let a = OpenAiChatCompletionsAdaptor;
    let bad = "{\"role\":\"assistant\"}\n{\"role\":\"assistant\",\"tool_calls\":[]}\n{\"role\":\"assistant\",\"tool_calls\":null}\n{\"role\":\"user\"}\n{\"role\":\"user\",\"tool_calls\":[{\"function\":{\"name\":\"f\",\"arguments\":\"{}\"}}]}\n{\"role\":\"tool\",\"tool_call_id\":\"a\"}\n{\"role\":\"system\"}\n{\"role\":\"developer\"}";
    for m in bad.lines() {
        assert!(parse(json!({"model": "m", "messages": [j(m)]})).is_err());
    }
    assert!(parse(json!({"model": "m", "messages": [], "reasoning_effort": "maximal"})).is_err());

    let s = json!({"model": "gpt-4.1-mini", "messages": [{"role": "system", "content": "Be precise."}, {"role": "user", "content": [{"type": "text", "text": "Add"}]}], "tools": [{"type": "function", "function": {"name": "add", "description": "add", "parameters": {"type": "object"}}}], "tool_choice": {"type": "function", "function": {"name": "add"}}, "max_tokens": 32, "reasoning_effort": "minimal", "response_format": {"type": "json_object"}, "temperature": 0.3, "top_p": 0.8, "logprobs": true, "top_logprobs": 2, "parallel_tool_calls": true, "stop": ["END"], "stream": true, "stream_options": {"include_usage": true}, "metadata": {"trace": "abc"}, "seed": 7});
    let req = parse(s).unwrap();
    assert!(req.model == "gpt-4.1-mini" && req.messages.len() == 2 && req.tools.len() == 1);
    assert!(req.stream == Some(true) && req.include_usage && req.raw.value()["seed"] == 7);
    let c = a.to_execution_request(&req).unwrap().canonical;
    assert!(c.sampling.max_output_tokens == Some(32) && c.sampling.logprobs);
    assert!(matches!(c.tool_choice, crate::ToolChoice::Tool { .. }));
    assert!(matches!(
        c.response_format,
        Some(ResponseFormat::JsonObject)
    ));
    assert_eq!(
        c.reasoning.unwrap().effort,
        Some(crate::ReasoningEffort::Minimal)
    );

    let q2 = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_completion_tokens": 12});
    let c2 = a
        .to_execution_request(&parse(q2).unwrap())
        .unwrap()
        .canonical;
    assert_eq!(c2.sampling.max_output_tokens, Some(12));

    let tj = json!({"token": "ok", "logprob": -0.5, "bytes": null, "top_logprobs": []});
    let exp_lp = json!({"content": [tj]});
    let rj = json!({"output": [{"Text": {"text": "plan", "channel": "Reasoning"}}, {"Text": {"text": "ok", "channel": "Output"}}, {"Logprobs": [tj]}], "usage": {"input_tokens": 3, "output_tokens": 2, "total_tokens": 5, "cached_input_tokens": null}, "stop_reason": "EndOfText", "stop_sequence": null, "provenance": {"commitment": "aa".repeat(32), "provider": "secp256k1:02", "transcript": "c2lnbmVk", "transcript_digest": null}, "error": null});
    let res: ExecutionResult = serde_json::from_value(rj).unwrap();
    let u = res.usage;
    let ctx = RenderContext::new("chatcmpl-test", "msg-test", 123);
    let WireBody::Json(b) = a.render_response(&req, res, ctx.clone()).unwrap().body else {
        panic!()
    };
    let m = &b["choices"][0]["message"];
    assert!(b["object"] == "chat.completion" && m["content"] == "ok");
    assert!(m["reasoning_content"] == "plan" && b["choices"][0]["logprobs"] == exp_lp);
    assert!(b["usage"]["prompt_tokens"] == 3 && b["hellas"]["transcript"] == "c2lnbmVk");
    assert!(b["usage"].get("prompt_tokens_details").is_none());

    let mut st = a.initial_state(&req, ctx);
    assert_eq!(a.render_stream_start(&req, &mut st).unwrap().len(), 1);
    let mut sev = |v| {
        a.render_stream_event(&req, &mut st, serde_json::from_value(v).unwrap())
            .unwrap()
    };
    let s1 = sev(json!({"ToolCallStart": {"index": 0, "id": "c1", "name": "f"}}));
    let s2 = sev(json!({"ToolCallArgumentsDelta": {"index": 0, "delta": "{\"q\":\"t\"}"}}));
    let s3 = sev(
        json!({"ToolCallEnd": {"index": 0, "arguments": {"q": "t"}, "namespace": null, "incomplete": false}}),
    );
    let s4 = sev(json!({"Logprobs": [tj]}));
    let s5 = sev(json!({"Finished": {"stop_reason": "ToolCall", "usage": u}}));
    let tc0 = &jof(&s1[0])["choices"][0]["delta"]["tool_calls"][0];
    let a0 = &jof(&s2[0])["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"];
    assert!(tc0["id"] == "c1" && a0 == r#"{"q":"t"}"# && s3.is_empty());
    assert_eq!(jof(&s4[0])["choices"][0]["logprobs"], exp_lp);
    assert_eq!(jof(&s5[0])["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(jof(&s5[1])["usage"]["total_tokens"], 5);
    assert_eq!(s5[2].data, WireEventData::Text("[DONE]".into()));

    let fin = b"data: {\"choices\":[{\"finish_reason\":\"stop\"}]}\n\n";
    let usg = b"data: {\"choices\":[],\"usage\":{\"total_tokens\":2}}\n\n";
    let mut cut = seller::Decoder::default();
    cut.push(fin).unwrap();
    cut.push(usg).unwrap();
    assert!(cut.finish().is_err());

    let mut ok = seller::Decoder::default();
    for ch in [&fin[..], usg, b"data: [DO", b"NE]\n\n"] {
        ok.push(ch).unwrap();
    }
    let ended = ok.finish().unwrap();
    let ok_u = matches!(&ended[..], [OutputEvent::Finished { usage: Some(u), .. }] if u.total_tokens == Some(2));
    assert!(ok_u);

    let mut early = seller::Decoder::default();
    early.push(b"data: [DONE]\n\n").unwrap();
    assert!(early.push(fin).is_err());
    let m1 = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}},{\"index\":1,\"delta\":{\"content\":\"b\"}}]}\n\n";
    let m2 = "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"b\"}}]}\n\n";
    for bad in [m1, m2] {
        assert!(seller::Decoder::default().push(bad.as_bytes()).is_err());
    }
}
