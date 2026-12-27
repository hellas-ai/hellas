use super::*;
use crate::anthropic::AnthropicMessagesAdaptor;
use crate::openai::{chat_completions::*, responses::*};
use crate::{RawRequest, WireAdaptor};
use serde_json::json;

const C: Dialect = Dialect::OpenaiChat;
const R: Dialect = Dialect::OpenaiResponses;
const M: Dialect = Dialect::AnthropicMessages;

fn j(s: &str) -> JsonValue {
    serde_json::from_str(s).unwrap()
}
fn can(c: Dialect, req: JsonValue) -> AdaptorResult<CanonicalExecution> {
    fn r<A: WireAdaptor>(a: A, v: JsonValue) -> AdaptorResult<CanonicalExecution> {
        let p = a.parse(RawRequest::from_value(v)?)?;
        Ok(a.to_execution_request(&p)?.canonical)
    }
    match c {
        C => r(OpenAiChatCompletionsAdaptor, req),
        R => r(OpenAiResponsesAdaptor, req),
        M => r(AnthropicMessagesAdaptor, req),
    }
}
fn enc(c: Dialect, dialect: Dialect, qs: &[Quirk], req: JsonValue) -> AdaptorResult<JsonValue> {
    let quirks = qs.iter().copied().collect();
    let sel = Seller { dialect, quirks };
    Ok(JsonValue::Object(sel.encode(&can(c, req)?, Some(c))?.body))
}
fn tr(c: Dialect, s: Dialect, req: JsonValue) -> AdaptorResult<JsonValue> {
    enc(c, s, &[], req)
}
fn part(c: Dialect, s: Dialect, item: &str) -> AdaptorResult<JsonValue> {
    let ki = if c == C { "messages" } else { "input" };
    let ko = if s == R { "input" } else { "messages" };
    let q = json!({"model": "m", (ki): [{"role": "user", "content": [j(item)]}]});
    Ok(tr(c, s, q)?[ko][0]["content"][0].clone())
}

#[test]
fn seller_translation_files_tools_includes_and_history() {
    let table = "{\"type\":\"file\",\"file\":{\"filename\":\"a.pdf\",\"file_data\":\"data:application/pdf;base64,JVBERi0=\"}}|{\"type\":\"input_file\",\"filename\":\"a.pdf\",\"file_data\":\"data:application/pdf;base64,JVBERi0=\"}\n{\"type\":\"file\",\"file\":{\"file_id\":\"f1\"}}|{\"type\":\"input_file\",\"file_id\":\"f1\"}\n{\"type\":\"image_url\",\"image_url\":{\"url\":\"https://a/b.png\",\"detail\":\"low\"}}|{\"type\":\"input_image\",\"image_url\":\"https://a/b.png\",\"detail\":\"low\"}\n{\"type\":\"image_url\",\"image_url\":{\"url\":\"https://a/b.png\"}}|{\"type\":\"input_image\",\"image_url\":\"https://a/b.png\"}";
    for (chat, resp) in table.lines().map(|l| l.split_once('|').unwrap()) {
        assert!(part(C, R, chat).unwrap() == j(resp) && part(R, C, resp).unwrap() == j(chat));
    }
    let url = r#"{"type":"input_file","file_url":"https://a/b.pdf"}"#;
    let id = r#"{"type":"input_image","file_id":"f1"}"#;
    let low = r#"{"type":"input_image","image_url":"https://a/b.png","detail":"low"}"#;
    assert!(part(R, R, url).unwrap() == j(url) && part(R, R, id).unwrap() == j(id));
    for (s, it) in [(C, url), (C, id), (M, url), (M, low)] {
        assert!(part(R, s, it).is_err());
    }

    let cs = r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"},"strict":true}}]}"#;
    let rs = r#"{"model":"m","input":"hi","tools":[{"type":"function","name":"f","parameters":{"type":"object"},"strict":true}]}"#;
    assert_eq!(tr(R, C, j(rs)).unwrap()["tools"], j(cs)["tools"]);
    assert_eq!(tr(C, R, j(cs)).unwrap()["tools"][0]["strict"], true);
    for (c, s) in [(C, cs), (R, rs)] {
        assert!(tr(c, M, j(s)).unwrap_err().to_string().contains("strict"));
        tr(c, M, j(&s.replace("\"strict\":true", "\"strict\":false"))).unwrap();
    }

    let all: Vec<_> =
        "reasoning.encrypted_content|message.output_text.logprobs|web_search_call.action.sources"
            .split('|')
            .collect();
    let inc = |xs: &[&str]| json!({"model": "m", "input": "hi", "include": xs});
    assert_eq!(tr(R, R, inc(&all)).unwrap()["include"], json!(all));
    for s in [C, M] {
        assert!(
            tr(R, s, inc(&all[2..]))
                .unwrap_err()
                .to_string()
                .contains(all[2])
        );
        tr(R, s, inc(&all[..1])).unwrap();
    }
    assert!(can(R, json!({"model": "m", "input": "hi", "include": [1]})).is_err());

    let read = json!({"type": "function", "name": "read"});
    let ns = |n: &str| json!({"type": "namespace", "name": n, "tools": [read]});
    let qual = json!({"type": "function", "name": "read", "namespace": "b"});
    let pick = |tools: JsonValue, choice: &JsonValue| {
        let q = json!({"model": "m", "input": "hi", "tools": tools, "tool_choice": choice});
        let b = enc(R, R, &[Quirk::NoNamespaces], q)?;
        Ok::<String, AdaptorError>(b["tool_choice"]["name"].as_str().unwrap().into())
    };
    assert_eq!(pick(json!([read, ns("a")]), &read).unwrap(), "read");
    assert_eq!(pick(json!([ns("a")]), &read).unwrap(), "a__read");
    assert_eq!(pick(json!([ns("a"), ns("b")]), &qual).unwrap(), "b__read");
    assert_eq!(pick(json!([read, ns("b")]), &qual).unwrap(), "b__read");
    assert!(pick(json!([ns("a"), ns("b")]), &read).is_err());
    assert!(pick(json!([read, ns("a")]), &qual).is_err());

    let mut req = json!({"model": "m", "input": "hi", "tools": [ns("b")], "tool_choice": qual});
    assert_eq!(tr(R, R, req.clone()).unwrap()["tool_choice"], qual);
    let custom = json!({"type": "custom", "name": "read"});
    req["tool_choice"] = custom.clone();
    assert!(tr(R, R, req.clone()).unwrap()["tool_choice"] == custom && tr(R, C, req).is_err());

    let hist = |t: JsonValue| json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}, t, {"role": "user", "content": "go"}]});
    let fl = "audio|{\"id\":\"a1\"};function_call|{\"name\":\"f\",\"arguments\":\"{}\"};name|\"h\"";
    for s in [R, M] {
        for kv in fl.split(';') {
            let (k, v) = kv.split_once('|').unwrap();
            let mut t = json!({"role": "assistant", "content": "hi"});
            t[k] = JsonValue::Null;
            tr(C, s, hist(t.clone())).unwrap();
            t[k] = j(v);
            assert!(tr(C, s, hist(t)).is_err());
        }
    }
    let n2 = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "n": 2});
    assert!(tr(C, R, n2).is_err());

    let dec = json!({"role": "assistant", "content": null, "refusal": "No"});
    let b1 = tr(C, R, hist(dec.clone())).unwrap();
    let exp_r = json!([{"type": "refusal", "refusal": "No"}]);
    assert_eq!(b1["input"][1]["content"], exp_r);
    let b2 = tr(C, M, hist(dec)).unwrap();
    assert_eq!(b2["messages"][1]["content"][0]["text"], "No");
    let replay = json!({"model": "m", "max_output_tokens": 8, "input": [{"role": "user", "content": "hi"}, {"type": "message", "role": "assistant", "content": [{"type": "refusal", "refusal": "No"}]}, {"role": "user", "content": "go"}]});
    for s in [C, R, M] {
        assert!(tr(R, s, replay.clone()).unwrap().to_string().contains("No"));
    }

    let noted = |names: &[&str]| {
        let u = json!({"role": "user", "content": "hi"});
        let fc = json!({"type": "function_call", "call_id": "c", "name": "f", "arguments": "{}"});
        let mut inp = vec![u, fc];
        for n in names {
            inp.push(json!({"role": "assistant", "name": n, "content": "note"}));
        }
        inp.push(json!({"type": "function_call_output", "call_id": "c", "output": "done"}));
        tr(R, C, json!({"model": "m", "input": inp}))
    };
    let b = noted(&["helper", "helper"]).unwrap();
    let m = &b["messages"][1];
    assert!(m["name"] == "helper" && m["tool_calls"][0]["id"] == "c");
    assert!(b["messages"][2]["role"] == "tool" && noted(&["helper", "other"]).is_err());
}
