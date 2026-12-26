use super::*;
use crate::{
    RawRequest, WireAdaptor, anthropic::AnthropicMessagesAdaptor,
    openai::chat_completions::OpenAiChatCompletionsAdaptor,
    openai::responses::OpenAiResponsesAdaptor,
};
use Dialect::{AnthropicMessages, OpenaiChat, OpenaiResponses};
use serde_json::json;

fn canonical(client: Dialect, request: JsonValue) -> AdaptorResult<CanonicalExecution> {
    fn read<A: WireAdaptor>(adaptor: A, request: JsonValue) -> AdaptorResult<CanonicalExecution> {
        let parsed = adaptor.parse(RawRequest::from_value(request)?)?;
        Ok(adaptor.to_execution_request(&parsed)?.canonical)
    }
    match client {
        OpenaiChat => read(OpenAiChatCompletionsAdaptor, request),
        OpenaiResponses => read(OpenAiResponsesAdaptor, request),
        AnthropicMessages => read(AnthropicMessagesAdaptor, request),
    }
}

fn encode(
    client: Dialect,
    seller: Dialect,
    quirks: &[Quirk],
    request: JsonValue,
) -> AdaptorResult<JsonValue> {
    let seller = Seller {
        dialect: seller,
        quirks: quirks.iter().copied().collect(),
    };
    let encoded = seller.encode(&canonical(client, request)?, Some(client))?;
    Ok(JsonValue::Object(encoded.body))
}

fn translate(client: Dialect, seller: Dialect, request: JsonValue) -> AdaptorResult<JsonValue> {
    encode(client, seller, &[], request)
}

fn refusal(result: AdaptorResult<JsonValue>) -> String {
    match result {
        Err(error) => error.to_string(),
        Ok(body) => panic!("encoded {body}"),
    }
}

/// One content part, from a user message to a user message.
fn part(client: Dialect, seller: Dialect, part: JsonValue) -> AdaptorResult<JsonValue> {
    let message = json!({"role": "user", "content": [part]});
    let request = match client {
        OpenaiChat => json!({"model": "m", "messages": [message]}),
        _ => json!({"model": "m", "input": [message]}),
    };
    let body = translate(client, seller, request)?;
    let field = if seller == OpenaiResponses {
        "input"
    } else {
        "messages"
    };
    Ok(body[field][0]["content"][0].clone())
}

#[test]
fn files_and_images_keep_their_fields_between_the_openai_protocols() {
    let data = "data:application/pdf;base64,JVBERi0=";
    for (chat, responses) in [
        (
            json!({"type": "file", "file": {"filename": "a.pdf", "file_data": data}}),
            json!({"type": "input_file", "filename": "a.pdf", "file_data": data}),
        ),
        (
            json!({"type": "file", "file": {"file_id": "file-1"}}),
            json!({"type": "input_file", "file_id": "file-1"}),
        ),
        (
            json!({"type": "image_url", "image_url": {"url": "https://a/b.png", "detail": "low"}}),
            json!({"type": "input_image", "image_url": "https://a/b.png", "detail": "low"}),
        ),
        (
            json!({"type": "image_url", "image_url": {"url": "https://a/b.png"}}),
            json!({"type": "input_image", "image_url": "https://a/b.png"}),
        ),
    ] {
        assert_eq!(
            part(OpenaiChat, OpenaiResponses, chat.clone()).unwrap(),
            responses
        );
        assert_eq!(part(OpenaiResponses, OpenaiChat, responses).unwrap(), chat);
    }
    let by_url = json!({"type": "input_file", "file_url": "https://a/b.pdf"});
    let kept = part(OpenaiResponses, OpenaiResponses, by_url.clone()).unwrap();
    assert_eq!(kept, by_url);
    let by_id = json!({"type": "input_image", "file_id": "file-1"});
    let kept = part(OpenaiResponses, OpenaiResponses, by_id.clone()).unwrap();
    assert_eq!(kept, by_id);

    let low = json!({"type": "input_image", "image_url": "https://a/b.png", "detail": "low"});
    for (seller, unsupported) in [
        (OpenaiChat, by_url.clone()),
        (OpenaiChat, by_id),
        (AnthropicMessages, by_url),
        (AnthropicMessages, low),
    ] {
        refusal(part(OpenaiResponses, seller, unsupported));
    }
}

#[test]
fn a_strict_schema_is_kept_or_refused() {
    let function = json!({"name": "f", "parameters": {"type": "object"}, "strict": true});
    let chat = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}],
                      "tools": [{"type": "function", "function": function}]});
    let mut flat = function;
    flat["type"] = json!("function");
    let responses = json!({"model": "m", "input": "hi", "tools": [flat]});
    let body = translate(OpenaiResponses, OpenaiChat, responses.clone()).unwrap();
    assert_eq!(body["tools"], chat["tools"]);
    for (client, request) in [(OpenaiChat, &chat), (OpenaiResponses, &responses)] {
        let error = refusal(translate(client, AnthropicMessages, request.clone()));
        assert!(error.contains("strict"), "{error}");
        // Saying no is not asking for anything.
        let lenient = request
            .to_string()
            .replace("\"strict\":true", "\"strict\":false");
        let lenient = serde_json::from_str(&lenient).unwrap();
        translate(client, AnthropicMessages, lenient).unwrap();
    }
}

#[test]
fn a_tool_choice_names_one_tool_or_is_refused() {
    let read = json!({"type": "function", "name": "read"});
    let within = |namespace: &str| json!({"type": "namespace", "name": namespace, "tools": [read]});
    let chosen = |tools: JsonValue, choice: JsonValue| {
        let request = json!({"model": "m", "input": "hi", "tools": tools, "tool_choice": choice});
        encode(
            OpenaiResponses,
            OpenaiResponses,
            &[Quirk::NoNamespaces],
            request,
        )
        .map(|body| body["tool_choice"]["name"].as_str().unwrap().to_owned())
    };
    let qualified = json!({"type": "function", "name": "read", "namespace": "b"});
    for (tools, choice, name) in [
        (json!([read, within("a")]), &read, "read"),
        (json!([within("a")]), &read, "a__read"),
        (json!([within("a"), within("b")]), &qualified, "b__read"),
        (json!([read, within("b")]), &qualified, "b__read"),
    ] {
        assert_eq!(chosen(tools, choice.clone()).unwrap(), name);
    }
    chosen(json!([within("a"), within("b")]), read.clone()).unwrap_err();
    chosen(json!([read, within("a")]), qualified.clone()).unwrap_err();

    // A Responses seller gets the namespace back, and a choice of anything
    // but a function stays the vendor's own.
    let mut request = json!({"model": "m", "input": "hi", "tools": [within("b")],
                             "tool_choice": qualified});
    let body = translate(OpenaiResponses, OpenaiResponses, request.clone()).unwrap();
    assert_eq!(body["tool_choice"], qualified);
    let custom = json!({"type": "custom", "name": "read"});
    request["tool_choice"] = custom.clone();
    let body = translate(OpenaiResponses, OpenaiResponses, request.clone()).unwrap();
    assert_eq!(body["tool_choice"], custom);
    refusal(translate(OpenaiResponses, OpenaiChat, request));
}

#[test]
fn chat_history_is_translated_whole_or_refused() {
    let request = |turn: JsonValue| {
        json!({"model": "m", "max_tokens": 8, "messages": [
            {"role": "user", "content": "hi"}, turn, {"role": "user", "content": "go on"}]})
    };
    for seller in [OpenaiResponses, AnthropicMessages] {
        for (field, value) in [
            ("audio", json!({"id": "audio_1"})),
            ("function_call", json!({"name": "f", "arguments": "{}"})),
            ("name", json!("helper")),
        ] {
            let mut turn = json!({"role": "assistant", "content": "hello"});
            turn[field] = JsonValue::Null;
            translate(OpenaiChat, seller, request(turn.clone())).unwrap();
            turn[field] = value;
            refusal(translate(OpenaiChat, seller, request(turn)));
        }
    }
    let declined = json!({"role": "assistant", "content": null, "refusal": "I decline"});
    let body = translate(OpenaiChat, OpenaiResponses, request(declined.clone())).unwrap();
    let refused = json!({"type": "refusal", "refusal": "I decline"});
    assert_eq!(body["input"][1]["content"], json!([refused]));
    let body = translate(OpenaiChat, AnthropicMessages, request(declined)).unwrap();
    assert_eq!(body["messages"][1]["content"][0]["text"], "I decline");
    // A Responses client can send its own refusal output back to any seller.
    let replay = json!({"model": "m", "max_output_tokens": 8, "input": [
        {"role": "user", "content": "hi"},
        {"type": "message", "role": "assistant", "content": [refused]},
        {"role": "user", "content": "go on"}]});
    for seller in [OpenaiChat, OpenaiResponses, AnthropicMessages] {
        let body = translate(OpenaiResponses, seller, replay.clone()).unwrap();
        assert!(json!(body).to_string().contains("I decline"), "{body}");
    }
    // Notes beside a call join its turn, with the one name they may have.
    let noted = |names: &[&str]| {
        let mut input = vec![
            json!({"role": "user", "content": "hi"}),
            json!({"type": "function_call", "call_id": "c", "name": "f", "arguments": "{}"}),
        ];
        input.extend(
            names
                .iter()
                .map(|name| json!({"role": "assistant", "name": name, "content": "note"})),
        );
        input.push(json!({"type": "function_call_output", "call_id": "c", "output": "done"}));
        translate(
            OpenaiResponses,
            OpenaiChat,
            json!({"model": "m", "input": input}),
        )
    };
    let body = noted(&["helper", "helper"]).unwrap();
    assert_eq!(body["messages"][1]["name"], "helper");
    assert_eq!(body["messages"][1]["tool_calls"][0]["id"], "c");
    assert_eq!(body["messages"][2]["role"], "tool");
    refusal(noted(&["helper", "other"]));
}

#[test]
fn includes_reach_a_responses_seller_and_no_other() {
    let known = [
        "reasoning.encrypted_content",
        "message.output_text.logprobs",
    ];
    let other = "web_search_call.action.sources";
    let request = |include: &[&str]| json!({"model": "m", "input": "hi", "include": include});
    let all = [known[0], known[1], other];
    let body = translate(OpenaiResponses, OpenaiResponses, request(&all)).unwrap();
    assert_eq!(body["include"], json!(all));
    for seller in [OpenaiChat, AnthropicMessages] {
        let error = refusal(translate(OpenaiResponses, seller, request(&[other])));
        assert!(error.contains(other), "{error}");
        translate(OpenaiResponses, seller, request(&known[..1])).unwrap();
    }
    canonical(
        OpenaiResponses,
        json!({"model": "m", "input": "hi", "include": [1]}),
    )
    .unwrap_err();
}
