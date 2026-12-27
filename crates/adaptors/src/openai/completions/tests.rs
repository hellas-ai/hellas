use super::*;
use crate::{WireBody, WireEventData};
use serde_json::json;

fn j(s: &str) -> JsonValue {
    serde_json::from_str(s).unwrap()
}

#[test]
fn parse_project_render_stream_and_controls() {
    let a = OpenAiCompletionsAdaptor;
    let s = json!({"model": "m", "prompt": "Hi", "max_tokens": 16, "stream": true, "temperature": 0.5, "top_p": 0.75, "stop": ["END"]});
    let req = a.parse(RawRequest::from_value(s).unwrap()).unwrap();
    assert!(req.model == "m" && req.prompt == "Hi" && req.max_tokens == Some(16));
    let c = a.to_execution_request(&req).unwrap().canonical;
    assert!(c.input == Input::Text("Hi".into()) && c.sampling.max_output_tokens == Some(16));
    assert!(c.sampling.temperature == Some(0.5) && c.sampling.top_p == Some(0.75));
    assert_eq!(c.sampling.stop, ["END"]);

    let commit = "aa".repeat(32);
    let rj = json!({"output": [{"Text": {"text": "!", "channel": "Output"}}], "usage": {"input_tokens": 1, "output_tokens": 2, "total_tokens": 3, "cached_input_tokens": 0}, "stop_reason": "EndOfText", "stop_sequence": null, "provenance": {"commitment": commit, "provider": "secp256k1:02", "transcript": "c2lnbmVk", "transcript_digest": null}, "error": null});
    let res: ExecutionResult = serde_json::from_value(rj).unwrap();
    let u = res.usage;
    let ctx = RenderContext::new("cmpl-test", "cmpl-test", 123);
    let WireBody::Json(b) = a.render_response(&req, res, ctx.clone()).unwrap().body else {
        panic!()
    };
    assert!(b["object"] == "text_completion" && b["choices"][0]["text"] == "!");
    assert_eq!(b["usage"]["prompt_tokens_details"]["cached_tokens"], 0);
    assert_eq!(b["hellas"]["commitment"], commit);

    let mut st = a.initial_state(&req, ctx);
    let mut send = |ev| a.render_stream_event(&req, &mut st, ev).unwrap();
    let pv: OutputEvent =
        serde_json::from_value(json!({"Provenance": {"call_commitment": commit}})).unwrap();
    send(pv.clone());
    for (channel, n) in [
        (TextChannel::Reasoning, 0),
        (TextChannel::Refusal, 0),
        (TextChannel::Output, 1),
    ] {
        let (index, delta) = (0, "!".into());
        let fs = send(OutputEvent::TextDelta {
            index,
            delta,
            channel,
        });
        assert_eq!(fs.len(), n);
        if let Some(WireEventData::Json(v)) = fs.first().map(|f| &f.data) {
            assert_eq!(v["hellas"]["commitment"], commit);
        }
    }
    send(pv);
    let (stop_reason, usage) = (StopReason::EndOfText, u);
    let s_fin = send(OutputEvent::Finished { stop_reason, usage });
    assert_eq!(s_fin[1].data, WireEventData::Text("[DONE]".into()));

    let table = "n|1|2 n|null|false best_of|1|3 best_of|null|\"\" presence_penalty|0|0.5 presence_penalty|null|false frequency_penalty|0.0|-1 echo|false|true echo|null|1 echo|null|0 seed|null|0 seed|null|7 logprobs|null|false logprobs|null|0 suffix|\"\"|\"end\" suffix|null|{} logit_bias|{}|{\"50256\":-100} logit_bias|null|\"\"";
    for row in table.split_whitespace() {
        let ps: Vec<_> = row.split('|').collect();
        let go = |v| {
            let mut m = json!({"model": "m", "prompt": "hi"});
            m[ps[0]] = j(v);
            a.parse(RawRequest::from_value(m).unwrap())
        };
        go(ps[1]).unwrap();
        assert!(
            go(ps[2])
                .unwrap_err()
                .to_string()
                .contains(&format!("`{}`", ps[0]))
        );
    }
}
