use super::*;
use crate::seller::{Decoder, Dialect, Quirk, Seller, refuse_silent_failures};
use crate::{Usage, WireBody, WireEventData};

const CLAUDE_CODE: &str = include_str!("../../tests/fixtures/agents/claude-code-messages.json");
const C: Dialect = Dialect::OpenaiChat;
const R: Dialect = Dialect::OpenaiResponses;
const M: Dialect = Dialect::AnthropicMessages;
type Req = ParsedAnthropicMessageRequest;

fn j(s: &str) -> JsonValue {
    serde_json::from_str(s).unwrap()
}
fn parse(v: JsonValue) -> AdaptorResult<Req> {
    AnthropicMessagesAdaptor.parse(RawRequest::from_value(v).unwrap())
}
fn can(v: JsonValue) -> AdaptorResult<CanonicalExecution> {
    let r = AnthropicMessagesAdaptor.to_execution_request(&parse(v)?)?;
    Ok(r.canonical)
}
fn sample() -> Req {
    let s = json!({"model": "claude-3-5-sonnet", "system": [{"type": "text", "text": "Be brief"}], "messages": [{"role": "user", "content": [{"type": "text", "text": "Hi"}]}], "max_tokens": 32, "stream": true, "thinking": {"type": "enabled", "budget_tokens": 1024}, "metadata": {"user_id": "u-1"}, "temperature": 0.4});
    parse(s).unwrap()
}
fn jbody(r: crate::WireResponse) -> JsonValue {
    let WireBody::Json(b) = r.body else { panic!() };
    b
}
fn ren(req: &Req, st: &mut AnthropicMessagesStreamState, ev: OutputEvent) -> Vec<JsonValue> {
    let fs = AnthropicMessagesAdaptor
        .render_stream_event(req, st, ev)
        .unwrap();
    let mut out = Vec::new();
    for f in fs {
        let WireEventData::Json(d) = f.data else {
            panic!()
        };
        assert_eq!(f.name.as_deref(), d["type"].as_str());
        out.push(d);
    }
    out
}
fn ren_j(req: &Req, res: ExecutionResult) -> JsonValue {
    let ctx = RenderContext::new("msg-test", "msg-test", 0);
    let r = AnthropicMessagesAdaptor
        .render_response(req, res, ctx)
        .unwrap();
    jbody(r)
}
fn dec_l(ls: &[String]) -> AdaptorResult<Vec<OutputEvent>> {
    let mut dec = Decoder::for_dialect(M);
    let wire: String = ls.iter().map(|l| format!("data: {l}\n\n")).collect();
    let mut out = dec.push(wire.as_bytes())?;
    out.extend(dec.finish()?);
    dec.failure().map_or(Ok(out), Err)
}
fn dec_s(mut ls: Vec<String>, r: &str) -> AdaptorResult<Vec<OutputEvent>> {
    let p = r#"{"type":"message_delta","delta":{"stop_reason":"#;
    let md = format!(r#"{p}"{r}"}},"usage":{{"output_tokens":1}}}}"#);
    ls.extend([md, r#"{"type":"message_stop"}"#.into()]);
    dec_l(&ls)
}
fn init(req: &Req) -> AnthropicMessagesStreamState {
    AnthropicMessagesAdaptor.initial_state(req, RenderContext::new("m", "m", 0))
}
fn sell(dialect: Dialect) -> Seller {
    let quirks = Default::default();
    Seller { dialect, quirks }
}
fn ev_j(v: JsonValue) -> OutputEvent {
    serde_json::from_value(v).unwrap()
}

#[test]
fn parse_render_controls_claude_code_and_tool_search() {
    let a = AnthropicMessagesAdaptor;
    let body = json!({"model": "m", "max_tokens": 64, "stream": true, "temperature": 0.4, "top_p": 0.8, "stop_sequences": ["END"], "thinking": {"type": "enabled", "budget_tokens": 1024}, "metadata": {"user_id": "u-1"}, "tools": [{"name": "bash", "description": "Run", "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}], "tool_choice": {"type": "any"}, "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}, {"type": "text", "text": " there"}]}, {"role": "assistant", "content": [{"type": "text", "text": "Run"}, {"type": "tool_use", "id": "t1", "name": "bash", "input": {"command": "df"}}]}, {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "40%"}]}, {"type": "tool_result", "tool_use_id": "t2"}, {"type": "text", "text": "go"}]}]});
    let req = parse(body).unwrap();
    let c = a.to_execution_request(&req).unwrap().canonical;
    assert!(req.max_tokens == 64 && req.stream == Some(true));
    assert_eq!(req.raw.value()["metadata"]["user_id"], "u-1");
    assert!(c.tools[0].name == "bash" && c.tool_choice == ToolChoice::Required);
    assert!(c.reasoning.is_some() && c.sampling.temperature == Some(0.4));
    assert_eq!(c.sampling.top_p, Some(0.8));
    let Input::Items(its) = &c.input else {
        panic!()
    };
    let ok1 = matches!(&its[1], InputItem::Message(m) if m.tool_calls[0].id == "t1");
    let ok3 = matches!(&its[3], InputItem::ToolResult { call_id, output, .. } if call_id == "t2" && output.is_empty());
    assert!(its.len() == 5 && ok1 && ok3);

    let rj = json!({"output": [{"Text": {"text": "Why", "channel": "Reasoning"}}, {"Text": {"text": "OK", "channel": "Output"}}, {"ToolCall": {"id": "t2", "name": "bash", "namespace": null, "incomplete": false, "arguments": {"command": "ls"}}}], "usage": {"input_tokens": 3, "output_tokens": 2, "total_tokens": 5, "cached_input_tokens": null}, "stop_reason": "ToolCall", "stop_sequence": null, "provenance": {"commitment": "aa".repeat(32), "provider": "secp256k1:02", "transcript": "c2lnbmVk", "transcript_digest": null}, "error": null});
    let res: ExecutionResult = serde_json::from_value(rj).unwrap();
    let mut u = res.usage.unwrap();
    let b = ren_j(&req, res);
    let exp = json!([{"type": "thinking", "thinking": "Why"}, {"type": "text", "text": "OK"}, {"type": "tool_use", "id": "t2", "name": "bash", "input": {"command": "ls"}}]);
    assert!(b["type"] == "message" && b["content"] == exp && b["usage"]["input_tokens"] == 3);
    assert_eq!(b["hellas"]["transcript"], "c2lnbmVk");
    assert!(b["usage"].get("cache_read_input_tokens").is_none());

    let mut st = init(&req);
    let m0 = ren(&req, &mut st, OutputEvent::Usage(Usage::default()));
    assert_eq!(m0[0]["type"], "message_start");
    let td = ev_j(json!({"TextDelta": {"index": 0, "delta": "hi", "channel": "Output"}}));
    let t = ren(&req, &mut st, td);
    assert!(t[0]["content_block"]["type"] == "text" && t[1]["delta"]["text"] == "hi");
    u.cached_input_tokens = Some(0);
    let (stop_reason, usage) = (StopReason::MaxOutputTokens, Some(u));
    let f = ren(&req, &mut st, OutputEvent::Finished { stop_reason, usage });
    assert!(f[0]["type"] == "content_block_stop" && f[2]["type"] == "message_stop");
    assert_eq!(f[1]["usage"]["cache_read_input_tokens"], 0);
    assert!(f[1]["usage"].get("cache_creation_input_tokens").is_none());
    let mut st = init(&req);
    let (message, code) = ("bad".into(), a.error_code(422));
    let ef = ren(&req, &mut st, OutputEvent::Error { message, code });
    assert_eq!(ef.last().unwrap()["error"]["type"], "invalid_request_error");
    let eb = jbody(render_error(422, "bad".into()));
    assert_eq!(eb["error"]["type"], "invalid_request_error");
    assert_eq!(a.error_code(500).as_deref(), Some("api_error"));

    let bad_c = "[{\"type\":\"text\",\"text\":\"x\"},{\"type\":\"tool_result\",\"tool_use_id\":\"a\",\"content\":\"ok\"}]\n[{\"type\":\"tool_result\",\"tool_use_id\":\"a\",\"content\":[{\"type\":\"image\",\"text\":\"no\"}]}]\n[{\"type\":\"tool_use\",\"id\":\"a\",\"name\":\"f\",\"input\":{}}]";
    for bc in bad_c.lines() {
        let q = json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": j(bc)}]});
        assert!(parse(q).is_err());
    }
    let opt = |k: &str, v: &str| {
        let mut m =
            json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}]});
        m[k] = j(v);
        can(m)
    };
    let bad_opts = "temperature|1.1\ntop_p|-0.1\nstop_sequences|[5]\ntop_k|4\noutput_config|{\"format\":{\"type\":\"json_schema\"}}\noutput_config|{\"effort\":3}\noutput_config|{\"effort\":\"maximal\"}\ncontext_management|{\"edits\":[{\"type\":\"clear_tool_uses_20250919\"}]}\nthinking|{\"type\":\"sometimes\"}";
    for (k, v) in bad_opts.lines().map(|l| l.split_once('|').unwrap()) {
        assert!(opt(k, v).is_err(), "{k}={v}");
    }
    let ok_opts = "thinking|{\"type\":\"disabled\"}\ncontext_management|{\"edits\":[{\"type\":\"clear_thinking_20251015\",\"keep\":\"all\"}]}\nthinking|{\"type\":\"adaptive\",\"display\":\"updates\"}";
    for (k, v) in ok_opts.lines().map(|l| l.split_once('|').unwrap()) {
        assert!(opt(k, v).unwrap().reasoning.is_none());
    }
    assert!(
        opt("thinking", r#"{"type":"enabled","budget_tokens":1024}"#)
            .unwrap()
            .reasoning
            .is_some()
    );

    let cc = j(CLAUDE_CODE);
    let c_cc = can(cc.clone()).unwrap();
    let ts = cc["tools"].as_array().unwrap();
    let off = ts.iter().filter(|t| t["defer_loading"].is_null()).count();
    assert_eq!(c_cc.sampling.max_output_tokens, Some(128_000));
    let effort = c_cc.reasoning.as_ref().unwrap().effort;
    assert_eq!(effort, Some(crate::ReasoningEffort::Medium));
    assert_eq!(c_cc.tools.len(), off);
    let Input::Items(its) = &c_cc.input else {
        panic!()
    };
    let mut roles = Vec::new();
    for i in its {
        if let InputItem::Message(m) = i {
            roles.push(&*m.role);
        }
    }
    assert_eq!(roles, ["system", "user", "system"]);

    let plain = sell(M);
    let mut hoist = sell(M);
    hoist.quirks.insert(Quirk::HoistSystem);
    assert!(!plain.requires_rewrite(&c_cc) && hoist.requires_rewrite(&c_cc));
    let hb = hoist.clone().encode(&c_cc, Some(M)).unwrap().body;
    let kb = plain.encode(&c_cc, Some(M)).unwrap().body;
    assert!(hb["messages"].as_array().unwrap().len() == 1 && kb["messages"][1]["role"] == "system");
    let hs = hb["system"].as_array().unwrap();
    let ct1 = &cc["messages"][1]["content"][0]["text"];
    assert_eq!(hs.last().unwrap()["text"], *ct1);

    let mk_err = |cv: Option<&str>, err: bool, sys: bool| {
        let mut r = json!({"type": "tool_result", "tool_use_id": "a", "is_error": err});
        if let Some(s) = cv {
            r["content"] = j(s);
        }
        let mut ms = vec![json!({"role": "user", "content": "w"})];
        ms.extend(sys.then_some(json!({"role": "system", "content": "ctx"})));
        ms.push(json!({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "W", "input": {}}]}));
        ms.push(json!({"role": "user", "content": [r]}));
        can(json!({"model": "m", "max_tokens": 8, "messages": ms})).unwrap()
    };
    let e0 = mk_err(Some("\"\""), false, false).input;
    assert_ne!(e0, mk_err(Some("\"\""), true, false).input);
    let he_in = mk_err(Some("\"\""), true, true);
    let he = hoist.encode(&he_in, Some(M)).unwrap().body;
    let last_m = he["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(last_m["content"][0]["is_error"], true);
    for cv in [None, Some("\"\""), Some("[]"), Some("\"EACCES\"")] {
        let told = cv == Some("\"EACCES\"");
        let ce = mk_err(cv, true, false);
        assert_eq!(refuse_silent_failures(&ce).is_ok(), told);
        for d in [C, R, M] {
            assert_eq!(sell(d).encode(&ce, Some(M)).is_ok(), told || d == M);
        }
    }

    let mut ts = json!({"model": "m", "max_tokens": 8, "system": [], "tools": [{"name": "ToolSearch", "input_schema": {"type": "object"}}, {"name": "read", "description": "Read", "input_schema": {"type": "object"}, "defer_loading": true}, {"name": "unused", "input_schema": {"type": "object"}, "defer_loading": true}], "messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "s", "content": [{"type": "text", "text": "Found: "}, {"type": "tool_reference", "tool_name": "read"}, {"type": "tool_reference", "tool_name": "read"}]}]}]});
    let chk_ts = |v: JsonValue, names: &[&str], exp: &str, err: Option<bool>| {
        let c = can(v).unwrap();
        let got: Vec<_> = c.tools.iter().map(|t| &*t.name).collect();
        let Input::Items(its) = &c.input else {
            panic!()
        };
        let InputItem::ToolResult {
            output, is_error, ..
        } = &its[0]
        else {
            panic!()
        };
        let mut txt = String::new();
        for p in output {
            if let ContentPart::Text { text, .. } = p {
                txt.push_str(text);
            }
        }
        assert!(got == names && txt == exp && *is_error == err);
    };
    let (n1, n2) = (&["ToolSearch", "read"][..], &["ToolSearch"][..]);
    chk_ts(ts.clone(), n1, "Found: Loaded tool: read\n", None);
    let mut fail = ts.clone();
    fail["messages"][0]["content"][0]["is_error"] = json!(true);
    fail["messages"][0]["content"][0]["content"] =
        json!([{"type": "tool_reference", "tool_name": "read"}]);
    chk_ts(fail, n2, "Failed to load tool: read\n", Some(true));
    for bad in [json!("missing"), json!(null), json!(3)] {
        ts["messages"][0]["content"][0]["content"][1]["tool_name"] = bad;
        assert!(parse(ts.clone()).is_err());
    }
}

#[test]
fn interleaved_calls_large_batch_and_waiting_checks() {
    let a = AnthropicMessagesAdaptor;
    let req = sample();
    let st_ev = |i| {
        let v =
            json!({"ToolCallStart": {"index": i, "id": format!("id{i}"), "name": format!("f{i}")}});
        ev_j(v)
    };
    let pc_ev = |i, d: &str| ev_j(json!({"ToolCallArgumentsDelta": {"index": i, "delta": d}}));
    let en_ev = |i, a| {
        let v = json!({"ToolCallEnd": {"index": i, "arguments": a, "namespace": null, "incomplete": false}});
        ev_j(v)
    };
    let parse_ev = |s: &str| {
        let mut out = Vec::new();
        for t in s.split_whitespace() {
            let (k, r) = t.split_at(1);
            let idx = |x: &str| x.parse::<usize>().unwrap();
            let ev = match k {
                "s" => st_ev(idx(r)),
                "e" => en_ev(idx(r), json!({})),
                "t" => ev_j(json!({"TextDelta": {"index": 0, "delta": r, "channel": "Output"}})),
                "f" => ev_j(json!({"Finished": {"stop_reason": "ToolCall", "usage": null}})),
                _ => {
                    let (i, d) = r.split_once(':').unwrap_or((r, "{}"));
                    pc_ev(idx(i), d)
                }
            };
            out.push(ev);
        }
        out
    };

    let mut st = init(&req);
    let seq = parse_ev("s0 s1 p1:{\"b\": tnote p0:{\"a\": s2 p1:2} p0:1} p2:{} e2 e1 e0 f");
    let (mut blks, mut open) = (Vec::<(String, String)>::new(), None);
    for ev in seq.into_iter().flat_map(|x| ren(&req, &mut st, x)) {
        match ev["type"].as_str().unwrap() {
            "content_block_start" => {
                assert!(open.is_none() && ev["index"] == blks.len());
                open = Some(ev["index"].clone());
                let name = ev["content_block"]["name"].as_str().unwrap_or("text");
                blks.push((name.into(), String::new()));
            }
            "content_block_delta" => {
                assert_eq!(open.as_ref(), Some(&ev["index"]));
                let d = &ev["delta"];
                let s = d["partial_json"].as_str().or(d["text"].as_str());
                blks.last_mut().unwrap().1.push_str(s.unwrap());
            }
            "content_block_stop" => assert_eq!(open.take().as_ref(), Some(&ev["index"])),
            _ => assert_eq!(open, None),
        }
    }
    let got: Vec<_> = blks.iter().map(|(n, t)| format!("{n}={t}")).collect();
    assert_eq!(got.join(";"), r#"f0={"a":1};f1={"b":2};text=note;f2={}"#);

    let mut content = Vec::new();
    for (n, t) in &blks {
        let blk = if n == "text" {
            json!({"type": "text", "text": t})
        } else {
            json!({"type": "tool_use", "id": n.replace('f', "id"), "name": n, "input": j(t)})
        };
        content.push(blk);
    }
    let res_b = json!([{"type": "tool_result", "tool_use_id": "id0", "content": "ok"}, {"type": "tool_result", "tool_use_id": "id1", "content": "ok"}, {"type": "tool_result", "tool_use_id": "id2", "content": "ok"}]);
    let enc = |d, c: &[JsonValue]| {
        let ms = json!([{"role": "user", "content": "g"}, {"role": "assistant", "content": c}, {"role": "user", "content": res_b}]);
        let q = can(json!({"model": "m", "max_tokens": 8, "messages": ms})).unwrap();
        JsonValue::Object(sell(d).encode(&q, Some(M)).unwrap().body)
    };
    assert_eq!(enc(M, &content)["messages"][1]["content"], json!(content));
    let r_in = enc(R, &content);
    let mut ord = Vec::new();
    for i in &r_in["input"].as_array().unwrap()[1..5] {
        let s = i["name"].as_str().or(i["content"][0]["text"].as_str());
        ord.push(s.unwrap());
    }
    assert_eq!(ord, ["f0", "f1", "note", "f2"]);
    let mut th = content;
    th.insert(
        3,
        json!({"type": "thinking", "thinking": "mid", "signature": "s"}),
    );
    th.insert(0, json!({"type": "text", "text": "first"}));
    th.push(json!({"type": "thinking", "thinking": "last", "signature": "s"}));
    assert_eq!(enc(M, &th)["messages"][1]["content"], json!(th));
    let ct = enc(C, &th);
    let exp_ct = json!([{"type": "text", "text": "first"}, {"type": "text", "text": "note"}]);
    assert_eq!(ct["messages"][1]["reasoning_content"], "midlast");
    assert_eq!(ct["messages"][1]["content"], exp_ct);

    const N: usize = 20_000;
    let mut batch: Vec<_> = (0..N).map(st_ev).collect();
    for i in (0..N).rev() {
        let arg = json!({"i": i});
        batch.extend([pc_ev(i, &arg.to_string()), en_ev(i, arg)]);
    }
    let (stop_reason, usage) = (StopReason::ToolCall, None);
    batch.push(OutputEvent::Finished { stop_reason, usage });
    let (mut st, mut next) = (init(&req), 0);
    for out in batch.iter().flat_map(|ev| ren(&req, &mut st, ev.clone())) {
        if out["type"] == "content_block_delta" {
            assert_eq!(out["delta"]["partial_json"], json!({"i": next}).to_string());
            next += 1;
        }
    }
    assert_eq!(next, N);
    let strm = futures_util::stream::iter(batch.into_iter().map(|ev| Ok(ev.into())));
    let res = futures_executor::block_on(crate::BackendStream::new(strm, None).collect()).unwrap();
    assert_eq!(res.output.len(), N);

    for s in "s0 p1;s0 e1;s0 s0;s0 s1 s1;s0 e0 p0;s0 s1 e1 p1 e0".split(';') {
        let mut st = init(&req);
        let mut ok = true;
        for ev in parse_ev(s) {
            ok = ok && a.render_stream_event(&req, &mut st, ev).is_ok();
        }
        assert!(!ok, "{s}");
    }
}

#[test]
fn decoder_protocol_calls_and_citations() {
    let ts = |i| {
        format!(
            r#"{{"type":"content_block_start","index":{i},"content_block":{{"type":"text","text":""}}}}"#
        )
    };
    let td = |i, d: &str| format!(r#"{{"type":"content_block_delta","index":{i},"delta":{d}}}"#);
    let tx = |i| format!(r#"{{"type":"content_block_stop","index":{i}}}"#);
    let tu = |i, p| {
        format!(
            r#"{{"type":"content_block_start","index":{i},"content_block":{{"type":"tool_use","id":"a","name":"f","input":{p}}}}}"#
        )
    };
    let md = |r| {
        format!(
            r#"{{"type":"message_delta","delta":{{"stop_reason":"{r}"}},"usage":{{"output_tokens":1}}}}"#
        )
    };
    let tok = |t: &str| match t {
        "u0" => tu(0, "{}"),
        "dn" => r#"{"type":"content_block_delta","delta":{"type":"text_delta","text":"x"}}"#.into(),
        "sp" => td(0, r#"{"type":"sparkle_delta","s":1}"#),
        "pj" => td(0, r#"{"type":"input_json_delta","partial_json":"{}"}"#),
        "md" => md("end_turn"),
        "mm" => md("max_tokens"),
        "ms" => r#"{"type":"message_stop"}"#.into(),
        "pg" => r#"{"type":"ping"}"#.into(),
        "uk" => r#"{"type":"a_new_event","index":9}"#.into(),
        _ => {
            let (k, n) = t.split_at(1);
            let i: usize = n.parse().unwrap();
            match k {
                "s" => ts(i),
                "x" => tx(i),
                _ => td(i, r#"{"type":"text_delta","text":"x"}"#),
            }
        }
    };
    let seq = |s: &str| s.split_whitespace().map(tok).collect::<Vec<_>>();

    let max = u64::MAX;
    let u0 = r#"{"cache_read_input_tokens":2}"#.into();
    let u1 = format!(r#"{{"input_tokens":{max},"cache_creation_input_tokens":1}}"#);
    let u2 = format!(r#"{{"input_tokens":{max},"output_tokens":1}}"#);
    let md_p = r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":"#;
    for u in [u0, u1, u2] {
        assert!(dec_l(&[format!("{md_p}{u}}}"), tok("ms")]).is_err());
    }
    assert!(dec_l(&seq("s0 x0 md ms pg")).is_ok());
    for s in "s0 x0 md;s0 md ms;s0 x0 ms;s0 x0 md ms s1;md s0 x0 ms;md mm ms".split(';') {
        assert!(dec_l(&seq(s)).is_err(), "{s}");
    }
    let ok3 = dec_s(seq("pg s0 sp uk d0 x0 s2 d2 x2"), "end_turn").unwrap();
    assert!(ok3.len() == 3 && dec_l(&seq("md md ms")).unwrap().len() == 1);

    let req = sample();
    let mut st = init(&req);
    let sd = r#"{"type":"message_delta","delta":{"stop_reason":"stop_sequence","stop_sequence":"END"},"usage":{"output_tokens":1}}"#;
    let evs = dec_l(&[sd.into(), tok("ms")]).unwrap();
    let mut fr = Vec::new();
    for e in evs {
        fr.extend(ren(&req, &mut st, e));
    }
    let mdf = fr.iter().find(|f| f["type"] == "message_delta").unwrap();
    assert_eq!(mdf["delta"], j(sd)["delta"]);

    let bs =
        "d0;s0 d1 x0;s0 x0 d0;s0 dn x0;sp;x0;s0 x1 x0;s0 x0 s0 x0;s0 s1 x0 x1;u0 d0 x0;s0 pj x0";
    for s in bs.split(';') {
        assert!(dec_s(seq(s), "end_turn").is_err(), "{s}");
    }

    let call = |i, inp, ds: &[&str]| {
        let mut v = vec![tu(i, inp)];
        for d in ds {
            let p = format!(
                r#"{{"type":"input_json_delta","partial_json":{}}}"#,
                json!(d)
            );
            v.push(td(i, &p));
        }
        v.push(tx(i));
        v
    };
    let ended = |ls: Vec<String>, reason: &str| {
        let (mut pcs, mut ends) = (String::new(), Vec::new());
        for ev in dec_s(ls, reason).ok()? {
            match ev {
                OutputEvent::ToolCallArgumentsDelta(d) => pcs.push_str(&d.delta),
                OutputEvent::ToolCallEnd(e) => ends.push((e.arguments, !e.incomplete)),
                _ => {}
            }
        }
        Some((ends, pcs))
    };
    let ok = |v: &str, p: &str| Some((vec![(j(v), true)], p.to_owned()));
    let x1 = r#"{"x":1}"#;
    assert_eq!(ended(call(0, "{}", &[]), "tool_use"), ok("{}", "{}"));
    let c_sp = ended(call(0, "{}", &["{\"x\"", ":1}"]), "tool_use");
    assert_eq!(c_sp, ok(x1, x1));
    assert_eq!(ended(call(0, x1, &[]), "tool_use"), ok(x1, x1));
    let sp = ended(call(0, x1, &["{ \"x\"", ": 1 }"]), "tool_use");
    assert_eq!(sp, ok(x1, "{ \"x\": 1 }"));
    for row in "{\"x\":1}|{\"x\":2};{}|{\"x\":;{}|[1];\"t\"|;null|".split(';') {
        let (inp, d) = row.split_once('|').unwrap();
        let ds: Vec<_> = (!d.is_empty()).then_some(d).into_iter().collect();
        assert_eq!(ended(call(0, inp, &ds), "tool_use"), None);
    }
    let bad_pj = r#"{"type":"input_json_delta","partial_json":{"x":1}}"#;
    let bp_v = vec![tu(0, "{}"), td(0, bad_pj), tx(0)];
    assert_eq!(ended(bp_v, "tool_use"), None);
    for reason in ["max_tokens", "model_context_window_exceeded", "refusal"] {
        for ds in [&[][..], &["{\"x\":"], &["3"]] {
            assert!(!ended(call(0, "{}", ds), reason).unwrap().0[0].1);
        }
        let ok1 = ended(call(0, "{}", &[x1]), reason).unwrap().0;
        assert_eq!(ok1, [(j(x1), true)]);
        let two = [call(0, "{}", &[]), call(1, "{}", &[])].concat();
        let (ends, pcs) = ended(two, reason).unwrap();
        assert!(ends[0] == (json!({}), true) && !ends[1].1 && pcs == "{}");
    }
    let brk = [call(0, "{}", &["{\"x\":"]), call(1, "{}", &[])].concat();
    assert_eq!(ended(brk, "max_tokens"), None);

    let c_blk = |i, title, text| {
        let s = json!({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": "", "citations": []}}).to_string();
        let cd = json!({"type": "citations_delta", "citation": {"type": "char_location", "document_index": 0, "document_title": title, "cited_text": "x", "start_char_index": 0, "end_char_index": 1}}).to_string();
        let t = json!({"type": "text_delta", "text": text}).to_string();
        vec![s, td(i, &cd), td(i, &t), tx(i)]
    };
    let ls = [c_blk(0, "A", "one"), c_blk(1, "B", "two")].concat();
    let dec = dec_s(ls, "end_turn").unwrap();
    let mut st = init(&req);
    let mut cited = Vec::new();
    for ev in dec.iter().flat_map(|e| ren(&req, &mut st, e.clone())) {
        if ev["delta"]["type"] == "citations_delta" {
            let t = ev["delta"]["citation"]["document_title"].as_str().unwrap();
            cited.push((ev["index"].as_u64().unwrap(), t.to_owned()));
        }
    }
    assert_eq!(cited, [(0, "A".to_owned()), (1, "B".into())]);
    let strm = futures_util::stream::iter(dec.into_iter().map(|e| Ok(e.into())));
    let res = futures_executor::block_on(crate::BackendStream::new(strm, None).collect()).unwrap();
    let mc = ren_j(&req, res.clone())["content"].clone();
    assert_eq!(mc[0]["citations"][0]["document_title"], "A");
    assert_eq!(mc[1]["citations"][0]["document_title"], "B");
    let ra = crate::openai::responses::OpenAiResponsesAdaptor;
    let raw = RawRequest::from_value(json!({"model": "m", "input": "hi"})).unwrap();
    let rreq = ra.parse(raw).unwrap();
    let ctx = RenderContext::new("m", "m", 0);
    let rb = jbody(ra.render_response(&rreq, res, ctx).unwrap());
    let c1 = &rb["output"][1]["content"][0];
    assert!(c1["text"] == "two" && c1["annotations"] == json!([]));
}
