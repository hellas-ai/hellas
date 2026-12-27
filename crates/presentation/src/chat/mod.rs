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
    use hellas_adaptors::anthropic::AnthropicMessagesAdaptor;
    use hellas_adaptors::openai::chat_completions::OpenAiChatCompletionsAdaptor;
    use hellas_adaptors::{RawRequest, WireAdaptor};
    use serde_json::{Value, json};

    fn j(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }
    fn request() -> CanonicalExecution {
        let a = OpenAiChatCompletionsAdaptor;
        let s = json!({"model": "qwen3", "messages": [{"role": "user", "content": "Inspect"}], "tools": [{"type": "function", "function": {"name": "bash", "description": "Run", "parameters": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}}]});
        let q = a.parse(RawRequest::from_value(s).unwrap()).unwrap();
        a.to_execution_request(&q).unwrap().canonical
    }
    fn pres(xml: bool) -> TextPresentation {
        let tok = r#"{"version":"1.0","truncation":null,"padding":null,"added_tokens":[],"normalizer":null,"pre_tokenizer":null,"post_processor":null,"decoder":null,"model":{"type":"WordLevel","vocab":{"<unk>":0},"unk_token":"<unk>"}}"#;
        let archs = [
            ModelArchitecture::Qwen3Dense,
            ModelArchitecture::Qwen35Dense,
        ];
        let (tokenizer, chat_template) =
            (crate::tests::tokenizer(tok), crate::tests::template(xml));
        TextPresentation {
            tokenizer,
            chat_template,
            architecture: archs[usize::from(xml)],
        }
    }
    fn q3() -> ChatTurn {
        pres(false).prepare(&request()).unwrap().turn
    }
    fn args_of(evs: &[OutputEvent]) -> Value {
        for e in evs {
            if let OutputEvent::ToolCallEnd(c) = e {
                return c.arguments.clone();
            }
        }
        panic!()
    }
    fn feed_ch(turn: &mut ChatTurn, text: &str) -> Vec<OutputEvent> {
        let mut evs = Vec::new();
        for c in text.chars() {
            evs.extend(turn.feed(&c.to_string()).unwrap());
        }
        evs.extend(turn.finish(StopReason::EndOfText).unwrap());
        evs
    }
    fn render_hist(xml: bool, args: &Value) -> String {
        let req = request();
        let raw_ts = input::chat_tools(&req).unwrap();
        let ts: Vec<_> = raw_ts.into_iter().map(template_tool).collect();
        let tc = json!([{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": args.to_string()}}]);
        let u = json!({"role": "user", "content": "Inspect"});
        let a = json!({"role": "assistant", "content": null, "tool_calls": tc});
        let r = json!({"role": "tool", "tool_call_id": "c1", "content": "/home: 74%"});
        let inp = Input::Items([u, a, r].map(hellas_adaptors::InputItem::Raw).into());
        let ms = input::text_chat_messages(&inp, None, false).unwrap();
        crate::tests::template(xml).render(&ms, &ts).unwrap()
    }

    #[test]
    fn fragmented_turns_xml_schemas_controls_and_errors() {
        let mut t = q3();
        let raw = "Checking 😊<tool_call>\n{\"name\":\"bash\",\"arguments\":{\"command\":\"df -h\"}}\n</tool_call>";
        let evs = feed_ch(&mut t, raw);
        let mut txt = String::new();
        for e in &evs {
            if let OutputEvent::TextDelta { delta, .. } = e {
                txt.push_str(delta);
            }
        }
        let args = args_of(&evs);
        assert!(t.called() && txt == "Checking 😊" && args == json!({"command": "df -h"}));
        let is_b = |e: &OutputEvent| matches!(e, OutputEvent::ToolCallStart(c) if c.name == "bash");
        assert!(evs.iter().any(is_b));
        let r = render_hist(false, &args);
        assert!(r.contains("<tool_call>\n{\"name\": \"bash\", \"arguments\": {\"command\": \"df -h\"}}\n</tool_call>"));
        assert!(r.contains("<tool_response>\n/home: 74%\n</tool_response>"));

        let xml = pres(true);
        let run = |schema: &Value, call: &str| {
            let mut req = request();
            req.tools[0].parameters = schema.clone();
            let mut t = xml.prepare(&req).unwrap().turn;
            let mut evs = t.feed(call).unwrap();
            evs.extend(t.finish(StopReason::EndOfText).unwrap());
            args_of(&evs)
        };
        let p_hd = "<tool_call>\n<function=bash>\n<parameter=command>\n";
        let p_tl = "\n</parameter>\n</function>\n</tool_call>";
        for cmd in "df -h|true|123|echo café|    pass\n|x |\t".split('|') {
            let mut t = xml.prepare(&request()).unwrap().turn;
            let out = format!("{p_hd}{cmd}{p_tl}");
            let args = args_of(&feed_ch(&mut t, &out));
            assert!(args == json!({"command": cmd}) && render_hist(true, &args).contains(&out));
        }

        let sch = json!({"type": "object", "properties": {"content": {"type": "string"}, "count": {"type": "integer"}, "mode": {"enum": ["w", "a"]}}, "required": ["content", "count"]});
        let cpl = json!({"type": "object", "properties": {"count": {"type": "integer"}}, "required": ["a", "b", "count"], "oneOf": [{"properties": {"a": {"const": "x"}, "b": {"const": "y"}}}, {"properties": {"a": {"const": "\"x\""}, "b": {"const": "\"y\""}}}]});
        let rt = |params: &Value, written: Value| {
            let (mut u, mut a) = (crate::ChatMessage::default(), crate::ChatMessage::default());
            (u.role, u.content, a.role) = ("user".into(), "W".into(), "assistant".into());
            a.tool_calls = vec![json!({"name": "bash", "arguments": written})];
            let r = xml.chat_template.render(&[u, a], &[]).unwrap();
            let s = r.rfind("<tool_call>").unwrap();
            let e = r.rfind("</tool_call>").unwrap() + 12;
            assert_eq!(run(params, &r[s..e]), written);
        };
        rt(&cpl, json!({"a": "x", "b": "y", "count": 2}));
        rt(&cpl, json!({"a": "\"x\"", "b": "\"y\"", "count": 2}));
        for txt in "    \"hello\"\n|  \"hello\"|\"\"| 7 |null\n".split('|') {
            rt(&sch, json!({"content": txt, "count": 2}));
        }
        let ex = "<tool_call><function=bash><parameter=content>x</parameter><parameter=count>2</parameter><parameter=mode>\"w\"</parameter></function></tool_call>";
        let exp = json!({"content": "x", "count": 2, "mode": "w"});
        assert_eq!(run(&sch, ex), exp);

        let ss_l = r##"{"type":["string"]}|{"allOf":[{"type":"string"}]}|{"$ref":"#/$defs/text"}"##;
        let c_hd = "<tool_call><function=bash><parameter=command>";
        let c_tl = "</parameter><parameter=count>2</parameter></function></tool_call>";
        for ss in ss_l.split('|') {
            let s = json!({"type": "object", "$defs": {"text": {"type": "string"}}, "properties": {"command": j(ss), "count": {"type": "integer"}}, "required": ["command", "count"], "additionalProperties": false});
            for txt in "123|true|null|    echo hi\n".split('|') {
                let c = format!("{c_hd}{txt}{c_tl}");
                assert_eq!(run(&s, &c), json!({"command": txt, "count": 2}));
            }
        }
        let abc = "<tool_call><function=bash><parameter=a>1</parameter><parameter=b>2</parameter><parameter=c>3</parameter></function></tool_call>";
        for comb in ["oneOf", "anyOf"] {
            let p = json!({"a": {"type": "string"}, "b": {"$ref": "#/$defs/text"}, "c": {"type": "integer"}});
            let s = json!({"type": "object", "$defs": {"text": {"type": "string"}}, "properties": p, "required": ["a", "b", "c"], (comb): [{"properties": p}]});
            assert_eq!(run(&s, abc), json!({"a": "1", "b": "2", "c": 3}));
        }
        let br = json!({"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": ["integer", "string"]}}, "required": ["a", "b"], "oneOf": [{"properties": {"a": {"const": "other"}, "b": {"type": "string"}}}, {"properties": {"a": {"const": "1"}, "b": {"type": "integer"}}}]});
        let ab = "<tool_call><function=bash><parameter=a>1</parameter><parameter=b>2</parameter></function></tool_call>";
        assert_eq!(run(&br, ab), json!({"a": "1", "b": 2}));

        let a = AnthropicMessagesAdaptor;
        let parse = |choice: &str| {
            let mut v = json!({"model": "m", "max_tokens": 32, "messages": [{"role": "user", "content": "hi"}], "tools": [{"name": "bash", "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}]});
            v["tool_choice"] = j(choice);
            a.parse(RawRequest::from_value(v).unwrap())
        };
        let can = |c| {
            let p = parse(c).unwrap();
            a.to_execution_request(&p).unwrap().canonical
        };
        let call =
            "<tool_call>\n{\"name\":\"bash\",\"arguments\":{\"command\":\"df\"}}\n</tool_call>";
        let c1 = can(r#"{"type":"any","disable_parallel_tool_use":true}"#);
        let mut one = pres(false).prepare(&c1).unwrap().turn;
        one.feed(call).unwrap();
        let e = one.feed(call).unwrap_err();
        assert!(e.to_string().contains("parallel_tool_calls"));
        let mut many = pres(false).prepare(&can(r#"{"type":"any"}"#)).unwrap().turn;
        many.feed(call).unwrap();
        let evs = many.feed(call).unwrap();
        let is_s = |e: &&OutputEvent| matches!(e, OutputEvent::ToolCallStart(_));
        assert_eq!(evs.iter().filter(is_s).count(), 1);
        assert!(parse(r#"{"type":"any","disable_parallel_tool_use":"yes"}"#).is_err());
        assert!(parse(r#"{"type":"none","disable_parallel_tool_use":true}"#).is_err());

        let t = r#"{"type":"text","text":"a"}"#;
        let u = |id| format!(r#"{{"type":"tool_use","id":"{id}","name":"f","input":{{}}}}"#);
        let (u1, u2) = (u(1), u(2));
        let ords = format!("[{t},{u1},{u2}]|1;[{t},{t}]|1;[{u1},{t}]|0;[{u1},{t},{u2}]|0");
        for row in ords.split(';') {
            let (arr, ok) = row.split_once('|').unwrap();
            let v = json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "g"}, {"role": "assistant", "content": j(arr)}, {"role": "user", "content": "o"}]});
            let p = a.parse(RawRequest::from_value(v).unwrap()).unwrap();
            let r = pres(false).prepare(&a.to_execution_request(&p).unwrap().canonical);
            assert_eq!(r.is_ok(), ok == "1");
            if let Err(e) = r {
                assert!(e.to_string().contains("text after tool_use"));
            }
        }

        let mut req = request();
        let ro = serde_json::from_value(json!({"effort": "high"})).unwrap();
        req.reasoning = Some(ro);
        assert!(pres(false).prepare(&req).is_err());
        (req.input, req.tools) = (Input::Text("hi".into()), vec![]);
        assert!(pres(false).prepare(&req).is_err());

        let good = r#"{"name":"bash","arguments":{"command":"df"}}"#;
        let bads = r#"{"name":"bash","arguments":{"command":1}}|{"name":"absent","arguments":{}}|{"arguments":{}}"#;
        for bad in bads.split('|') {
            let mut turn = q3();
            assert_eq!(turn.feed("é<tool_").unwrap(), [text_delta("é".into())]);
            let s = format!("call>[{good},{bad}]</tool_call>tail");
            assert!(turn.feed(&s).is_err() && turn.feed("more").unwrap().is_empty());
        }
        let mut turn = q3();
        let s = format!("<tool_call>{good}</tool_call>é<é");
        let evs = turn.feed(&s).unwrap();
        assert!(evs.len() == 4 && evs[3] == text_delta("é<é".into()));
        assert!(turn.feed("<tool_call>{}</tool_call>").is_err() && turn.called());

        let mut cut = q3();
        cut.feed("<tool_call>{\"name\"").unwrap();
        let err = cut.finish(StopReason::MaxOutputTokens).unwrap_err();
        assert!(format!("{err:#}").contains("output token limit"));
        let inc = "<tool_call>{\"name\":\"bash\",\"arguments\":{|<tool_call>{\"name\":\"bash\",\"arguments\":{\"command\":123}}</tool_call>|<tool_call>{\"name\":\"unavailable\",\"arguments\":{}}</tool_call>";
        for bad in inc.split('|') {
            let mut turn = q3();
            let r = turn.feed(bad);
            assert!(
                r.and_then(|_| turn.finish(StopReason::MaxOutputTokens))
                    .is_err()
            );
        }
    }
}
