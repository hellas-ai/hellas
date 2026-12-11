use hellas_fetch::template::{FeeBearingTool, Fixed, TemplateError};
use hellas_rpc::protocol::invocation::responses::*;
use serde_json::{Value, json};

fn resource() -> ResponsesResource {
    ResponsesResource {
        model: "fixture".into(),
        max_output_tokens: 8,
        settings: ResponsesSettings::Unrestricted(Default::default()),
    }
}
fn body() -> Value {
    json!({"model":"fixture","input":"private prompt","max_output_tokens":8})
}
fn check(resource: &ResponsesResource, body: Value) -> Result<(), TemplateError> {
    resource
        .matches(&serde_json::to_vec(&body).unwrap())
        .map(|_| ())
}

#[test]
fn a_responses_event_limit_always_reserves_space_for_a_terminal() {
    for limit in 1..=32 {
        assert_eq!(max_output_cap(limit), limit - 1);
    }
    assert_eq!(max_output_cap(0), 0);
    assert_eq!(max_output_cap(32_768), 31_744);
}

#[test]
fn exact_model_and_explicit_integral_generation_bound_are_required() {
    let policy = resource();
    for model in [
        json!(null),
        json!(3),
        json!("other"),
        json!("Fixture"),
        json!("fixture "),
    ] {
        let mut request = body();
        request["model"] = model;
        assert_eq!(check(&policy, request), Err(TemplateError::Model));
    }
    let mut request = body();
    request.as_object_mut().unwrap().remove("model");
    assert_eq!(check(&policy, request), Err(TemplateError::Model));
    for cap in [
        json!(null),
        json!(0),
        json!(-1),
        json!(8.0),
        json!(9),
        json!("8"),
        json!(u64::MAX),
    ] {
        let mut request = body();
        request["max_output_tokens"] = cap;
        assert_eq!(check(&policy, request), Err(TemplateError::GenerationCap));
    }
    let mut request = body();
    request.as_object_mut().unwrap().remove("max_output_tokens");
    assert_eq!(check(&policy, request), Err(TemplateError::GenerationCap));
    for cap in [1, 8] {
        let mut request = body();
        request["max_output_tokens"] = cap.into();
        assert_eq!(
            policy.matches(&serde_json::to_vec(&request).unwrap()),
            Ok(cap as u64)
        );
        assert_eq!(check(&policy, request), Ok(()));
    }
}

#[test]
fn each_settings_value_admits_what_it_allows() {
    let unrestricted = resource();
    let plain = ResponsesResource {
        settings: ResponsesSettings::Restricted(RestrictedSettings::default()),
        ..resource()
    };
    let chosen = ResponsesResource {
        settings: ResponsesSettings::Restricted(RestrictedSettings {
            temperature: true,
            top_p: true,
            tools: true,
            parallel_tool_calls: true,
            automatic_truncation: true,
            reasoning_efforts: [ReasoningEffort::Low].into(),
            reasoning_summaries: [ReasoningSummary::Concise].into(),
            output_formats: [ResponseFormat::Text, ResponseFormat::JsonSchema].into(),
        }),
        ..resource()
    };
    let ok = Ok(());
    let fixed = |field| Err(TemplateError::Fixed(field));
    let fee = |tool| Err(TemplateError::FeeBearingTool(tool));
    let no = Err(TemplateError::Settings);
    let low = json!({"effort":"low"});
    let function = json!({"type":"function","name":"f","parameters":{},"strict":true});
    let history = json!([
        {"type":"message","role":"user","content":"hi"},
        {"type":"function_call","call_id":"a","name":"f","arguments":"{}"},
        {"type":"function_call_output","call_id":"a","output":"result"},
    ]);
    // Fields added to the base request; expected for unrestricted, plain, chosen.
    for (fields, expected) in [
        (json!({}), [ok, ok, no]),
        (json!({"reasoning":low}), [ok, no, ok]),
        (
            json!({"reasoning":{"effort":"low","summary":"concise"}}),
            [ok, no, ok],
        ),
        (json!({"reasoning":{"effort":"high"}}), [ok, no, no]),
        (json!({"reasoning":{"summary":"concise"}}), [ok, no, no]),
        (json!({"reasoning":null}), [ok, ok, no]),
        (
            json!({"reasoning":low,"temperature":0.5,"top_p":0.9}),
            [ok, no, ok],
        ),
        (
            json!({"reasoning":low,"tools":[function],"tool_choice":"auto","parallel_tool_calls":true}),
            [ok, no, ok],
        ),
        (json!({"reasoning":low,"truncation":"auto"}), [ok, no, ok]),
        (
            json!({"reasoning":low,"text":{"format":{"type":"json_schema","name":"a","schema":{"type":"object"}}}}),
            [ok, no, ok],
        ),
        (
            json!({"reasoning":low,"text":{"format":{"type":"json_object"}}}),
            [ok, no, no],
        ),
        (json!({"reasoning":low,"input":history}), [ok, no, ok]),
        // What coding agents send; a restricted resource admits only its closed shapes.
        (
            json!({"reasoning":low,"include":["reasoning.encrypted_content"]}),
            [ok, no, no],
        ),
        (
            json!({"reasoning":low,"prompt_cache_key":"session"}),
            [ok, no, no],
        ),
        (
            json!({"reasoning":low,"tools":[{"type":"web_search"}]}),
            [fee(FeeBearingTool::WebSearch), no, no],
        ),
        (
            json!({"reasoning":low,"tools":[{"type":"web_search_preview"}]}),
            [fee(FeeBearingTool::WebSearch), no, no],
        ),
        (
            json!({"reasoning":low,"tools":[{"type":"shell","environment":{"type":"local"}}]}),
            [ok, no, no],
        ),
        (
            json!({"reasoning":low,"tools":[{"type":"shell"}]}),
            [fee(FeeBearingTool::HostedShell), no, no],
        ),
        (
            json!({"reasoning":low,"input":[{"type":"reasoning","summary":[],"encrypted_content":"x"}]}),
            [ok, no, no],
        ),
        (json!({"reasoning":low,"a_future_field":1}), [ok, no, no]),
        // Account-held state, work billed apart from tokens, price and tags: refused for every resource.
        (json!({"store":true}), [fixed(Fixed::Stored); 3]),
        (json!({"stream":false}), [fixed(Fixed::Unstreamed); 3]),
        (
            json!({"previous_response_id":"resp_1"}),
            [fixed(Fixed::StoredState); 3],
        ),
        (
            json!({"prompt":{"id":"pmpt_1"}}),
            [fixed(Fixed::StoredState); 3],
        ),
        (
            json!({"input":[{"type":"item_reference","id":"msg_1"}]}),
            [fixed(Fixed::StoredState); 3],
        ),
        (
            json!({"input":[{"type":"message","role":"user","content":[{"type":"input_file","file_id":"file-1"}]}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        (
            json!({"input":[{"type":"message","role":"user","content":[{"type":"input_image","file_id":"file-1"}]}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        (
            json!({"tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        (
            json!({"tools":[{"type":"code_interpreter","container":"cntr_1"}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        // Account references are refused wherever they are nested.
        (
            json!({"input":[{"type":"function_call_output","call_id":"a","output":[{"type":"input_file","file_id":"file-1"}]}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        (
            json!({"tools":[{"type":"image_generation","input_image_mask":{"file_id":"file-1"}}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        (
            json!({"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"x","extra":{"nested":[{"vector_store_ids":["vs_1"]}]}}]}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        // The caller's own schema may name a property `file_id`.
        (
            json!({"reasoning":low,"tools":[{"type":"function","name":"f","parameters":{"type":"object","properties":{"file_id":{"type":"string"}}},"strict":true}]}),
            [ok, no, ok],
        ),
        (
            json!({"tools":[{"type":"code_interpreter","container":{"type":"auto","file_ids":["file-1"]}}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        (
            json!({"tools":[{"type":"mcp","server_label":"drive","connector_id":"connector_googledrive"}]}),
            [fixed(Fixed::AccountState); 3],
        ),
        (json!({"metadata":{"k":"v"}}), [fixed(Fixed::AccountTag); 3]),
        (json!({"user":"u"}), [fixed(Fixed::AccountTag); 3]),
        (
            json!({"safety_identifier":"s"}),
            [fixed(Fixed::AccountTag); 3],
        ),
        // Still the recipient's to choose when unrestricted.
        // The adaptor sends the account's default tier whatever the request says.
        (
            json!({"reasoning":low,"service_tier":"priority"}),
            [ok, no, no],
        ),
        // Built-in tools that bill more than tokens, and any unrecognised one,
        // are refused unless the resource allows them; web search is not one.
        (
            json!({"reasoning":low,"tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}),
            [fee(FeeBearingTool::CodeInterpreter), no, no],
        ),
        (
            json!({"reasoning":low,"tools":[{"type":"image_generation"}]}),
            [fee(FeeBearingTool::ImageGeneration), no, no],
        ),
        (
            json!({"reasoning":low,"tools":[{"type":"a_future_tool"}]}),
            [fee(FeeBearingTool::Unrecognised), no, no],
        ),
        (
            json!({"reasoning":low,"tools":[{"type":"mcp","server_label":"own","server_url":"https://mcp.example"}]}),
            [ok, no, no],
        ),
        (json!({"model":"other"}), [Err(TemplateError::Model); 3]),
        (
            json!({"max_output_tokens":9}),
            [Err(TemplateError::GenerationCap); 3],
        ),
        (
            json!({"max_output_tokens":null}),
            [Err(TemplateError::GenerationCap); 3],
        ),
    ] {
        for (policy, expected) in [&unrestricted, &plain, &chosen].into_iter().zip(expected) {
            let mut request = body();
            for (key, value) in fields.as_object().unwrap() {
                request[key] = value.clone();
            }
            assert_eq!(
                check(policy, request),
                expected,
                "{fields} under {:?}",
                policy.settings
            );
        }
    }
    // The owner's opt-in admits them.
    let allowed = ResponsesResource {
        settings: ResponsesSettings::Unrestricted(UnrestrictedSettings {
            fee_bearing_tools: FeeBearingTools::Allowed,
        }),
        ..resource()
    };
    for tool in [
        json!({"type":"code_interpreter","container":{"type":"auto"}}),
        json!({"type":"image_generation"}),
        json!({"type":"a_future_tool"}),
        json!({"type":"web_search"}),
        json!({"type":"web_search_preview"}),
        json!({"type":"shell","environment":{"type":"container_auto"}}),
    ] {
        let mut request = body();
        request["tools"] = json!([tool]);
        assert_eq!(check(&allowed, request), Ok(()), "{tool}");
    }
    assert_eq!(
        TemplateError::FeeBearingTool(FeeBearingTool::ImageGeneration).to_string(),
        "request uses the image_generation tool, whose cost to the owner is not only tokens; this resource does not allow fee-bearing tools"
    );
}

#[test]
fn hosted_shell_cannot_reference_an_existing_container_even_with_fee_opt_in() {
    let allowed = ResponsesResource {
        settings: ResponsesSettings::Unrestricted(UnrestrictedSettings {
            fee_bearing_tools: FeeBearingTools::Allowed,
        }),
        ..resource()
    };
    let mut request = body();
    request["store"] = false.into();
    request["tools"] = json!([{
        "type": "shell",
        "environment": {"type":"container_reference","container_id":"cntr_fixture"}
    }]);
    assert_eq!(
        check(&allowed, request.clone()),
        Err(TemplateError::Fixed(Fixed::AccountState))
    );
    assert_eq!(
        check_fixed(request.as_object().unwrap(), Transport::AsSigned),
        Err(Fixed::AccountState)
    );
}

/// A Codex CLI turn (the structure of a captured request, text shortened):
/// admitted by an unrestricted resource once the recipient's gateway adds the
/// output cap, and a fee-bearing tool declared inside an `additional_tools`
/// input item or a namespace is refused like one in `tools`.
#[test]
fn a_codex_cli_turn_is_admitted_and_the_tools_it_declares_are_checked() {
    let fee = |tool| Err(TemplateError::FeeBearingTool(tool));
    let mut turn: Value = serde_json::from_str(include_str!(
        "../../adaptors/tests/fixtures/agents/codex-cli-responses.json"
    ))
    .unwrap();
    assert_eq!(
        check(&resource(), turn.clone()),
        Err(TemplateError::GenerationCap)
    );
    turn["max_output_tokens"] = 8.into();
    assert_eq!(check(&resource(), turn.clone()), Ok(()));
    let plain = ResponsesResource {
        settings: ResponsesSettings::Restricted(RestrictedSettings::default()),
        ..resource()
    };
    assert_eq!(check(&plain, turn.clone()), Err(TemplateError::Settings));
    let allowed = ResponsesResource {
        settings: ResponsesSettings::Unrestricted(UnrestrictedSettings {
            fee_bearing_tools: FeeBearingTools::Allowed,
        }),
        ..resource()
    };
    let smuggled: [(fn(&mut Value), _); 5] = [
        (
            |turn| {
                turn["input"][0]["tools"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type":"code_interpreter","container":{"type":"auto"}}))
            },
            FeeBearingTool::CodeInterpreter,
        ),
        (
            |turn| {
                turn["input"][0]["tools"][0]["tools"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type":"image_generation"}))
            },
            FeeBearingTool::ImageGeneration,
        ),
        (
            |turn| {
                turn["tools"] =
                    json!([{"type":"namespace","name":"n","tools":[{"type":"a_future_tool"}]}])
            },
            FeeBearingTool::Unrecognised,
        ),
        (
            |turn| {
                turn["input"][0]["tools"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type":"web_search_preview"}))
            },
            FeeBearingTool::WebSearch,
        ),
        (
            |turn| {
                turn["input"][0]["tools"][0]["tools"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type":"shell","environment":{"type":"container_auto"}}))
            },
            FeeBearingTool::HostedShell,
        ),
    ];
    for (smuggle, tool) in smuggled {
        let mut request = turn.clone();
        smuggle(&mut request);
        assert_eq!(check(&resource(), request.clone()), fee(tool));
        assert_eq!(check(&allowed, request), Ok(()));
    }
}

#[test]
fn invalid_configuration_and_duplicate_or_oversized_json_fail_closed() {
    let policy = resource();
    for model in ["", "spaces here", "line\nbreak", "\0", &"x".repeat(257)] {
        let mut invalid = policy.clone();
        invalid.model = model.into();
        assert_eq!(invalid.validate(), Err(TemplateError::Model));
    }
    let mut invalid = policy.clone();
    invalid.max_output_tokens = 0;
    assert_eq!(invalid.validate(), Err(TemplateError::GenerationCap));
    for settings in [
        RestrictedSettings {
            output_formats: Default::default(),
            ..Default::default()
        },
        RestrictedSettings {
            parallel_tool_calls: true,
            ..Default::default()
        },
    ] {
        let invalid = ResponsesResource {
            settings: ResponsesSettings::Restricted(settings),
            ..policy.clone()
        };
        assert_eq!(invalid.validate(), Err(TemplateError::Settings));
    }
    for settings in [
        json!(null),
        json!({}),
        json!("restricted"),
        json!({"restricted":{"reasoning_efforts":["invented"]}}),
        json!({"restricted":{"invented":true}}),
    ] {
        assert!(
            serde_json::from_value::<ResponsesResource>(
                json!({"model":"fixture","max_output_tokens":8,"settings":settings})
            )
            .is_err()
        );
    }
    assert_eq!(
        serde_json::from_value::<ResponsesResource>(
            json!({"model":"fixture","max_output_tokens":8,"settings":{"unrestricted":{}}})
        )
        .unwrap(),
        policy
    );
    for bytes in [
        br#"{"model":"fixture","model":"other","max_output_tokens":8}"#.as_slice(),
        br#"{"model":"fixture","max_output_tokens":8,"max_output_tokens":100}"#,
        br#"{"model":"fixture","max_output_tokens":8,"reasoning":{"effort":"low","effort":"high"}}"#,
        br#"{"model":"fixture","max_output_tokens":8,"input":{"x":1,"x":2}}"#,
        br#"{"model":"fixture","max_output_tokens":8,"store":false,"st\u006fre":true}"#,
        b"[]", b"{} {}",
    ] {
        assert_eq!(policy.matches(bytes), Err(TemplateError::Malformed));
    }
    // An escaped key is the key it spells.
    assert_eq!(
        policy
            .matches(br#"{"model":"fixture","max_output_tokens":8,"input":"x","st\u006fre":true}"#),
        Err(TemplateError::Fixed(Fixed::Stored))
    );
    let mut oversized = body();
    oversized["input"] = json!("x".repeat(hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES));
    assert_eq!(check(&policy, oversized), Err(TemplateError::Malformed));
}
