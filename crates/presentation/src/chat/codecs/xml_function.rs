// Adapted from catgrad-llm ac0e432 (MIT).
//! XML-style function-call codec.
//!
//! Wire shape (between sentinels):
//!
//! ```text
//! <function=NAME>
//!   <parameter=KEY1>VALUE1</parameter>
//!   <parameter=KEY2>VALUE2</parameter>
//! </function>
//! ```
//!
//! Used by Qwen3.5 and Nemotron / Nemotron-H — vLLM's
//! `qwen3_xml_tool_parser.py` and `nemotron_h_tool_parser.py` are the
//! reference implementations. Both protocols emit at most one call per
//! sentinel block.
//!
//! Values use JSON scalars unless the offered schema accepts the parameter as
//! text. The complete arguments are schema-checked before a call is emitted.

use super::super::ToolDirectory;
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::sync::Arc;

use super::super::sentinel_engine::{DecodedCall, ParserError, PayloadCodec};

const FUNCTION_OPEN: &str = "<function=";
const FUNCTION_CLOSE: &str = "</function>";
const PARAMETER_OPEN: &str = "<parameter=";
const PARAMETER_CLOSE: &str = "</parameter>";

#[derive(Default)]
pub struct XmlFunctionCodec {
    tools: Option<Arc<ToolDirectory>>,
}

impl XmlFunctionCodec {
    pub fn new(tools: Arc<ToolDirectory>) -> Self {
        Self { tools: Some(tools) }
    }
}

impl PayloadCodec for XmlFunctionCodec {
    fn parse(&self, payload: &str) -> Result<Vec<DecodedCall>, ParserError> {
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return Err(ParserError::Malformed("empty tool-call payload".into()));
        }
        let (name, args) = parse_function_block_with_tools(trimmed, self.tools.as_deref())?;
        Ok(vec![DecodedCall { name, args }])
    }
}

fn parse_function_block_with_tools(
    payload: &str,
    tools: Option<&ToolDirectory>,
) -> Result<(String, JsonValue), ParserError> {
    let header = payload.strip_prefix(FUNCTION_OPEN).ok_or_else(|| {
        ParserError::Malformed("tool-call payload must start with <function=...>".into())
    })?;
    let (name, body) = header
        .split_once('>')
        .ok_or_else(|| ParserError::Malformed("unterminated <function=...> tag".into()))?;
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err(ParserError::MissingField("name"));
    }
    let body = body.strip_suffix(FUNCTION_CLOSE).ok_or_else(|| {
        ParserError::Malformed("tool-call payload must end with </function>".into())
    })?;
    let mut text_arguments = JsonMap::new();
    let mut rest = body.trim();
    while !rest.is_empty() {
        let block = rest
            .strip_prefix(PARAMETER_OPEN)
            .ok_or_else(|| ParserError::Malformed("unexpected content in function block".into()))?;
        let (key, value_text) = block
            .split_once('>')
            .ok_or_else(|| ParserError::Malformed("unterminated <parameter=...> tag".into()))?;
        let key = key.trim().to_string();
        if key.is_empty() || text_arguments.contains_key(&key) {
            return Err(ParserError::Malformed(
                "empty or duplicate tool-call parameter name".into(),
            ));
        }
        let (value, tail) = value_text.split_once(PARAMETER_CLOSE).ok_or_else(|| {
            ParserError::Malformed("missing </parameter> in tool-call payload".into())
        })?;
        text_arguments.insert(key, JsonValue::String(unframed(value).to_owned()));
        rest = tail.trim();
    }
    let mut arguments = JsonValue::Object(
        text_arguments
            .iter()
            .map(|(key, value)| {
                (
                    key.clone(),
                    parse_scalar(value.as_str().expect("parameter text")),
                )
            })
            .collect(),
    );
    if let Some(validator) = tools.and_then(|tools| tools.validator(&name)) {
        let text = JsonValue::Object(text_arguments.clone());
        if validator.is_valid(&text) {
            return Ok((name, text));
        }
        // Let the compiled schema decide whether a value is text, including
        // references, allOf and union types. Ignore errors in other parameters
        // while considering this one; validate the complete object in the engine.
        let mut valid = validator.is_valid(&arguments);
        for (key, text) in &text_arguments {
            // Once the full object satisfies the schema, keep that solution.
            // An optional substitution could otherwise select a different
            // oneOf branch whose constraints conflict with earlier fields.
            // Text read as other text is no such choice: where the schema
            // takes both, only the text as written is the model's own.
            if arguments[key] == *text || valid && !arguments[key].is_string() {
                continue;
            }
            let parsed = std::mem::replace(&mut arguments[key], text.clone());
            let pointer = format!("/{}", key.replace('~', "~0").replace('/', "~1"));
            let descendants = format!("{pointer}/");
            let now = validator.is_valid(&arguments);
            if !now
                && (valid
                    || validator
                        .iter_errors(&arguments)
                        .any(|error| rejects_parameter(&error, &pointer, &descendants)))
            {
                arguments[key] = parsed;
            } else {
                valid = now;
            }
        }
        // Values that the schema couples are text only together.
        let mut written = arguments.clone();
        for (key, text) in &text_arguments {
            if written[key].is_string() {
                written[key] = text.clone();
            }
        }
        if written != arguments && validator.is_valid(&written) {
            arguments = written;
        }
    }
    Ok((name, arguments))
}

// A root anyOf/oneOf failure may concern only another parameter. Inspect
// the validator's branch errors rather than treating that aggregate failure
// as rejection of every text value. The engine still validates the entire
// object, including relationships between fields, before emitting a call.
fn rejects_parameter(
    error: &jsonschema::ValidationError<'_>,
    pointer: &str,
    descendants: &str,
) -> bool {
    use jsonschema::error::ValidationErrorKind;
    match error.kind() {
        ValidationErrorKind::AnyOf { context } | ValidationErrorKind::OneOfNotValid { context } => {
            context.iter().all(|branch| {
                branch
                    .iter()
                    .any(|error| rejects_parameter(error, pointer, descendants))
            })
        }
        _ => {
            let path = error.instance_path().as_str();
            path.is_empty() || path == pointer || path.starts_with(descendants)
        }
    }
}

/// A parameter's own text. The chat templates write a value between one line
/// feed after the opening tag and one before the closing tag; only that pair
/// is framing. A value written inline that itself begins and ends with a line
/// feed looks the same, and loses the pair.
fn unframed(value: &str) -> &str {
    value
        .strip_prefix('\n')
        .and_then(|value| value.strip_suffix('\n'))
        .unwrap_or(value)
}

/// The JSON value `text` spells, or `text` itself, unaltered.
fn parse_scalar(text: &str) -> JsonValue {
    serde_json::from_str(text.trim()).unwrap_or_else(|_| JsonValue::String(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse_function_block(payload: &str) -> Result<(String, JsonValue), ParserError> {
        parse_function_block_with_tools(payload, None)
    }

    #[test]
    fn parse_scalar_promotes_json_values() {
        assert_eq!(parse_scalar("42"), json!(42));
        assert_eq!(parse_scalar("3.125"), json!(3.125));
        assert_eq!(parse_scalar("true"), json!(true));
        assert_eq!(parse_scalar("null"), json!(null));
        assert_eq!(parse_scalar("\"hi\""), json!("hi"));
        assert_eq!(parse_scalar("[1, 2, 3]"), json!([1, 2, 3]));
        assert_eq!(parse_scalar(r#"{"a": 1}"#), json!({"a": 1}));
    }

    #[test]
    fn parse_scalar_falls_back_to_string() {
        assert_eq!(parse_scalar("div"), json!("div"));
        // Space around a scalar is not part of it; around text, it is.
        assert_eq!(parse_scalar(" 42\n"), json!(42));
        assert_eq!(parse_scalar("  hello world  "), json!("  hello world  "));
        assert_eq!(parse_scalar("not json"), json!("not json"));
    }

    #[test]
    fn parse_function_block_extracts_name_and_args() {
        let (name, args) = parse_function_block(
            "<function=add><parameter=a>1</parameter><parameter=b>2</parameter></function>",
        )
        .unwrap();
        assert_eq!(name, "add");
        assert_eq!(args["a"], json!(1));
        assert_eq!(args["b"], json!(2));
    }

    #[test]
    fn parse_function_block_errors_on_missing_function_open() {
        assert!(parse_function_block("just text").is_err());
    }

    #[test]
    fn parse_function_block_errors_on_unclosed_function() {
        assert!(parse_function_block("<function=x><parameter=k>v</parameter>").is_err());
    }

    #[test]
    fn parse_function_block_errors_on_empty_name() {
        assert!(matches!(
            parse_function_block("<function=></function>"),
            Err(ParserError::MissingField("name"))
        ));
    }

    /// Decode through the codec, returning the single (name, args).
    fn decode_one(payload: &str) -> (String, JsonValue) {
        let mut calls = XmlFunctionCodec::default().parse(payload).unwrap();
        assert_eq!(calls.len(), 1, "expected one call");
        let c = calls.remove(0);
        (c.name, c.args)
    }

    fn decode_err(payload: &str) -> ParserError {
        XmlFunctionCodec::default().parse(payload).unwrap_err()
    }

    #[test]
    fn valid_call_with_multiple_parameters() {
        let (name, args) = decode_one(
            "<function=greet>\n<parameter=name>\"Alice\"</parameter>\n<parameter=times>3</parameter>\n</function>",
        );
        assert_eq!(name, "greet");
        assert_eq!(args["name"], json!("Alice"));
        assert_eq!(args["times"], json!(3));
    }

    #[test]
    fn parameter_value_falls_back_to_bare_string() {
        // Unquoted string value — should fall back to bare-string
        // rather than raise a JSON parse error.
        let (_, args) = decode_one("<function=op><parameter=mode>div</parameter></function>");
        assert_eq!(args["mode"], json!("div"));
    }

    #[test]
    fn only_one_paired_line_feed_frames_a_value() {
        for (written, value) in [
            ("", ""),
            ("\n", "\n"),
            ("\n\n", ""),
            ("\n\n\n", "\n"),
            ("\nx", "\nx"),
            ("x\n", "x\n"),
            ("\n  a\n\tb  \n", "  a\n\tb  "),
            ("\n\u{a0}é \n", "\u{a0}é "),
        ] {
            let (_, args) = decode_one(&format!(
                "<function=f><parameter=x>{written}</parameter></function>"
            ));
            assert_eq!(args["x"], json!(value), "{written:?}");
        }
    }

    #[test]
    fn duplicate_parameters_and_unconsumed_content_are_rejected() {
        for payload in [
            "<function=f><parameter=x>1</parameter><parameter=x>2</parameter></function>",
            "prefix<function=f></function>",
            "<function=f></function>suffix",
            "<function=f>garbage<parameter=x>1</parameter></function>",
            "<function=f><parameter=x>1</parameter>garbage</function>",
            "<function=f></function><function=g></function>",
        ] {
            assert!(
                XmlFunctionCodec::default().parse(payload).is_err(),
                "accepted {payload}"
            );
        }
    }

    #[test]
    fn empty_payload_rejected() {
        assert!(matches!(decode_err(""), ParserError::Malformed(_)));
        assert!(matches!(decode_err("   \n  "), ParserError::Malformed(_)));
    }

    #[test]
    fn no_parameters_yields_empty_args() {
        let (name, args) = decode_one("<function=do_thing></function>");
        assert_eq!(name, "do_thing");
        assert_eq!(args, json!({}));
    }

    #[test]
    fn malformed_parameter_tag_rejected() {
        // `<parameter=k` — no closing `>` of the parameter open tag.
        let err = decode_err("<function=f><parameter=k</function>");
        assert!(matches!(err, ParserError::Malformed(_)));
    }

    #[test]
    fn missing_function_open_rejected() {
        let err = decode_err("<parameter=k>v</parameter>");
        assert!(matches!(err, ParserError::Malformed(m) if m.contains("<function=")));
    }
}

#[test]
fn integrity_xml_preserves_spaces_and_newline() {
    let (_, args) = parse_function_block_with_tools(
        "<function=Write><parameter=content>    return 42\n</parameter></function>",
        None,
    )
    .unwrap();
    assert_eq!(args["content"], "    return 42\n");
}
