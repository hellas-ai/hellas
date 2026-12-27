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

    fn j(s: &str) -> JsonValue {
        serde_json::from_str(s).unwrap()
    }
    fn one(s: &str) -> (String, JsonValue) {
        let mut c = XmlFunctionCodec::default().parse(s).unwrap();
        assert_eq!(c.len(), 1);
        let call = c.remove(0);
        (call.name, call.args)
    }

    #[test]
    fn scalar_blocks_whitespace_and_errors() {
        let sc = "42|42;3.125|3.125;true|true;null|null;\"hi\"|\"hi\";[1,2]|[1,2];{\"a\":1}|{\"a\":1};div|\"div\"; 42\n|42;  hello  |\"  hello  \";not json|\"not json\"";
        for (raw, exp) in sc.split(';').map(|p| p.split_once('|').unwrap()) {
            assert_eq!(parse_scalar(raw), j(exp));
        }
        let ok = "<function=add><parameter=a>1</parameter><parameter=b>2</parameter></function>|add|{\"a\":1,\"b\":2};<function=g>\n<parameter=n>\"A\"</parameter>\n<parameter=k>3</parameter>\n</function>|g|{\"n\":\"A\",\"k\":3};<function=op><parameter=m>div</parameter></function>|op|{\"m\":\"div\"};<function=empty></function>|empty|{};<function=W><parameter=c>    return 42\n</parameter></function>|W|{\"c\":\"    return 42\\n\"}";
        for row in ok.split(';') {
            let ps: Vec<_> = row.split('|').collect();
            assert_eq!(one(ps[0]), (ps[1].into(), j(ps[2])));
        }
        let lfs = "|;\n|\n;\n\n|;\n\n\n|\n;\nx|\nx;x\n|x\n;\n  a\n\tb  \n|  a\n\tb  ;\n\u{a0}é \n|\u{a0}é ";
        for (raw, exp) in lfs.split(';').map(|p| p.split_once('|').unwrap()) {
            let xml = format!("<function=f><parameter=x>{raw}</parameter></function>");
            assert_eq!(one(&xml).1["x"], exp);
        }
        let e1 = parse_function_block_with_tools("<function=></function>", None);
        assert!(matches!(e1, Err(ParserError::MissingField("name"))));
        let e2 = XmlFunctionCodec::default().parse("<parameter=k>v</parameter>");
        assert!(matches!(e2, Err(ParserError::Malformed(m)) if m.contains("<function=")));
        let bads = "\n  \n \ntext\n<function=x><parameter=k>v</parameter>\n<function=f><parameter=k</function>\n<function=f><parameter=x>1</parameter><parameter=x>2</parameter></function>\np<function=f></function>\n<function=f></function>s\n<function=f>g<parameter=x>1</parameter></function>\n<function=f><parameter=x>1</parameter>g</function>\n<function=f></function><function=g></function>";
        for bad in bads.split('\n').chain(["  \n "]) {
            assert!(XmlFunctionCodec::default().parse(bad).is_err(), "{bad:?}");
        }
    }
}
