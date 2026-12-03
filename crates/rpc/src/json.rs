//! JSON decoding for signed requests and usage accounting.
use serde::Deserialize;
use serde_json::Value;

/// The deepest nesting a parsed body may use.
pub const MAX_JSON_DEPTH: usize = 64;

/// Heap one parsed value may take: its tree node, its map entry or vector
/// slot with growth room, and its key.
const PARSED_BYTES_PER_VALUE: usize = 128;

/// The values a body of `bytes` may hold: one per 32 bytes on average, with
/// room for small requests. Text-heavy requests hold far fewer.
pub const fn max_json_values(bytes: usize) -> usize {
    bytes / 32 + 4096
}

/// The most heap a body of `bytes` occupies once parsed within its bounds:
/// its values and its strings.
pub const fn parsed_json_bytes(bytes: usize) -> usize {
    bytes + max_json_values(bytes) * PARSED_BYTES_PER_VALUE
}

#[derive(Debug, thiserror::Error)]
pub enum JsonError {
    #[error("JSON nests deeper than {MAX_JSON_DEPTH} levels")]
    Depth,
    #[error("JSON holds more than {0} values, the most its size allows")]
    Values(usize),
    #[error(transparent)]
    Syntax(#[from] serde_json::Error),
}

/// Checks a body's nesting and value count from its bytes, before anything
/// is allocated for it. Each container, string (keys included) and other
/// scalar counts as one value. Syntax is left to the parser that follows.
pub fn check_bounds(bytes: &[u8]) -> Result<(), JsonError> {
    let limit = max_json_values(bytes.len());
    let (mut values, mut depth) = (0usize, 0usize);
    let (mut in_string, mut escaped, mut in_scalar) = (false, false, false);
    for &byte in bytes {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        let starts = match byte {
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(JsonError::Depth);
                }
                true
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                false
            }
            b'"' => {
                in_string = true;
                true
            }
            b',' | b':' | b' ' | b'\t' | b'\n' | b'\r' => false,
            _ => !in_scalar,
        };
        in_scalar = !matches!(byte, b'{' | b'[' | b'}' | b']' | b'"' | b',' | b':')
            && !byte.is_ascii_whitespace();
        if starts {
            values += 1;
            if values > limit {
                return Err(JsonError::Values(limit));
            }
        }
    }
    Ok(())
}

/// Checks that a body is JSON within its bounds without building it.
pub fn valid_json(bytes: &[u8]) -> Result<(), JsonError> {
    check_bounds(bytes)?;
    serde_json::from_slice::<serde::de::IgnoredAny>(bytes)?;
    Ok(())
}

/// Parse JSON within its bounds while rejecting duplicate keys at any depth.
pub fn unique_json(bytes: &[u8]) -> Result<Value, JsonError> {
    check_bounds(bytes)?;
    Ok(serde_json::from_slice::<UniqueValue>(bytes).map(|v| v.0)?)
}

// serde_json normally keeps the last duplicate object field. Strict accounting
// rejects that ambiguity before any usage field can be interpreted.
struct UniqueValue(Value);
impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON without duplicate keys")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(v)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = vec![];
                while let Some(v) = seq.next_element::<UniqueValue>()? {
                    out.push(v.0);
                }
                Ok(UniqueValue(Value::Array(out)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry::<String, UniqueValue>()? {
                    if out.insert(key, value.0).is_some() {
                        return Err(serde::de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(UniqueValue(Value::Object(out)))
            }
        }
        d.deserialize_any(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body at the request ceiling made of tiny values, or nested past the
    /// depth limit, is refused from its bytes before any tree is built.
    #[test]
    fn pathological_bodies_are_refused_before_parsing() {
        let ceiling = crate::fetch::MAX_FETCH_REQUEST_BODY_BYTES;
        let mut flat = b"{\"model\":\"m\",\"pad\":[".to_vec();
        while flat.len() < ceiling - 4 {
            flat.extend_from_slice(b"0,");
        }
        flat.extend_from_slice(b"0]}");
        assert!(matches!(
            unique_json(&flat),
            Err(JsonError::Values(limit)) if limit == max_json_values(flat.len())
        ));
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(matches!(
            unique_json(deep.as_bytes()),
            Err(JsonError::Depth)
        ));
        assert!(matches!(valid_json(deep.as_bytes()), Err(JsonError::Depth)));
        // Strings, escapes and keys count once each; ordinary bodies pass.
        let ordinary = serde_json::json!({"input": [{"role": "user", "content": "a \"quoted\" ,[{ line"}], "n": 1.5e3, "ok": true});
        let bytes = serde_json::to_vec(&ordinary).unwrap();
        assert_eq!(unique_json(&bytes).unwrap(), ordinary);
    }
}
