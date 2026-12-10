//! OLPC canonical JSON, the byte form TUF and aktualizr sign.
//!
//! Rules: no whitespace, object keys sorted by their UTF-8 bytes, strings
//! written as they are with only `"` and `\` escaped, integers only.
//! Strings are not Unicode-normalized, so different values always encode to
//! different bytes (DECISIONS D4).

use std::fmt;

use serde_json::Value;

/// The value contains a number that is not an integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloatNotAllowed;

impl fmt::Display for FloatNotAllowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("canonical JSON allows only integer numbers")
    }
}

impl std::error::Error for FloatNotAllowed {}

/// Encodes `value` in OLPC canonical JSON, the exact bytes that are signed.
///
/// Repository tools use this to sign metadata; the verifier uses it to check
/// signatures.
///
/// # Errors
///
/// Returns [`FloatNotAllowed`] if `value` contains a non-integer number.
pub fn encode(value: &Value) -> Result<Vec<u8>, FloatNotAllowed> {
    let mut out = Vec::new();
    write_value(value, &mut out)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut Vec<u8>) -> Result<(), FloatNotAllowed> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => {
            let text = if let Some(n) = number.as_u64() {
                n.to_string()
            } else if let Some(n) = number.as_i64() {
                n.to_string()
            } else {
                return Err(FloatNotAllowed);
            };
            out.extend_from_slice(text.as_bytes());
        }
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(key, out);
                out.push(b':');
                write_value(item, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for &byte in text.as_bytes() {
        if byte == b'"' || byte == b'\\' {
            out.push(b'\\');
        }
        out.push(byte);
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::{encode, FloatNotAllowed};
    use serde_json::{json, Value};

    fn canonical(value: &Value) -> String {
        String::from_utf8(encode(value).unwrap()).unwrap()
    }

    #[test]
    fn sorts_keys_and_drops_whitespace() {
        let value = json!({"b": 1, "a": [true, false, null], "c": {"z": -7, "y": "s"}});
        assert_eq!(
            canonical(&value),
            r#"{"a":[true,false,null],"b":1,"c":{"y":"s","z":-7}}"#
        );
    }

    #[test]
    fn sorts_keys_by_bytes() {
        let value = json!({"b": 0, "B": 0, "é": 0, "a": 0, "_type": 0});
        assert_eq!(canonical(&value), r#"{"B":0,"_type":0,"a":0,"b":0,"é":0}"#);
    }

    #[test]
    fn escapes_only_quote_and_backslash() {
        let value = json!("a\"b\\c\nd\u{1}é");
        assert_eq!(encode(&value).unwrap(), b"\"a\\\"b\\\\c\nd\x01\xc3\xa9\"");
    }

    #[test]
    fn keeps_unnormalized_strings_distinct() {
        let composed = json!("\u{e9}");
        let decomposed = json!("e\u{301}");
        assert_ne!(encode(&composed), encode(&decomposed));
    }

    #[test]
    fn writes_integer_extremes() {
        let value = json!([u64::MAX, i64::MIN, 0]);
        assert_eq!(
            canonical(&value),
            "[18446744073709551615,-9223372036854775808,0]"
        );
    }

    #[test]
    fn refuses_floats() {
        assert_eq!(encode(&json!({"version": 1.5})), Err(FloatNotAllowed));
        let parsed: Value = serde_json::from_str(r#"{"version": 1.0}"#).unwrap();
        assert_eq!(encode(&parsed), Err(FloatNotAllowed));
    }

    #[test]
    fn matches_a_tuf_signed_payload_shape() {
        let value: Value = serde_json::from_str(
            r#"{ "_type": "timestamp", "spec_version": "1.0.0", "version": 3,
                 "expires": "2030-01-01T00:00:00Z",
                 "meta": { "snapshot.json": { "version": 7 } } }"#,
        )
        .unwrap();
        assert_eq!(
            canonical(&value),
            r#"{"_type":"timestamp","expires":"2030-01-01T00:00:00Z","meta":{"snapshot.json":{"version":7}},"spec_version":"1.0.0","version":3}"#
        );
    }
}
