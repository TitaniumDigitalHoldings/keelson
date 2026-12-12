//! The canonical JSON encoder must never panic, and must be stable: encoding
//! a value, parsing the result and encoding again gives the same bytes. A
//! signature is checked over these bytes (DECISIONS D4).
//!
//! OLPC canonical JSON writes control characters in strings as raw bytes
//! (only `"` and `\` are escaped), so for a value with a control character in
//! a string or key the canonical form is not strict JSON and cannot be parsed
//! back; the unit test `escapes_only_quote_and_backslash` pins that rule.
//! Stability is checked for every other value.

#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use uptane_core::canonical_json;

fn has_control_character(value: &Value) -> bool {
    let control = |text: &str| text.bytes().any(|byte| byte < 0x20);
    match value {
        Value::String(text) => control(text),
        Value::Array(items) => items.iter().any(has_control_character),
        Value::Object(map) => map
            .iter()
            .any(|(key, item)| control(key) || has_control_character(item)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Ok(first) = canonical_json(&value) else {
        return;
    };
    if has_control_character(&value) {
        return;
    }
    let reparsed: Value = serde_json::from_slice(&first).expect("canonical JSON is JSON");
    let second = canonical_json(&reparsed).expect("a value that encoded once encodes again");
    assert_eq!(first, second, "canonical JSON is not stable");
});
