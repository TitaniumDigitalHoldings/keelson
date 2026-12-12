//! The canonical JSON encoder must never panic, and must be stable: encoding
//! a value, parsing the result and encoding again gives the same bytes. A
//! signature is checked over these bytes (DECISIONS D4).

#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use uptane_core::canonical_json;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Ok(first) = canonical_json(&value) else {
        return;
    };
    let reparsed: Value = serde_json::from_slice(&first).expect("canonical JSON is JSON");
    let second = canonical_json(&reparsed).expect("a value that encoded once encodes again");
    assert_eq!(first, second, "canonical JSON is not stable");
});
