//! A canonical digest of a capability and its input, shared by the durable runtime's idempotency check and by confirmation challenges.

use crate::CapabilityId;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Hashes the capability and input as canonical text: object keys sorted, no whitespace. A number is written as `serde_json` writes it once parsed, so an integer and a float are different payloads (`1` and `1.0`) and a float's spelling is normalised (`1e5` and `100000.0` are the same).
pub fn payload_digest(capability: &CapabilityId, input: &Value) -> String {
    let mut text = String::new();
    canonical(&json!(capability), &mut text);
    text.push('|');
    canonical(input, &mut text);
    hex(&Sha256::digest(text.as_bytes()))
}

fn canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
