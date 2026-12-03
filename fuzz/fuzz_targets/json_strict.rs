#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

// The whole input is one JSON document, fed to the three strict parsers:
// `saiife_wire::frame::strict_json`, `saiife_broker::pipeline::strict_json`
// (the same code, copied so wire stays tokio-free) and
// `saiife_mcp::codec::parse_strict` (the same, plus a nesting cap).

/// Nesting of arrays/objects as mcp counts it: a scalar is 0.
fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn run(data: &[u8]) {
    let wire = saiife_wire::frame::strict_json(data);
    let broker = saiife_broker::pipeline::strict_json(data);
    let mcp = saiife_mcp::codec::parse_strict(data);

    // The wire copy and the broker original agree on every input.
    assert_eq!(wire, broker);

    match &wire {
        Some(v) => {
            // A strict parse is a plain parse with no duplicate keys, so
            // the permissive parser sees the same value. Except: with
            // serde_json's `raw_value` feature (on through saiife-mcp),
            // Value's own visitor re-parses an object keyed by the RawValue
            // token, so such input is left out of this comparison.
            if !has_raw_value_key(v) {
                let plain: Value =
                    serde_json::from_slice(data).expect("strict JSON is JSON");
                assert_eq!(&plain, v);
            }
            // mcp refuses only what nests deeper than its cap.
            if depth(v) <= saiife_mcp::codec::MAX_DEPTH {
                assert_eq!(mcp.as_ref(), Some(v));
            } else {
                assert!(mcp.is_none());
            }
        }
        // mcp is never more lenient.
        None => assert!(mcp.is_none()),
    }
}

fuzz_target!(|data: &[u8]| run(data));

const RAW_VALUE_TOKEN: &str = "$serde_json::private::RawValue";

fn has_raw_value_key(v: &Value) -> bool {
    match v {
        Value::Object(m) => {
            m.contains_key(RAW_VALUE_TOKEN) || m.values().any(has_raw_value_key)
        }
        Value::Array(a) => a.iter().any(has_raw_value_key),
        _ => false,
    }
}
