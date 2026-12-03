#![no_main]
use libfuzzer_sys::fuzz_target;
use saiife_mcp::codec::{
    decode_line, encode, parse_strict, raw_call_arguments, LineReader, MAX_DEPTH,
};
use saiife_mcp::jsonrpc::Message;
use saiife_mcp::numbers::numbers_exact;
use serde_json::Value;
use std::io::Cursor;

// Byte 0 picks the line cap `max` (low 2 bits: 4096, 1 MiB, 64, half the
// input); the rest is one line as an agent or MCP server sends it (also
// read as a whole stdio stream by `LineReader`, and as a `tools/call`
// arguments text by the daemon's `parse_arguments`).

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn has_float(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64(),
        Value::Array(a) => a.iter().any(has_float),
        Value::Object(o) => o.values().any(has_float),
        _ => false,
    }
}

fn msg_has_float(m: &Message) -> bool {
    has_float(&m.to_value())
}

fn has_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(has_nul),
        Value::Object(o) => o.iter().any(|(k, x)| k.contains('\0') || has_nul(x)),
        _ => false,
    }
}

/// `encode` is one line ending in its only `\n`, with no raw `\r`, and it
/// decodes back to the same message (floats aside: serde_json's default
/// float parse is not exact, so a re-parse may move the last bit).
fn check_encode(m: &Message) {
    let e = encode(m);
    assert!(e.ends_with('\n'), "{e:?}");
    assert_eq!(e.bytes().filter(|&b| b == b'\n').count(), 1, "{e:?}");
    assert!(!e.contains('\r'), "{e:?}");
    if !msg_has_float(m) {
        let back = decode_line(e.trim_end().as_bytes(), usize::MAX);
        assert_eq!(back.as_ref(), Ok(m), "{e:?}");
    }
}

fn run(data: &[u8]) {
    let Some((&sel, line)) = data.split_first() else {
        return;
    };
    let max = match sel & 3 {
        0 => 4096,
        1 => 1 << 20,
        2 => 64,
        _ => line.len() / 2,
    };

    match decode_line(line, max) {
        Ok(m) => {
            assert!(line.strip_suffix(b"\r").unwrap_or(line).len() <= max);
            check_encode(&m);
        }
        // Every refusal is answerable: its error message round-trips.
        Err(e) => check_encode(&e.into_message()),
    }

    let strict = parse_strict(line);
    if let Some(v) = &strict {
        assert!(depth(v) <= MAX_DEPTH, "depth {}", depth(v));
    }

    let _ = numbers_exact(line);

    // The exact `params.arguments` text, for a line that passed
    // `parse_strict`, parses to the same value as the parsed line holds.
    let raw = raw_call_arguments(line);
    if let (Some(raw), Some(Value::Object(top))) = (&raw, &strict) {
        if let Some(Value::Object(params)) = top.get("params") {
            let want = params.get("arguments").expect("arguments present");
            assert!(!want.is_null());
            assert_eq!(parse_strict(raw.as_bytes()).as_ref(), Some(want), "{raw:?}");
        }
    }

    if let Some(o) = saiife_daemon::mcp_ops::parse_arguments(line) {
        assert!(line.len() <= saiife_daemon::mcp_ops::MAX_ARGUMENTS);
        let o = Value::Object(o);
        assert!(!has_nul(&o));
        assert_eq!(strict.as_ref(), Some(&o));
    }

    // The same bytes as a stdio stream: never panics, terminates, and the
    // raw arguments are only offered after a `tools/call` request.
    let mut r = LineReader::new(Cursor::new(line), max);
    for _ in 0..=line.len() {
        match r.next_message() {
            Ok(None) | Err(_) => break,
            Ok(Some(m)) => {
                let call = matches!(
                    &m,
                    Ok(Message::Request { method, .. }) if method == saiife_mcp::types::TOOLS_CALL
                );
                // Taken after every message, so it is never stale.
                let raw = r.take_raw_arguments();
                if !call {
                    assert!(raw.is_none());
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| run(data));
