#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use saiife_audit::mask::{mask, mask_cut};
use saiife_audit::sign::{checkpoint_message, fingerprint_of, key_rotate_message, verify_b64};
use saiife_audit::text::sanitize;
use saiife_audit::Record;
use serde_json::Value;

// Byte 0 selects the mode (mod 3); the rest is the input:
// 0: one JSONL line as a `Record` (serde round trip);
// 1: byte 1 sets `max` (times 4), the rest is text for `mask`, `mask_cut`
//    and `text::sanitize`;
// 2: `<spki>\n<sig b64>\n<message>` for `sign::verify_b64` and
//    `fingerprint_of`; only the fixture chain's signed messages verify.
//
// Not asserted: `mask` idempotence. It does not hold: a later rule can
// uncover a token an earlier rule passed over, e.g.
// `ghp_<36 alnum>github_pat_<40 alnum>` keeps the ghp token after one pass
// and loses it on the second.

const LOCKED: &str = include_str!("../../crates/audit/tests/fixtures/v2-locked/2026-11.jsonl");

/// Every signed message of the locked fixture: (key fingerprint, message).
/// The fixture verifies (`tamper.rs` `locked_fixture_verifies`).
static SIGNED: LazyLock<Vec<(String, String)>> = LazyLock::new(|| {
    let mut out = Vec::new();
    let mut key: Option<String> = None;
    let mut chain = String::new();
    for line in LOCKED.lines() {
        let o: Value = serde_json::from_str(line).unwrap();
        let s = |k: &str| o[k].as_str().unwrap().to_string();
        match o["kind"].as_str() {
            Some("genesis") => {
                key = Some(s("key"));
                chain = s("chain");
            }
            Some(k @ ("checkpoint" | "key_rotate")) => {
                let spki = key.clone().unwrap();
                let head_seq = o["head_seq"].as_u64().unwrap();
                let msg = if k == "checkpoint" {
                    checkpoint_message(&chain, head_seq, &s("head"), &s("ts"))
                } else {
                    key_rotate_message(&chain, head_seq, &s("head"), &s("new_key"), &s("ts"))
                };
                assert!(verify_b64(&spki, msg.as_bytes(), &s("sig")));
                out.push((fingerprint_of(&spki).unwrap(), msg));
                if k == "key_rotate" {
                    key = Some(s("new_key"));
                }
            }
            _ => {}
        }
    }
    assert_eq!(out.len(), 3);
    out
});

fn has_float(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64(),
        Value::Array(a) => a.iter().any(has_float),
        Value::Object(o) => o.values().any(has_float),
        _ => false,
    }
}

fn record(data: &[u8]) {
    let Ok(r) = serde_json::from_slice::<Record>(data) else {
        return;
    };
    let s1 = serde_json::to_vec(&r).unwrap();
    let r2: Record = serde_json::from_slice(&s1).expect("a written record reads back");
    // Floats in unknown fields may move by an ulp through serde_json's
    // default float parser: compare exactly only without them.
    if !r.extra.values().any(has_float) {
        assert_eq!(r2, r);
        assert_eq!(serde_json::to_vec(&r2).unwrap(), s1);
    }
    let _ = r.timestamp();
    let _ = r.month();
    if r.kind.is_none() {
        assert_eq!(r.kind(), "guard");
    }
    assert_eq!(
        r.is_bookkeeping(),
        matches!(r.kind(), "genesis" | "checkpoint" | "key_rotate")
    );
}

/// Copy of `INVISIBLE` in `crates/audit/src/text.rs` (private there).
const INVISIBLE: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

fn unsafe_char(c: char) -> bool {
    let u = c as u32;
    c == '\n' || c.is_control() || INVISIBLE.iter().any(|&(lo, hi)| (lo..=hi).contains(&u))
}

fn text(data: &[u8]) {
    let Some((&m, rest)) = data.split_first() else {
        return;
    };
    let Ok(s) = std::str::from_utf8(rest) else {
        return;
    };
    let max = usize::from(m) * 4;
    let masked = mask(s);
    let cut = mask_cut(s, max);
    assert!(cut.len() <= max);
    assert!(masked.starts_with(&cut));
    if masked.len() <= max {
        assert_eq!(cut, masked);
    }

    let out = sanitize(s);
    assert!(!out.chars().any(unsafe_char), "{out:?}");
    // Only unsafe characters change, so safe text and the output are fixed points.
    assert_eq!(sanitize(&out), out);
    if !s.chars().any(unsafe_char) {
        assert_eq!(out, s);
    }
}

fn sign(data: &[u8]) {
    // Builds (and checks) the fixture's signed messages on the first run.
    let signed = &*SIGNED;
    let mut parts = data.splitn(3, |&b| b == b'\n');
    let (Some(spki), Some(sig), msg) = (parts.next(), parts.next(), parts.next()) else {
        return;
    };
    let (Ok(spki), Ok(sig)) = (std::str::from_utf8(spki), std::str::from_utf8(sig)) else {
        return;
    };
    let msg = msg.unwrap_or_default();
    let fp = fingerprint_of(spki);
    if let Some(f) = &fp {
        let hex = f.strip_prefix("ed25519:").expect("fingerprint prefix");
        assert_eq!(hex.len(), 64);
        assert!(hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
    if verify_b64(spki, msg, sig) {
        // A key that verifies is a key, and only a message the fixture
        // chain signed verifies (anything else would be a forgery).
        let f = fp.expect("a verifying spki has a fingerprint");
        assert!(
            signed.iter().any(|(k, m)| *k == f && m.as_bytes() == msg),
            "verified an unsigned message"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => record(rest),
        1 => text(rest),
        _ => sign(rest),
    }
});
