#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use saiife_wire::device::{Device, DeviceState};
use saiife_wire::frame::{parse_body, Frame, SignedFrame, FRAME_VERSION, MAX_BODY_BYTES, MAX_TTL_SECS};
use saiife_wire::verify::Verifier;
use saiife_wire::WireError;
use serde_json::Value;

// The whole input is used twice: as a frame body for `parse_body`, and as
// the JSON of a `SignedFrame` for `Verifier::check` against the device of
// `frame-v1.json` at a fixed `now` inside the vector frame's lifetime.

struct Vector {
    body: String,
    device: Device,
    machine_id: String,
    epoch: String,
    now: u64,
}

static VEC: LazyLock<Vector> = LazyLock::new(|| {
    let v: Value =
        serde_json::from_str(include_str!("../../crates/wire/tests/vectors/frame-v1.json"))
            .unwrap();
    let s = |k: &str| v[k].as_str().unwrap().to_string();
    let body = s("body");
    let f = parse_body(body.as_bytes()).unwrap();
    Vector {
        device: Device {
            id: s("device_id"),
            label: "phone".into(),
            owner_user: "alice".into(),
            public_key: s("public_raw_b64u"),
            state: DeviceState::Active,
            added_at: 1,
            touch_credentials: vec![],
            read_key: None,
            touch_key: None,
        },
        machine_id: f.machine_id.clone(),
        epoch: f.epoch.clone(),
        now: f.issued_at + 10,
        body,
    }
});

fn has_float(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64(),
        Value::Array(a) => a.iter().any(has_float),
        Value::Object(o) => o.values().any(has_float),
        _ => false,
    }
}

fn check_frame(f: &Frame) {
    assert_eq!(f.v, FRAME_VERSION);
    assert!(f.expires_at > f.issued_at);
    assert!(f.expires_at - f.issued_at <= MAX_TTL_SECS);
    assert!((1..=64).contains(&f.action.len()));
    assert!(f
        .action
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'_'));
    // Re-serialized, the frame parses back to itself. Floats in args are
    // left out of the equality: serde_json without `float_roundtrip` may
    // move a parsed float by one ulp.
    let again = serde_json::to_vec(f).unwrap();
    if again.len() <= MAX_BODY_BYTES {
        let g = parse_body(&again).expect("a re-serialized frame parses");
        if !f.args.values().any(has_float) {
            assert_eq!(&g, f);
        }
    }
}

fn run(data: &[u8]) {
    if let Ok(f) = parse_body(data) {
        check_frame(&f);
    }

    let Ok(sf) = serde_json::from_slice::<SignedFrame>(data) else {
        return;
    };
    if let Ok(f) = parse_body(sf.body.as_bytes()) {
        check_frame(&f);
    }
    let vec = &*VEC;
    let devices = |id: &str| (id == vec.device.id).then(|| vec.device.clone());
    let mut vf = Verifier::new(vec.machine_id.clone(), vec.epoch.clone());
    match vf.check(&sf, &devices, vec.now) {
        Ok(v) => {
            // Only the vector's signed body can verify: any other body
            // would need a forged P-256 signature.
            assert_eq!(sf.body, vec.body);
            assert_eq!(v.device_id, vec.device.id);
            assert_eq!(v.owner_user, vec.device.owner_user);
            assert_eq!(vf.replay.len(), 1);
            // The nonce is burned: the same frame again is a replay.
            assert_eq!(
                vf.check(&sf, &devices, vec.now + 1).unwrap_err(),
                WireError::Replayed
            );
            assert_eq!(vf.replay.len(), 1);
        }
        // Nothing before the last step touches the replay cache.
        Err(_) => assert!(vf.replay.is_empty()),
    }
}

fuzz_target!(|data: &[u8]| run(data));
