//! The remote command vectors: a command request denied by a `[guard] ask`
//! rule and approved from the app binds touch class `ask`. Every value is
//! deterministic and recomputed here; saiife-mobile checks the same file.

use saiife_touch::{challenge, short_code, SignedAction, TouchClass};
use saiife_wire::b64;
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/remote-command-v1.json");

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_string()
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn record(a: &Value) -> saiife_touch::ActionRecord {
    saiife_touch::ActionRecord {
        instance_id: unhex(&s(a, "instance_id")).try_into().unwrap(),
        request_id: s(a, "request_id").parse().unwrap(),
        class: TouchClass::from_name(&s(a, "class")).unwrap(),
        summary: s(a, "summary"),
        fields: a["fields"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect(),
        nonce: unhex(&s(a, "nonce")).try_into().unwrap(),
        expires_at: a["expires_at"].as_u64().unwrap(),
    }
}

const FIELDS: [&str; 9] = [
    "agent", "ask_rule", "host", "input", "project", "scope", "shown", "tool", "type",
];

fn check(entry: &str, signable: bool) {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let t = &v[entry];
    let rec = record(&t["action"]);
    assert_eq!(rec.class, TouchClass::Ask);
    assert_eq!(s(t, "canonical"), rec.canonical_action());
    assert_eq!(
        serde_json::from_value::<SignedAction>(t["signed_action"].clone()).unwrap(),
        rec.signed_action()
    );
    assert_eq!(s(t, "preimage_hex"), b64::hex(&rec.preimage()));
    let ch = challenge(&rec);
    assert_eq!(s(t, "challenge_hex"), b64::hex(&ch));
    assert_eq!(s(t, "short_code"), short_code(&ch));
    assert_eq!(t["app_signable"], signable);
    assert_eq!(rec.signable(), signable);
    let keys: Vec<&str> = rec.fields.keys().map(String::as_str).collect();
    assert_eq!(keys, FIELDS);
    assert_eq!(rec.fields["type"], "command");
    assert_eq!(rec.fields["shown"], "all");
    assert!(!rec.fields.contains_key("session"));
    assert_eq!(rec.expires_at, 1_800_000_000);
}

#[test]
fn command_approval_vector() {
    check("approval_command", true);
}

#[test]
fn command_unsignable_host_vector() {
    check("approval_command_unsignable_host", false);
}

#[test]
fn refuse_records_are_compact_sorted_json() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let list = v["refuse_records"].as_array().unwrap();
    let names: Vec<String> = list.iter().map(|r| s(r, "name")).collect();
    assert_eq!(
        names,
        [
            "refuse_no_tool",
            "refuse_no_host",
            "refuse_no_agent",
            "refuse_extra_session",
            "refuse_shown_missing"
        ]
    );
    for r in list {
        let c = s(r, "canonical");
        let parsed: Value = serde_json::from_str(&c).unwrap();
        // serde_json writes compact JSON with sorted keys.
        assert_eq!(
            serde_json::to_string(&parsed).unwrap(),
            c,
            "{}",
            s(r, "name")
        );
        // Each refuse record differs from the good one only by its named
        // defect.
        let mut want: Value =
            serde_json::from_str(&s(&v["approval_command"], "canonical")).unwrap();
        let f = want["fields"].as_object_mut().unwrap();
        match s(r, "name").as_str() {
            "refuse_no_tool" => drop(f.remove("tool")),
            "refuse_no_host" => drop(f.remove("host")),
            "refuse_no_agent" => drop(f.remove("agent")),
            "refuse_shown_missing" => drop(f.remove("shown")),
            "refuse_extra_session" => drop(f.insert("session".into(), "s-1".into())),
            n => panic!("unknown refuse record {n}"),
        }
        assert_eq!(parsed, want, "{}", s(r, "name"));
    }
}

#[test]
fn whoami_vector_names_the_touch_instance() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let w = &v["whoami"];
    let mut keys: Vec<&str> = w.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "device_id",
            "label",
            "owner_user",
            "passkeys",
            "touch_instance",
            "touch_key"
        ]
    );
    let id = s(w, "touch_instance");
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
}

#[test]
fn remote_command_vector_file_is_ascii() {
    assert!(VECTOR
        .chars()
        .all(|c| c == '\n' || (' '..='~').contains(&c)));
}
