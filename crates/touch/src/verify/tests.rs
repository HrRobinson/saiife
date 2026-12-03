use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::action::{challenge, hex, sha256, TouchClass};
use crate::soft::SoftAuthenticator;
use crate::LOCAL_RP_ID as RP;

const NOW: u64 = 1_800_000_000;
const ORIGIN: &str = "https://app.saiife.com";

fn action(class: TouchClass) -> ActionRecord {
    let mut fields = BTreeMap::new();
    fields.insert("service".to_string(), "erp".to_string());
    fields.insert("body_sha256".to_string(), "0".repeat(64));
    fields.insert("operation".to_string(), "payments.create".to_string());
    ActionRecord {
        instance_id: [0x11; 16],
        request_id: 42,
        class,
        summary: "#42 erp payments.create".to_string(),
        fields,
        nonce: [0x22; 32],
        expires_at: NOW + 300,
    }
}

fn fixture() -> ActionRecord {
    action(TouchClass::Deploy)
}

fn ctap(s: &SoftAuthenticator, a: &ActionRecord) -> Result<TouchEvidence, TouchError> {
    verify(
        &[s.credential(RP, 1000, "key")],
        a,
        &s.assert_ctap(RP, &challenge(a)),
        RP,
        NOW,
    )
}

fn web(s: &SoftAuthenticator, a: &ActionRecord) -> Result<TouchEvidence, TouchError> {
    let asr = s.assert_webauthn(RP, ORIGIN, &challenge(a));
    verify(&[s.web_credential(RP, ORIGIN, 1000)], a, &asr, RP, NOW)
}

/// Rewrites one byte field of an assertion.
fn with(mut asr: Assertion, f: impl FnOnce(&mut Assertion)) -> Assertion {
    f(&mut asr);
    asr
}

fn sig_mut(a: &mut Assertion) -> &mut Vec<u8> {
    match a {
        Assertion::Ctap2 { signature, .. } | Assertion::WebAuthn { signature, .. } => signature,
    }
}

fn ad_mut(a: &mut Assertion) -> &mut Vec<u8> {
    match a {
        Assertion::Ctap2 { auth_data, .. } | Assertion::WebAuthn { auth_data, .. } => auth_data,
    }
}

fn cdj_mut(a: &mut Assertion) -> &mut Vec<u8> {
    match a {
        Assertion::WebAuthn {
            client_data_json, ..
        } => client_data_json,
        Assertion::Ctap2 { .. } => panic!("not a WebAuthn assertion"),
    }
}

fn round_trip(s: SoftAuthenticator) {
    let a = fixture();
    let ev = ctap(&s, &a).unwrap();
    assert_eq!(ev.kind, "fido2");
    assert_eq!(ev.via, "local");
    assert!(ev.user_verified);
    assert_eq!(ev.sign_count, 1);
    assert_eq!(ev.challenge_hex, hex(&challenge(&a)));
    assert_eq!(ev.preimage_hex.len(), 222);
    assert_eq!(ev.client_data, None);
    assert_eq!(ev.client_data_hash, sha256(&challenge(&a)));
    assert_eq!(ev.label, "key");
    assert_eq!(ev.action, a.canonical_action());
    assert_eq!(ev.credential_id, crate::codec::b64(&s.credential_id()));
}

#[test]
fn ctap_round_trip_es256() {
    round_trip(SoftAuthenticator::new_es256());
}

#[test]
fn ctap_round_trip_ed25519() {
    round_trip(SoftAuthenticator::new_ed25519());
}

#[test]
fn webauthn_round_trip() {
    let s = SoftAuthenticator::new_es256();
    let a = fixture();
    let asr = s.assert_webauthn(RP, ORIGIN, &challenge(&a));
    let ev = verify(&[s.web_credential(RP, ORIGIN, 1000)], &a, &asr, RP, NOW).unwrap();
    assert_eq!(ev.kind, "webauthn");
    assert_eq!(ev.via, "web");
    let Assertion::WebAuthn {
        client_data_json, ..
    } = &asr
    else {
        unreachable!()
    };
    assert_eq!(ev.client_data.as_deref(), Some(&client_data_json[..]));
    assert_eq!(ev.client_data_hash, sha256(client_data_json));
    let want = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"{ORIGIN}\",\"crossOrigin\":false}}",
        crate::codec::b64(&challenge(&a))
    );
    assert_eq!(client_data_json, want.as_bytes());
    assert!(web(&SoftAuthenticator::new_ed25519(), &a).is_ok());
}

#[test]
fn assertion_for_another_action_is_mismatch() {
    let s = SoftAuthenticator::new_es256();
    let a = fixture();
    let creds = [s.credential(RP, 1000, "key")];
    let wcreds = [s.web_credential(RP, ORIGIN, 1000)];
    let mut others = Vec::new();
    let mut b = fixture();
    b.request_id = 43;
    others.push(b);
    let mut b = fixture();
    b.instance_id = [0x12; 16];
    others.push(b);
    let mut b = fixture();
    b.fields
        .insert("operation".into(), "payments.delete".into());
    others.push(b);
    let mut b = fixture();
    b.summary.push('!');
    others.push(b);
    for b in &others {
        let asr = s.assert_ctap(RP, &challenge(&a));
        assert_eq!(verify(&creds, b, &asr, RP, NOW), Err(TouchError::Mismatch));
        let asr = s.assert_webauthn(RP, ORIGIN, &challenge(&a));
        assert_eq!(verify(&wcreds, b, &asr, RP, NOW), Err(TouchError::Mismatch));
    }
}

#[test]
fn wrong_rp_is_mismatch() {
    let a = fixture();
    let mut s = SoftAuthenticator::new_es256();
    s.rp_override = Some("evil.example".into());
    assert_eq!(ctap(&s, &a), Err(TouchError::Mismatch));
    assert_eq!(web(&s, &a), Err(TouchError::Mismatch));
    let s = SoftAuthenticator::new_es256();
    let asr = s.assert_ctap(RP, &challenge(&a));
    let other = s.credential("other", 1000, "key");
    assert_eq!(
        verify(&[other], &a, &asr, RP, NOW),
        Err(TouchError::Mismatch)
    );
}

#[test]
fn unknown_credential() {
    let a = fixture();
    let s = SoftAuthenticator::new_es256();
    let t = SoftAuthenticator::new_es256();
    let asr = t.assert_ctap(RP, &challenge(&a));
    assert_eq!(
        verify(&[s.credential(RP, 1000, "key")], &a, &asr, RP, NOW),
        Err(TouchError::UnknownCredential)
    );
    assert_eq!(
        verify(&[], &a, &asr, RP, NOW),
        Err(TouchError::UnknownCredential)
    );
}

#[test]
fn tampered_signature_and_auth_data() {
    let a = fixture();
    for s in [
        SoftAuthenticator::new_es256(),
        SoftAuthenticator::new_ed25519(),
    ] {
        let creds = [s.credential(RP, 1000, "key")];
        let good = s.assert_ctap(RP, &challenge(&a));
        let bad_sig = with(good.clone(), |x| {
            let sig = sig_mut(x);
            let n = sig.len() - 5;
            sig[n] ^= 0x01;
        });
        assert_eq!(
            verify(&creds, &a, &bad_sig, RP, NOW),
            Err(TouchError::BadSignature)
        );
        let bad_ad = with(good, |x| ad_mut(x)[33] ^= 0x01);
        assert_eq!(
            verify(&creds, &a, &bad_ad, RP, NOW),
            Err(TouchError::BadSignature)
        );
    }
}

#[test]
fn client_hash_not_trusted() {
    let a = fixture();
    let s = SoftAuthenticator::new_es256();
    let asr = s.assert_ctap(RP, &[0x77; 32]);
    let asr = with(asr, |x| {
        if let Assertion::Ctap2 {
            client_data_hash, ..
        } = x
        {
            *client_data_hash = sha256(&challenge(&a));
        }
    });
    assert_eq!(
        verify(&[s.credential(RP, 1000, "key")], &a, &asr, RP, NOW),
        Err(TouchError::BadSignature)
    );
}

#[test]
fn flags_checked() {
    let a = fixture();
    let mut s = SoftAuthenticator::new_es256();
    s.up = false;
    assert_eq!(ctap(&s, &a), Err(TouchError::NotPresent));
    let mut s = SoftAuthenticator::new_es256();
    s.uv = false;
    assert_eq!(ctap(&s, &a), Err(TouchError::NotVerified));
    let ext = action(TouchClass::EgressExternal);
    let ev = ctap(&s, &ext).unwrap();
    assert!(!ev.user_verified);
    assert_eq!(web(&s, &ext), Err(TouchError::NotVerified));
}

#[test]
fn counter_rules() {
    let a = fixture();
    let base = SoftAuthenticator::new_es256();
    let (alg, pkcs8, id, _) = base.parts();
    let run = |stored: u32, saved: u32, step: u32| {
        let mut s = SoftAuthenticator::from_parts(alg, &pkcs8, id.clone(), saved).unwrap();
        s.counter_step = step;
        let mut cred = s.credential(RP, 1000, "key");
        cred.sign_count = stored;
        verify(&[cred], &a, &s.assert_ctap(RP, &challenge(&a)), RP, NOW)
    };
    assert_eq!(run(5, 4, 1), Err(TouchError::Replayed));
    assert_eq!(run(5, 5, 1).unwrap().sign_count, 6);
    assert_eq!(run(0, 0, 0).unwrap().sign_count, 0);
    assert_eq!(run(5, 0, 0), Err(TouchError::Replayed));
}

#[test]
fn expired() {
    let a = fixture();
    let s = SoftAuthenticator::new_es256();
    let creds = [s.credential(RP, 1000, "key")];
    let asr = s.assert_ctap(RP, &challenge(&a));
    assert_eq!(
        verify(&creds, &a, &asr, RP, a.expires_at + 1),
        Err(TouchError::Expired)
    );
    assert!(verify(&creds, &a, &asr, RP, a.expires_at).is_ok());
}

#[test]
fn webauthn_client_data_rules() {
    let a = fixture();
    let c = challenge(&a);
    let mut s = SoftAuthenticator::new_es256();
    let creds = [s.web_credential(RP, ORIGIN, 1000)];
    s.type_override = Some("webauthn.create".into());
    let asr = s.assert_webauthn(RP, ORIGIN, &c);
    assert_eq!(
        verify(&creds, &a, &asr, RP, NOW),
        Err(TouchError::Malformed)
    );
    s.type_override = None;

    let asr = s.assert_webauthn(RP, "https://evil.example", &c);
    assert_eq!(verify(&creds, &a, &asr, RP, NOW), Err(TouchError::Mismatch));

    let asr = with(s.assert_webauthn(RP, ORIGIN, &c), |x| {
        if let Assertion::WebAuthn { origin, .. } = x {
            *origin = "https://other.saiife.com".into();
        }
    });
    assert_eq!(verify(&creds, &a, &asr, RP, NOW), Err(TouchError::Mismatch));

    let asr = with(s.assert_webauthn(RP, ORIGIN, &c), |x| {
        let j = cdj_mut(x);
        let t = String::from_utf8(j.clone()).unwrap();
        *j = t
            .replace("\"crossOrigin\":false", "\"crossOrigin\":true")
            .into_bytes();
    });
    assert_eq!(verify(&creds, &a, &asr, RP, NOW), Err(TouchError::Mismatch));

    let asr = with(s.assert_webauthn(RP, ORIGIN, &c), |x| {
        *cdj_mut(x) = b"not json".to_vec()
    });
    assert_eq!(
        verify(&creds, &a, &asr, RP, NOW),
        Err(TouchError::Malformed)
    );
    let asr = with(s.assert_webauthn(RP, ORIGIN, &c), |x| {
        *cdj_mut(x) = b"[1]".to_vec()
    });
    assert_eq!(
        verify(&creds, &a, &asr, RP, NOW),
        Err(TouchError::Malformed)
    );
}

#[test]
fn oversized_fields_are_malformed() {
    let a = fixture();
    let s = SoftAuthenticator::new_es256();
    let creds = [s.web_credential(RP, ORIGIN, 1000)];
    let good = s.assert_webauthn(RP, ORIGIN, &challenge(&a));
    let cases = [
        with(good.clone(), |x| *cdj_mut(x) = vec![b' '; 70_000]),
        with(good.clone(), |x| ad_mut(x).resize(1025, 0)),
        with(good.clone(), |x| sig_mut(x).resize(257, 0)),
        with(good, |x| {
            if let Assertion::WebAuthn { credential_id, .. } = x {
                *credential_id = vec![1; 1024];
            }
        }),
    ];
    for asr in cases {
        assert_eq!(
            verify(&creds, &a, &asr, RP, NOW),
            Err(TouchError::Malformed)
        );
    }
}

#[test]
fn assertion_json_shape() {
    let a = fixture();
    let s = SoftAuthenticator::new_es256();
    let asr = s.assert_ctap(RP, &challenge(&a));
    let v = serde_json::to_value(&asr).unwrap();
    let keys: BTreeSet<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "kind",
            "credential_id",
            "auth_data",
            "signature",
            "client_data_hash"
        ])
    );
    assert_eq!(v["kind"], "fido2");
    assert_eq!(v["credential_id"], crate::codec::b64(&s.credential_id()));
    assert_eq!(v["client_data_hash"], hex(&sha256(&challenge(&a))));
    assert_eq!(serde_json::from_value::<Assertion>(v.clone()).unwrap(), asr);
    let mut extra = v;
    extra["bogus"] = 1.into();
    assert!(serde_json::from_value::<Assertion>(extra).is_err());

    let w = s.assert_webauthn(RP, ORIGIN, &challenge(&a));
    let v = serde_json::to_value(&w).unwrap();
    assert_eq!(v["kind"], "webauthn");
    assert_eq!(v["origin"], ORIGIN);
    assert_eq!(serde_json::from_value::<Assertion>(v).unwrap(), w);
}

#[test]
fn to_audit_keys() {
    let a = fixture();
    let s = SoftAuthenticator::new_es256();
    let keys = |v: serde_json::Value| -> BTreeSet<String> {
        v.as_object().unwrap().keys().cloned().collect()
    };
    let want = [
        "via",
        "kind",
        "cred_id",
        "label",
        "flags",
        "uv",
        "sign_count",
        "auth_data",
        "client_data_hash",
        "signature",
        "challenge",
        "preimage",
        "action",
    ];
    let ev = ctap(&s, &a).unwrap();
    let v = ev.to_audit();
    assert_eq!(
        keys(v.clone()),
        want.iter().map(|k| k.to_string()).collect()
    );
    assert_eq!(v["via"], "local");
    assert_eq!(v["kind"], "fido2");
    assert_eq!(v["cred_id"], ev.credential_id);
    assert_eq!(v["flags"], 0x05);
    assert_eq!(v["uv"], true);
    assert_eq!(v["sign_count"], 1);
    assert_eq!(v["auth_data"], crate::codec::b64(&ev.auth_data));
    assert_eq!(v["client_data_hash"], hex(&ev.client_data_hash));
    assert_eq!(v["signature"], crate::codec::b64(&ev.signature));
    assert_eq!(v["challenge"], ev.challenge_hex);
    assert_eq!(v["preimage"], hex(&a.preimage()));
    assert_eq!(v["action"], a.canonical_action());

    let ev = web(&s, &a).unwrap();
    let v = ev.to_audit();
    let mut want_web: BTreeSet<String> = want.iter().map(|k| k.to_string()).collect();
    want_web.insert("client_data".into());
    assert_eq!(keys(v.clone()), want_web);
    assert_eq!(
        v["client_data"],
        crate::codec::b64(ev.client_data.as_deref().unwrap())
    );
}

#[test]
fn soft_parts_round_trip() {
    let a = fixture();
    for s in [
        SoftAuthenticator::new_es256(),
        SoftAuthenticator::new_ed25519(),
    ] {
        let cred = s.credential(RP, 1000, "key");
        s.assert_ctap(RP, &[0; 32]);
        s.assert_ctap(RP, &[0; 32]);
        let (alg, pkcs8, id, count) = s.parts();
        assert_eq!(count, 2);
        let t = SoftAuthenticator::from_parts(alg, &pkcs8, id, count).unwrap();
        assert_eq!(t.public_key(), s.public_key());
        let ev = verify(&[cred], &a, &t.assert_ctap(RP, &challenge(&a)), RP, NOW).unwrap();
        assert_eq!(ev.sign_count, 3);
    }
    assert_eq!(
        SoftAuthenticator::from_parts(crate::CoseAlg::Es256, b"junk", vec![1], 0).err(),
        Some(TouchError::Malformed)
    );
}

#[test]
fn verify_parts_with_a_raw_challenge() {
    let s = SoftAuthenticator::new_es256();
    let cred = s.credential(RP, 1000, "key");
    let c = [0x42; 32];
    let asr = s.assert_ctap(RP, &c);
    assert_eq!(verify_parts(&cred, &asr, RP, &c, true), Ok((0x05, 1)));
    assert_eq!(
        verify_parts(&cred, &asr, RP, &[0x43; 32], true),
        Err(TouchError::Mismatch)
    );
    let other = SoftAuthenticator::new_es256().credential(RP, 1000, "key");
    assert_eq!(
        verify_parts(&other, &asr, RP, &c, true),
        Err(TouchError::UnknownCredential)
    );
}

#[test]
fn credential_kind_binds_assertion_kind() {
    let a = fixture();
    let c = challenge(&a);
    let s = SoftAuthenticator::new_es256();
    // (a) a webauthn credential cannot be used through a Ctap2 assertion.
    let asr = s.assert_ctap(RP, &c);
    assert_eq!(
        verify(&[s.web_credential(RP, ORIGIN, 1000)], &a, &asr, RP, NOW),
        Err(TouchError::Mismatch)
    );
    // (b) a fido2 credential cannot be used through a WebAuthn assertion, even
    // with its origin listed: only the kind check fails.
    let mut cred = s.credential(RP, 1000, "key");
    cred.origins = vec![ORIGIN.into()];
    let asr = s.assert_webauthn(RP, ORIGIN, &c);
    assert_eq!(
        verify(&[cred.clone()], &a, &asr, RP, NOW),
        Err(TouchError::Mismatch)
    );
    cred.kind = "webauthn".into();
    assert!(verify(&[cred.clone()], &a, &asr, RP, NOW).is_ok());
    // An unknown kind fails closed for both assertion kinds.
    cred.kind = "u2f".into();
    assert_eq!(
        verify(&[cred.clone()], &a, &asr, RP, NOW),
        Err(TouchError::Mismatch)
    );
    let asr = s.assert_ctap(RP, &c);
    assert_eq!(
        verify(&[cred], &a, &asr, RP, NOW),
        Err(TouchError::Mismatch)
    );
}

#[test]
fn uv_rule_follows_kind() {
    // (c) class EgressExternal does not need UV itself.
    let a = action(TouchClass::EgressExternal);
    let mut s = SoftAuthenticator::new_es256();
    s.uv = false;
    let asr = s.assert_webauthn(RP, ORIGIN, &challenge(&a));
    assert_eq!(
        verify(&[s.web_credential(RP, ORIGIN, 1000)], &a, &asr, RP, NOW),
        Err(TouchError::NotVerified)
    );
    assert!(ctap(&s, &a).is_ok());
}

#[test]
fn verify_parts_kind_mismatch() {
    // (d)
    let s = SoftAuthenticator::new_ed25519();
    let c = [0x42; 32];
    let web_cred = s.web_credential(RP, ORIGIN, 1000);
    let asr = s.assert_ctap(RP, &c);
    assert_eq!(
        verify_parts(&web_cred, &asr, RP, &c, false),
        Err(TouchError::Mismatch)
    );
    let asr = s.assert_webauthn(RP, ORIGIN, &c);
    let mut cred = s.credential(RP, 1000, "key");
    cred.origins = vec![ORIGIN.into()];
    assert_eq!(
        verify_parts(&cred, &asr, RP, &c, false),
        Err(TouchError::Mismatch)
    );
    assert_eq!(verify_parts(&web_cred, &asr, RP, &c, false), Ok((0x05, 2)));
}

/// The audit `touch` object for an assertion made outside `verify`.
fn audit_of(a: &ActionRecord, asr: &Assertion) -> serde_json::Value {
    let ad = crate::authdata::parse(asr.auth_data()).unwrap();
    let (client_data, chash) = match asr {
        Assertion::Ctap2 {
            client_data_hash, ..
        } => (None, *client_data_hash),
        Assertion::WebAuthn {
            client_data_json, ..
        } => (Some(client_data_json.clone()), sha256(client_data_json)),
    };
    let mut v = serde_json::json!({
        "via": "x", "kind": asr.kind(), "cred_id": crate::codec::b64(asr.credential_id()),
        "label": "key", "flags": ad.flags, "uv": ad.flags & crate::authdata::UV != 0,
        "sign_count": ad.sign_count, "auth_data": crate::codec::b64(asr.auth_data()),
        "client_data_hash": hex(&chash), "signature": crate::codec::b64(asr.signature()),
        "challenge": hex(&challenge(a)), "preimage": hex(&a.preimage()),
        "action": a.canonical_action(),
    });
    if let Some(cd) = client_data {
        v["client_data"] = crate::codec::b64(&cd).into();
    }
    v
}

fn enrolled(s: &SoftAuthenticator, web: bool) -> Credential {
    if web {
        s.web_credential(RP, ORIGIN, 1000)
    } else {
        s.credential(RP, 1000, "key")
    }
}

/// Flips the middle character of a string field of `v` to a different one.
fn flip(v: &serde_json::Value, key: &str, a: u8, b: u8) -> serde_json::Value {
    let mut v = v.clone();
    let mut s = v[key].as_str().unwrap().to_string().into_bytes();
    let i = s.len() / 2;
    s[i] = if s[i] == a { b } else { a };
    v[key] = String::from_utf8(s).unwrap().into();
    v
}

#[test]
fn reverify_from_audit() {
    let a = fixture();
    for (s, web_kind) in [
        (SoftAuthenticator::new_es256(), false),
        (SoftAuthenticator::new_ed25519(), false),
        (SoftAuthenticator::new_es256(), true),
    ] {
        let ev = if web_kind { web(&s, &a) } else { ctap(&s, &a) }.unwrap();
        let audit = ev.to_audit();
        let en = enrolled(&s, web_kind);
        assert_eq!(reverify(&audit, &en), Ok(()));
        // An old record still verifies against a credential whose counter moved on.
        let moved = Credential {
            sign_count: 50,
            ..en.clone()
        };
        assert_eq!(reverify(&audit, &moved), Ok(()));
        for (key, bad, want) in [
            (
                "action",
                flip(&audit, "action", b'A', b'B'),
                TouchError::Mismatch,
            ),
            (
                "preimage",
                flip(&audit, "preimage", b'0', b'1'),
                TouchError::Mismatch,
            ),
            (
                "signature",
                flip(&audit, "signature", b'A', b'B'),
                TouchError::BadSignature,
            ),
            (
                "auth_data",
                flip(&audit, "auth_data", b'A', b'B'),
                TouchError::Mismatch,
            ),
        ] {
            assert_eq!(reverify(&bad, &en), Err(want), "{key}");
        }
        for (key, val) in [
            ("flags", serde_json::json!(0x41)),
            ("uv", serde_json::json!(false)),
            ("sign_count", serde_json::json!(99)),
        ] {
            let mut v = audit.clone();
            v[key] = val;
            assert_eq!(reverify(&v, &en), Err(TouchError::Mismatch), "{key}");
        }
        let other_rp = Credential {
            rp_id: "other.example".into(),
            ..en.clone()
        };
        assert_eq!(reverify(&audit, &other_rp), Err(TouchError::Mismatch));
        // Another key's credential with this record's id faked in.
        let imposter = Credential {
            id: s.credential_id(),
            ..enrolled(&SoftAuthenticator::new_es256(), web_kind)
        };
        assert_eq!(reverify(&audit, &imposter), Err(TouchError::BadSignature));
        // A different credential id.
        let other = enrolled(&SoftAuthenticator::new_es256(), web_kind);
        assert_eq!(reverify(&audit, &other), Err(TouchError::UnknownCredential));
        let mut missing = audit.clone();
        missing.as_object_mut().unwrap().remove("challenge");
        assert_eq!(reverify(&missing, &en), Err(TouchError::Malformed));
        // The record's kind is a claim: any other value than the enrolled kind is Mismatch.
        for k in ["nope", "fido2", "webauthn"] {
            let mut v = audit.clone();
            v["kind"] = k.into();
            let want = if k == en.kind {
                Ok(())
            } else {
                Err(TouchError::Mismatch)
            };
            assert_eq!(reverify(&v, &en), want, "{k}");
        }
        assert_eq!(
            reverify(&serde_json::json!([]), &en),
            Err(TouchError::Malformed)
        );
    }
}

#[test]
fn reverify_needs_uv_from_the_enrolled_credential() {
    let a = fixture();
    let c = challenge(&a);
    let mut s = SoftAuthenticator::new_es256();
    s.uv = false;
    // A webauthn credential: UV is forced even with consistent flags and uv.
    let v = audit_of(&a, &s.assert_webauthn(RP, ORIGIN, &c));
    assert_eq!(v["uv"], false);
    assert_eq!(
        reverify(&v, &enrolled(&s, true)),
        Err(TouchError::NotVerified)
    );
    // A Deploy-class fido2 record without UV.
    let v = audit_of(&a, &s.assert_ctap(RP, &c));
    assert_eq!(
        reverify(&v, &enrolled(&s, false)),
        Err(TouchError::NotVerified)
    );
    // An unknown class and no UV.
    let action = r#"{"class":"bogus","fields":{},"summary":"x"}"#;
    let mut pre = vec![7u8; 79];
    pre.extend(sha256(action.as_bytes()));
    let c2 = sha256(&pre);
    let mut v = audit_of(&a, &s.assert_ctap(RP, &c2));
    v["action"] = action.into();
    v["preimage"] = hex(&pre).into();
    v["challenge"] = hex(&c2).into();
    assert_eq!(
        reverify(&v, &enrolled(&s, false)),
        Err(TouchError::NotVerified)
    );
    // A low class without UV is fine for a fido2 credential.
    let low = ActionRecord {
        class: TouchClass::EgressExternal,
        ..a.clone()
    };
    let mut ok = audit_of(&low, &s.assert_ctap(RP, &challenge(&low)));
    assert_eq!(reverify(&ok, &enrolled(&s, false)), Ok(()));
    // But the record's own uv claim is not an input: a false one is a Mismatch.
    ok["uv"] = true.into();
    assert_eq!(
        reverify(&ok, &enrolled(&s, false)),
        Err(TouchError::Mismatch)
    );
}

#[test]
fn reverify_checks_rp_origin_type_and_presence() {
    let a = fixture();
    let c = challenge(&a);
    let mut s = SoftAuthenticator::new_es256();
    // authData from another rp id.
    s.rp_override = Some("evil.example".into());
    let v = audit_of(&a, &s.assert_ctap(RP, &c));
    assert_eq!(
        reverify(&v, &enrolled(&s, false)),
        Err(TouchError::Mismatch)
    );
    s.rp_override = None;
    // The webauthn type.
    s.type_override = Some("webauthn.create".into());
    let v = audit_of(&a, &s.assert_webauthn(RP, ORIGIN, &c));
    assert_eq!(
        reverify(&v, &enrolled(&s, true)),
        Err(TouchError::Malformed)
    );
    s.type_override = None;
    // An origin that is not enrolled.
    let v = audit_of(&a, &s.assert_webauthn(RP, ORIGIN, &c));
    assert_eq!(reverify(&v, &enrolled(&s, true)), Ok(()));
    for origins in [vec!["https://other.example".to_string()], vec![]] {
        let en = Credential {
            origins,
            ..enrolled(&s, true)
        };
        assert_eq!(reverify(&v, &en), Err(TouchError::Mismatch));
    }
    // UP cleared and re-signed.
    s.up = false;
    let v = audit_of(&a, &s.assert_ctap(RP, &c));
    assert_eq!(
        reverify(&v, &enrolled(&s, false)),
        Err(TouchError::NotPresent)
    );
    s.up = true;
    // crossOrigin: true, signed by hand with the soft key.
    let (_, pkcs8, _, _) = s.parts();
    let pair = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &pkcs8,
        &ring::rand::SystemRandom::new(),
    )
    .unwrap();
    let Assertion::WebAuthn {
        credential_id,
        auth_data,
        ..
    } = s.assert_webauthn(RP, ORIGIN, &c)
    else {
        unreachable!()
    };
    let cdj = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"{ORIGIN}\",\"crossOrigin\":true}}",
        crate::codec::b64(&c)
    )
    .into_bytes();
    let mut msg = auth_data.clone();
    msg.extend(sha256(&cdj));
    let signature = pair
        .sign(&ring::rand::SystemRandom::new(), &msg)
        .unwrap()
        .as_ref()
        .to_vec();
    let asr = Assertion::WebAuthn {
        credential_id,
        auth_data,
        signature,
        client_data_json: cdj,
        origin: ORIGIN.into(),
    };
    let v = audit_of(&a, &asr);
    assert_eq!(reverify(&v, &enrolled(&s, true)), Err(TouchError::Mismatch));
}

mod app {
    use super::*;
    use crate::app::tests::point;
    use crate::app::{app_credential, app_origin, APP_RP_ID};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    fn app_assertion(origin: &str, a: &ActionRecord) -> (Credential, Assertion) {
        let s = SoftAuthenticator::new_es256();
        let (_, pkcs8, _, _) = s.parts();
        let kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &pkcs8,
            &SystemRandom::new(),
        )
        .unwrap();
        let p = point(&s);
        let cred = app_credential(&p, "dev1", "Pixel", 1000, "2026-12-01T00:00:00Z").unwrap();
        let mut ad = sha256(APP_RP_ID.as_bytes()).to_vec();
        ad.push(0x05);
        ad.extend([0u8; 4]);
        let cdj = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"{origin}\"}}",
            crate::codec::b64(&challenge(a))
        )
        .into_bytes();
        let mut msg = ad.clone();
        msg.extend(sha256(&cdj));
        let sig = kp
            .sign(&SystemRandom::new(), &msg)
            .unwrap()
            .as_ref()
            .to_vec();
        let asr = Assertion::WebAuthn {
            credential_id: cred.id.clone(),
            auth_data: ad,
            signature: sig,
            client_data_json: cdj,
            origin: origin.into(),
        };
        (cred, asr)
    }

    use crate::app::{AppKeyAttestation, KeySecurity};

    fn attested(mut c: Credential, security: KeySecurity, user_auth: bool) -> Credential {
        c.app_attest = Some(AppKeyAttestation {
            security,
            user_auth,
        });
        c
    }

    /// M3: an app key the machine has not attested (no chain, an emulator, a
    /// software keystore) never counts as user verified, whatever its
    /// authData says, and so cannot touch a class that needs UV.
    #[test]
    fn unattested_app_key_has_no_uv() {
        let a = fixture();
        assert!(a.class.needs_uv());
        let (cred, asr) = app_assertion(&app_origin("dev1"), &a);
        assert_eq!(cred.app_attest, None);
        assert_eq!(
            verify(std::slice::from_ref(&cred), &a, &asr, APP_RP_ID, NOW).unwrap_err(),
            TouchError::NotVerified
        );
        let soft = attested(cred.clone(), KeySecurity::Software, true);
        assert_eq!(
            verify(&[soft], &a, &asr, APP_RP_ID, NOW).unwrap_err(),
            TouchError::NotVerified
        );
        // A hardware key that does not need user authentication: no UV.
        let hw = attested(cred.clone(), KeySecurity::Tee, false);
        assert_eq!(
            verify(&[hw], &a, &asr, APP_RP_ID, NOW).unwrap_err(),
            TouchError::NotVerified
        );
        // A class that needs no UV: accepted, recorded without UV.
        let low = action(TouchClass::EgressExternal);
        let (cred, asr) = app_assertion(&app_origin("dev1"), &low);
        let ev = verify(std::slice::from_ref(&cred), &low, &asr, APP_RP_ID, NOW).unwrap();
        assert!(!ev.user_verified);
        let audit = ev.to_audit();
        assert_eq!(audit["uv"], false);
        assert_eq!(reverify(&audit, &cred), Ok(()));
        // A record claiming the UV the authData bit says: not what was verified.
        assert_eq!(
            reverify(&audit_of(&low, &asr), &cred),
            Err(TouchError::Mismatch)
        );
    }

    /// An attested hardware key that needs user authentication: UV as signed.
    #[test]
    fn attested_app_key_has_uv() {
        let a = fixture();
        for sec in [KeySecurity::Tee, KeySecurity::StrongBox] {
            let (cred, asr) = app_assertion(&app_origin("dev1"), &a);
            let cred = attested(cred, sec, true);
            let ev = verify(std::slice::from_ref(&cred), &a, &asr, APP_RP_ID, NOW).unwrap();
            assert!(ev.user_verified);
            assert_eq!(reverify(&audit_of(&a, &asr), &cred), Ok(()));
            // The auditor's anchor without the attestation: UV is not credible.
            let mut bare = cred.clone();
            bare.app_attest = None;
            assert_eq!(
                reverify(&audit_of(&a, &asr), &bare),
                Err(TouchError::NotVerified)
            );
        }
    }

    #[test]
    fn app_assertion_counter_zero_verifies_twice() {
        let a = fixture();
        let (cred, asr) = app_assertion(&app_origin("dev1"), &a);
        let cred = attested(cred, KeySecurity::StrongBox, true);
        for _ in 0..2 {
            let ev = verify(std::slice::from_ref(&cred), &a, &asr, APP_RP_ID, NOW).unwrap();
            assert_eq!(ev.sign_count, 0);
            assert!(ev.user_verified);
            // Audited as the app's touch, not a browser's.
            assert_eq!(ev.via, "app");
            assert_eq!(ev.to_audit()["via"], "app");
        }
    }

    #[test]
    fn app_assertion_wrong_device_origin() {
        let a = fixture();
        let (cred, asr) = app_assertion(&app_origin("dev2"), &a);
        assert_eq!(
            verify(&[cred], &a, &asr, APP_RP_ID, NOW).unwrap_err(),
            TouchError::Mismatch
        );
    }
}
