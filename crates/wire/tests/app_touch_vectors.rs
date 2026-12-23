//! The app touch vectors (CLI-V8): enrolment key bindings, one signed action
//! and the signable charset table. saiife-mobile checks itself against the same
//! file. ECDSA signatures are randomized, so the frozen ones are verified,
//! never regenerated and compared; every deterministic value is recomputed.

use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use saiife_touch::{
    app_credential, app_credential_id, app_origin, challenge, short_code, showable_field,
    showable_name, showable_text, verify, AppKeyAttestation, Assertion, KeySecurity, SignedAction,
    APP_RP_ID,
};
use saiife_wire::b64;
use saiife_wire::frame::TouchProof;
use saiife_wire::pair::{
    key_binding_msg, verify_app_key, verify_read_key, AppKey, ReadKey, APP_KEY_POP_DOMAIN,
    APP_KEY_SIG_DOMAIN, READ_KEY_POP_DOMAIN, READ_KEY_SIG_DOMAIN,
};
use saiife_wire::sig::device_id_of;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const VECTOR: &str = include_str!("vectors/app-touch-v1.json");
const PAIR_ID: &str = "AQIDBAUGBwg";

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_string()
}

fn hx(b: &[u8]) -> String {
    b64::hex(b)
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn pt(v: &Value, k: &str) -> [u8; 65] {
    b64::dec_n::<65>(&s(v, k)).unwrap()
}

/// The record, rebuilt from the vector's action fields.
fn record(a: &Value) -> saiife_touch::ActionRecord {
    saiife_touch::ActionRecord {
        instance_id: unhex(&s(a, "instance_id")).try_into().unwrap(),
        request_id: s(a, "request_id").parse().unwrap(),
        class: saiife_touch::TouchClass::from_name(&s(a, "class")).unwrap(),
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

fn auth_data() -> Vec<u8> {
    let mut a = sha(APP_RP_ID.as_bytes()).to_vec();
    a.push(0x05);
    a.extend_from_slice(&0u32.to_be_bytes());
    a
}

fn client_data_json(challenge: &[u8; 32], device_id: &str) -> String {
    format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"{}\"}}",
        b64::enc(challenge),
        app_origin(device_id)
    )
}

fn signed_bytes(cdj: &str) -> Vec<u8> {
    let mut m = auth_data();
    m.extend_from_slice(&sha(cdj.as_bytes()));
    m
}

#[test]
fn app_touch_enrol_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let e = &v["enrol"];
    let (device_pub, touch_pub, read_pub) =
        (pt(e, "device_pub"), pt(e, "touch_pub"), pt(e, "read_pub"));
    assert_eq!(s(e, "pair_id"), PAIR_ID);
    assert_eq!(s(e, "device_id"), device_id_of(&device_pub));
    assert_eq!(
        s(e, "key_binding_msg_touch_hex"),
        hx(&key_binding_msg(PAIR_ID, &device_pub, &touch_pub))
    );
    assert_eq!(
        s(e, "key_binding_msg_read_hex"),
        hx(&key_binding_msg(PAIR_ID, &device_pub, &read_pub))
    );
    assert_eq!(APP_KEY_POP_DOMAIN, b"saiife-pair-app-key-v1 pop\n");
    assert_eq!(APP_KEY_SIG_DOMAIN, b"saiife-pair-app-key-v1 sig\n");
    assert_eq!(READ_KEY_POP_DOMAIN, b"saiife-pair-read-key-v1 pop\n");
    assert_eq!(READ_KEY_SIG_DOMAIN, b"saiife-pair-read-key-v1 sig\n");
    // The file's domains are the Rust constants, and say what they sign.
    let d = &v["domains"];
    for (k, c) in [
        ("app_key_pop", APP_KEY_POP_DOMAIN),
        ("app_key_sig", APP_KEY_SIG_DOMAIN),
        ("read_key_pop", READ_KEY_POP_DOMAIN),
        ("read_key_sig", READ_KEY_SIG_DOMAIN),
    ] {
        assert_eq!(s(d, k).as_bytes(), c, "{k}");
    }
    assert!(s(d, "note").contains("domain || key_binding_msg"));
    assert!(s(&v, "clock").contains("inject"));
    // The private scalars are the keys the publics belong to.
    for (sk, pk) in [
        ("device_priv_hex", &device_pub),
        ("touch_priv_hex", &touch_pub),
        ("read_priv_hex", &read_pub),
    ] {
        EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &unhex(&s(e, sk)),
            pk,
            &SystemRandom::new(),
        )
        .unwrap_or_else(|_| panic!("{sk} does not match its public key"));
    }
    let app_key: AppKey = serde_json::from_value(e["app_key"].clone()).unwrap();
    assert_eq!(b64::dec(&app_key.public_key).unwrap(), touch_pub);
    assert_eq!(
        b64::dec(&app_key.credential_id).unwrap(),
        app_credential_id(&touch_pub)
    );
    assert_eq!(
        verify_app_key(PAIR_ID, &device_pub, &app_key).unwrap(),
        touch_pub
    );
    let read_key: ReadKey = serde_json::from_value(e["read_key"].clone()).unwrap();
    assert_eq!(b64::dec(&read_key.public_key).unwrap(), read_pub);
    assert_eq!(
        verify_read_key(PAIR_ID, &device_pub, &read_key).unwrap(),
        read_pub
    );
    // Wrong pair id: both bindings fail.
    assert!(verify_app_key("AQIDBAUGBwk", &device_pub, &app_key).is_err());
    assert!(verify_read_key("AQIDBAUGBwk", &device_pub, &read_key).is_err());
}

#[test]
fn app_touch_action_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let t = &v["touch"];
    check_signed_entry(&v, t);
    // A land binds the box's ref, as the daemon sends it.
    let rec = record(&t["action"]);
    assert_eq!(rec.fields["target_ref"], "saiife/box-b12");
    assert_eq!(rec.summary, "land b12: 12 files (+30 -4)");
}

/// The guard approval vector (WYSIWYS): the signed action shows where the
/// call goes and its body whole, and binds the body's hash.
#[test]
fn app_touch_approval_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let t = &v["approval"];
    check_signed_entry(&v, t);
    let rec = record(&t["action"]);
    let f = &rec.fields;
    assert_eq!(f["body"], APPROVAL_BODY);
    assert_eq!(f["body_sha256"], hx(&sha(f["body"].as_bytes())));
    assert_eq!(f["shown"], "all");
    assert!(f["target"].starts_with("POST https://"));
    for k in ["body", "body_sha256", "target", "shown"] {
        assert!(
            s(t, "canonical").contains(&format!("\"{k}\":")),
            "{k} is signed"
        );
    }
    assert!(s(t, "note").contains("body_changed"));
}

/// A guard approval shown in part: every text is showable, but `shown =
/// part` makes it not app-signable; the summary is the daemon's cut of the
/// body, and the hash is the whole body's.
#[test]
fn app_approval_unsignable_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let u = &v["approval_unsignable"];
    let rec = record(&u["action"]);
    assert_eq!(s(u, "canonical"), rec.canonical_action());
    assert_eq!(
        serde_json::from_value::<SignedAction>(u["signed_action"].clone()).unwrap(),
        rec.signed_action()
    );
    let f = &rec.fields;
    assert_eq!(f["shown"], "part");
    assert!(f.iter().all(|(k, v)| showable_name(k) && showable_text(v)));
    assert!(showable_text(&rec.summary));
    assert!(!rec.signable());
    assert_eq!(u["app_signable"], false);
    let body = format!(r#"{{"memo":"{}"}}"#, "x".repeat(600));
    assert_eq!(f["body_sha256"], hx(&sha(body.as_bytes())));
    assert_eq!(
        f["body_summary"],
        saiife_touch::showable_summary(&body, 200)
    );
    assert!(!f.contains_key("body"));
}

/// The crypto of a signed action entry `t` of file `v`: the canonical
/// form, preimage, challenge, short code, client data and the frozen
/// signature, verified by the enrolled touch key.
fn check_signed_entry(v: &Value, t: &Value) {
    let e = &v["enrol"];
    let (device_pub, touch_pub) = (pt(e, "device_pub"), pt(e, "touch_pub"));
    let device_id = device_id_of(&device_pub);
    assert_eq!(s(t, "device_id"), device_id);
    let rec = record(&t["action"]);
    assert_eq!(s(t, "canonical"), rec.canonical_action());
    assert_eq!(s(t, "preimage_hex"), hx(&rec.preimage()));
    let ch = challenge(&rec);
    assert_eq!(s(t, "challenge_hex"), hx(&ch));
    assert_eq!(s(t, "short_code"), short_code(&ch));
    assert_eq!(
        serde_json::from_value::<SignedAction>(t["signed_action"].clone()).unwrap(),
        rec.signed_action()
    );
    assert!(rec.signable());
    assert_eq!(t["app_signable"], true);
    // The clock note: every expires_at is this one, and the checks below
    // inject `now` instead of reading the system time.
    assert_eq!(rec.expires_at, 1_800_000_000);
    assert_eq!(s(t, "origin"), app_origin(&device_id));
    assert_eq!(s(t, "rp_id"), APP_RP_ID);
    assert_eq!(s(t, "auth_data_hex"), hx(&auth_data()));
    assert_eq!(auth_data().len(), 37);
    let cdj = client_data_json(&ch, &device_id);
    assert_eq!(s(t, "client_data_json"), cdj);
    let sb = signed_bytes(&cdj);
    assert_eq!(s(t, "signed_bytes_hex"), hx(&sb));
    assert_eq!(
        s(t, "credential_id"),
        b64::enc(&app_credential_id(&touch_pub))
    );
    let sig = b64::dec(&s(t, "signature")).unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &touch_pub)
        .verify(&sb, &sig)
        .expect("the frozen assertion signature (DER) verifies");

    let proof: TouchProof = serde_json::from_value(t["touch_proof"].clone()).unwrap();
    assert_eq!(proof.request_id, rec.request_id.to_string());
    assert_eq!(proof.request_id, s(&t["action"], "request_id"));
    assert_eq!(proof.credential_id, s(t, "credential_id"));
    assert_eq!(b64::dec(&proof.authenticator_data).unwrap(), auth_data());
    assert_eq!(b64::dec(&proof.client_data_json).unwrap(), cdj.as_bytes());
    assert_eq!(proof.signature, s(t, "signature"));

    // saiife_touch::verify, twice: counter 0 is accepted both times; replay
    // protection is the daemon's single-use challenge spend, never the counter.
    let cred = app_credential(
        &touch_pub,
        &device_id,
        "vector",
        1000,
        "2026-12-01T00:00:00Z",
    )
    .unwrap();
    // As the machine stores it when the key's attestation verified (M3).
    let mut cred = cred;
    cred.app_attest = Some(AppKeyAttestation {
        security: KeySecurity::StrongBox,
        user_auth: true,
    });
    let asr = Assertion::WebAuthn {
        credential_id: b64::dec(&proof.credential_id).unwrap(),
        auth_data: b64::dec(&proof.authenticator_data).unwrap(),
        signature: sig,
        client_data_json: cdj.clone().into_bytes(),
        origin: app_origin(&device_id),
    };
    let now = rec.expires_at - 1000;
    for _ in 0..2 {
        verify(std::slice::from_ref(&cred), &rec, &asr, APP_RP_ID, now).expect("verifies");
    }
    assert!(verify(
        std::slice::from_ref(&cred),
        &rec,
        &asr,
        APP_RP_ID,
        rec.expires_at + 1
    )
    .is_err());
}

/// M4: a land with a cut summary is `shown = part`: not app-signable.
#[test]
fn app_land_part_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let u = &v["land_part"];
    let rec = record(&u["action"]);
    assert_eq!(s(u, "canonical"), rec.canonical_action());
    assert_eq!(
        serde_json::from_value::<SignedAction>(u["signed_action"].clone()).unwrap(),
        rec.signed_action()
    );
    assert_eq!(rec.fields["shown"], "part");
    assert!(showable_text(&rec.summary));
    assert_eq!(rec.summary.chars().count(), 512);
    assert!(rec.summary.ends_with("..."));
    assert!(!rec.signable());
    assert_eq!(u["app_signable"], false);
    // Every other signed land in the file says shown = all.
    for k in ["touch", "unsignable"] {
        assert_eq!(v[k]["action"]["fields"]["shown"], "all", "{k}");
    }
}

/// L19: a non-wide field holding a letter beyond ASCII is not signable.
#[test]
fn app_approval_homoglyph_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let u = &v["approval_homoglyph"];
    let rec = record(&u["action"]);
    assert_eq!(s(u, "canonical"), rec.canonical_action());
    assert_eq!(rec.fields["shown"], "all");
    assert!(rec.fields["target"].contains('\u{131}'));
    assert!(rec.fields.values().all(|t| showable_text(t)));
    assert!(!rec.signable());
    assert_eq!(u["app_signable"], false);
}

/// L19: the per-field table the app checks itself against.
#[test]
fn app_signable_field_table_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let rows = v["signable_field"].as_array().unwrap();
    assert_eq!(rows, &signable_field_rows());
    for r in rows {
        let (k, t) = (s(r, "key"), s(r, "text"));
        assert_eq!(
            showable_field(&k, &t),
            r["ok"].as_bool().unwrap(),
            "{k}: {t:?}"
        );
    }
}

/// M3: the attestation challenge the touch key is made with.
#[test]
fn app_attest_challenge_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let a = &v["attest_challenge"];
    assert_eq!(s(a, "pair_id"), PAIR_ID);
    assert_eq!(s(a, "device_pub"), s(&v["enrol"], "device_pub"));
    let ch = saiife_wire::attest::attestation_challenge(PAIR_ID, &pt(a, "device_pub"));
    assert_eq!(s(a, "challenge_hex"), hx(&ch));
    assert_eq!(
        s(a, "domain").as_bytes(),
        saiife_wire::attest::ATTEST_CHALLENGE_DOMAIN
    );
}

fn signable_field_rows() -> Vec<Value> {
    let rows: [(&str, &str, bool); 15] = [
        ("target", "POST https://api.example.com/v1", true),
        ("target", "POST https://api.exampl\u{131}.com", false),
        ("header.host", "\u{110}omain", false),
        ("service", "caf\u{e9}", false),
        ("diff_sha256", "\u{17f}", false),
        ("body", "caf\u{e9}", true),
        ("body_summary", "caf\u{e9}", true),
        ("input", "caf\u{e9}", false),
        ("input", "git commit -m 'fix: x'", true),
        ("project", "/home/caf\u{e9}", true),
        ("scope", "/home/caf\u{e9}", true),
        ("repo", "caf\u{e9}", true),
        ("param.memo", "caf\u{e9}", true),
        ("paramx", "caf\u{e9}", false),
        ("param.memo", "a\u{202e}b", false),
    ];
    rows.iter()
        .map(|(k, t, ok)| json!({"key": k, "text": t, "ok": ok}))
        .collect()
}

/// Prints the M3/M4/L19 additions (`signable_field`, `attest_challenge`) for
/// the file: `cargo test -p saiife-wire --test app_touch_vectors -- --ignored
/// print_extras --nocapture`.
#[test]
#[ignore = "prints entries for the frozen file"]
fn print_extras() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let dp = pt(&v["enrol"], "device_pub");
    let ch = saiife_wire::attest::attestation_challenge(PAIR_ID, &dp);
    println!(
        "{}",
        ascii_json(&json!({
            "signable_field": signable_field_rows(),
            "attest_challenge": {
                "pair_id": PAIR_ID,
                "device_pub": s(&v["enrol"], "device_pub"),
                "domain": String::from_utf8(saiife_wire::attest::ATTEST_CHALLENGE_DOMAIN.to_vec()).unwrap(),
                "challenge_hex": hx(&ch),
                "note": "The app makes its touch key with setAttestationChallenge(SHA-256(domain || pair_id ASCII || device_pub)) and sends KeyStore.getCertificateChain as app_key.attestation (base64url DER, leaf first).",
            },
        }))
    );
}

/// An action outside the signable set: its canonical form is pinned, and
/// it is not app-signable.
#[test]
fn app_unsignable_action_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let u = &v["unsignable"];
    let rec = record(&u["action"]);
    assert_eq!(s(u, "canonical"), rec.canonical_action());
    assert_eq!(
        serde_json::from_value::<SignedAction>(u["signed_action"].clone()).unwrap(),
        rec.signed_action()
    );
    assert!(!rec.signable());
    assert_eq!(u["app_signable"], false);
    assert!(!showable_text(&rec.summary));
    assert!(u["note"].as_str().is_some());
}

/// The file is pure printable ASCII (plus layout newlines): DEL and every
/// non-ASCII char are `\u` escapes.
#[test]
fn app_touch_vector_file_is_ascii() {
    assert!(VECTOR
        .chars()
        .all(|c| c == '\n' || (' '..='~').contains(&c)));
}

#[test]
fn app_signable_table_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let texts = v["signable_text"].as_array().unwrap();
    assert!(texts.len() >= 30);
    for e in texts {
        let t = e["text"].as_str().unwrap();
        assert_eq!(
            showable_text(t),
            e["ok"].as_bool().unwrap(),
            "{t:?}: {}",
            e["note"]
        );
        assert!(e["note"].as_str().is_some());
    }
    let names = v["signable_name"].as_array().unwrap();
    assert!(names.len() >= 10);
    for e in names {
        let n = e["name"].as_str().unwrap();
        assert_eq!(
            showable_name(n),
            e["ok"].as_bool().unwrap(),
            "{n:?}: {}",
            e["note"]
        );
    }
}

// ---- the generator (kept so the file can be regenerated) ----

fn scalar_of(pkcs8: &[u8]) -> Vec<u8> {
    // ring's P-256 PKCS#8 template: the 32-byte private scalar sits at 36..68.
    pkcs8[36..68].to_vec()
}

/// Regenerates `vectors/app-touch-v1.json` (new random keys and signatures):
/// `cargo test -p saiife-wire --test app_touch_vectors -- --ignored generate --nocapture`
/// prints the JSON; paste it over the file. The checks above then pin it.
#[test]
#[ignore = "prints a fresh vector file; the frozen file is not regenerated by a normal run"]
fn generate() {
    let rng = SystemRandom::new();
    let mk = |alg| {
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let p8 = doc.as_ref().to_vec();
        (EcdsaKeyPair::from_pkcs8(alg, &p8, &rng).unwrap(), p8)
    };
    let (device, device_p8) = mk(&ECDSA_P256_SHA256_FIXED_SIGNING);
    let (touch, touch_p8) = mk(&ECDSA_P256_SHA256_ASN1_SIGNING);
    let (read, read_p8) = mk(&ECDSA_P256_SHA256_FIXED_SIGNING);
    let pub65 = |k: &EcdsaKeyPair| -> [u8; 65] { k.public_key().as_ref().try_into().unwrap() };
    let (dp, tp, rp) = (pub65(&device), pub65(&touch), pub65(&read));
    let sign_raw = |k: &EcdsaKeyPair, d: &[u8], m: &[u8]| {
        b64::enc(k.sign(&rng, &[d, m].concat()).unwrap().as_ref())
    };
    let mt = key_binding_msg(PAIR_ID, &dp, &tp);
    let mr = key_binding_msg(PAIR_ID, &dp, &rp);
    let app_key = AppKey {
        public_key: b64::enc(&tp),
        credential_id: b64::enc(&app_credential_id(&tp)),
        pop_sig: sign_raw(&touch, APP_KEY_POP_DOMAIN, &mt),
        device_sig: sign_raw(&device, APP_KEY_SIG_DOMAIN, &mt),
        attestation: vec![],
        apple_attest: None,
    };
    let read_key = ReadKey {
        public_key: b64::enc(&rp),
        pop_sig: sign_raw(&read, READ_KEY_POP_DOMAIN, &mr),
        device_sig: sign_raw(&device, READ_KEY_SIG_DOMAIN, &mr),
    };
    let device_id = device_id_of(&dp);
    let acts = action_entries(&touch, &device_id);
    let utf8 = |d: &[u8]| String::from_utf8(d.to_vec()).unwrap();

    let texts: Vec<(String, bool, &str)> = vec![
        (
            "Land 12 files into main".into(),
            true,
            "printable ASCII with single inner spaces",
        ),
        ("caf\u{e9}".into(), true, "Latin-1 letter, NFC"),
        (
            "\u{141}\u{f3}d\u{17a}".into(),
            true,
            "Latin Extended-A and Latin-1 mix",
        ),
        (
            "\u{c0}\u{ff}\u{100}\u{17f}".into(),
            true,
            "range ends: U+00C0, U+00FF, U+0100, U+017F",
        ),
        ("a-b_c/d:e".into(), true, "ASCII punctuation"),
        (String::new(), true, "the empty text is allowed"),
        ("a".repeat(512), true, "exactly 512 chars"),
        ("a".repeat(513), false, "513 chars: too long"),
        (" a".into(), false, "leading space"),
        ("a ".into(), false, "trailing space"),
        ("a  b".into(), false, "double space"),
        (" ".into(), false, "a lone space is leading and trailing"),
        (
            "a\u{d7}b".into(),
            false,
            "multiplication sign U+00D7 is excluded",
        ),
        ("a\u{f7}b".into(), false, "division sign U+00F7 is excluded"),
        ("main \u{2190} feature".into(), false, "arrow"),
        ("\u{20ac}5".into(), false, "euro sign"),
        (
            "\u{180}".into(),
            false,
            "U+0180 is outside Latin Extended-A",
        ),
        ("a\u{202e}b".into(), false, "bidi override"),
        ("a\u{200d}b".into(), false, "zero width joiner"),
        ("e\u{301}".into(), false, "combining mark (not NFC)"),
        ("a\u{a0}b".into(), false, "no-break space"),
        ("a\tb".into(), false, "tab"),
        ("a\nb".into(), false, "newline"),
        ("\u{7f}".into(), false, "DEL"),
        ("\u{ff21}".into(), false, "fullwidth A"),
        ("\u{1d400}".into(), false, "mathematical bold A (astral)"),
        ("\u{5d0}".into(), false, "Hebrew letter (RTL)"),
        ("\u{416}".into(), false, "Cyrillic letter"),
        ("\u{fe0f}".into(), false, "variation selector"),
        ("\u{1f600}".into(), false, "emoji (astral)"),
        ("a\u{0}b".into(), false, "NUL"),
        ("\u{9f}".into(), false, "C1 control U+009F"),
        ("\u{a0}".into(), false, "no-break space alone"),
        (
            "A\u{300}".into(),
            false,
            "A + combining grave: decomposed, not NFC",
        ),
    ];
    let names: Vec<(String, bool, &str)> = vec![
        ("secret:sensitive".into(), true, "class name"),
        ("body_sha256".into(), true, "field key"),
        ("a.b-c".into(), true, "dot and dash"),
        ("a".repeat(64), true, "64 chars"),
        ("a".repeat(65), false, "65 chars"),
        ("Land".into(), false, "uppercase"),
        (String::new(), false, "empty"),
        ("\u{e9}".into(), false, "non-ASCII"),
        ("a b".into(), false, "space"),
        ("a/b".into(), false, "slash"),
        ("a\n".into(), false, "newline"),
    ];
    let v = json!({
        "comment": "app touch vectors v1 (CLI-V8). P-256 keys are given as private scalars (hex) and uncompressed publics (b64u). Signatures are frozen (ECDSA is randomized): verify them, never compare. touch pop_sig and the assertion signature are DER; device_sig and read-key sigs are raw r||s 64.",
        "clock": "Every expires_at here is 1800000000 (2027-01-15). A consumer must inject its clock (now < expires_at, e.g. now = expires_at - 1000) and never read the system time, so the vectors keep verifying after that date.",
        "domains": {
            "app_key_pop": utf8(APP_KEY_POP_DOMAIN),
            "app_key_sig": utf8(APP_KEY_SIG_DOMAIN),
            "read_key_pop": utf8(READ_KEY_POP_DOMAIN),
            "read_key_sig": utf8(READ_KEY_SIG_DOMAIN),
            "note": "Each pop_sig and device_sig signs the bytes domain || key_binding_msg (the domain string's UTF-8 bytes, newline included, then key_binding_msg_*_hex). app_key.pop_sig: the touch key, DER. app_key.device_sig: the device key, raw r||s. read_key.pop_sig: the read key, raw r||s. read_key.device_sig: the device key, raw r||s.",
        },
        "enrol": {
            "pair_id": PAIR_ID,
            "device_priv_hex": hx(&scalar_of(&device_p8)),
            "touch_priv_hex": hx(&scalar_of(&touch_p8)),
            "read_priv_hex": hx(&scalar_of(&read_p8)),
            "device_pub": b64::enc(&dp),
            "touch_pub": b64::enc(&tp),
            "read_pub": b64::enc(&rp),
            "device_id": device_id,
            "key_binding_msg_touch_hex": hx(&mt),
            "key_binding_msg_read_hex": hx(&mr),
            "app_key": app_key,
            "read_key": read_key,
        },
        "touch": acts["touch"],
        "unsignable": acts["unsignable"],
        "approval": acts["approval"],
        "approval_unsignable": acts["approval_unsignable"],
        "signable_text": texts.iter().map(|(t, ok, n)| json!({"text": t, "ok": ok, "note": n})).collect::<Vec<_>>(),
        "signable_name": names.iter().map(|(t, ok, n)| json!({"name": t, "ok": ok, "note": n})).collect::<Vec<_>>(),
    });
    println!("{}", ascii_json(&v));
}

/// Pure printable ASCII: every char outside U+0020..U+007E (DEL and
/// non-ASCII) is escaped; the only raw newlines are the layout's.
fn ascii_json(v: &Value) -> String {
    let mut out = String::new();
    for c in serde_json::to_string_pretty(v).unwrap().chars() {
        if c == '\n' || (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let mut b = [0u16; 2];
            for u in c.encode_utf16(&mut b) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

/// A land as the daemon binds it (`box_land::fields`): the box's ref
/// `saiife/box-<id>` is the target, never the base branch.
fn land_action() -> Value {
    json!({
        "instance_id": "000102030405060708090a0b0c0d0e0f",
        "request_id": "42",
        "class": "land",
        "summary": "land b12: 12 files (+30 -4)",
        "fields": {
            "repo": "saiife-cli",
            "base_commit": "0123456789abcdef0123456789abcdef01234567",
            "target_ref": "saiife/box-b12",
            "diff_sha256": hx(&sha(b"diff")),
            "shown": "all",
        },
        "nonce": hx(&std::array::from_fn::<u8, 32, _>(|i| 0xa0 + i as u8)),
        "expires_at": 1_800_000_000u64,
    })
}

/// A land whose summary has a char outside the signable set.
fn unsignable_land_action() -> Value {
    json!({
        "instance_id": "000102030405060708090a0b0c0d0e0f",
        "request_id": "43",
        "class": "land",
        "summary": "land main \u{2190} feature",
        "fields": {
            "repo": "saiife-cli",
            "target_ref": "saiife/box-b13",
            "shown": "all",
        },
        "nonce": hx(&[0xb0; 32]),
        "expires_at": 1_800_000_000u64,
    })
}

/// A land whose summary the daemon cut (M4): `shown = part`, so never
/// app-signable even though every text is showable.
fn land_part_action() -> Value {
    let long = format!("land b14: 2 files (+2 -0); flagged: {}", "d".repeat(512));
    let cut: String = long.chars().take(509).collect::<String>() + "...";
    json!({
        "instance_id": "000102030405060708090a0b0c0d0e0f",
        "request_id": "44",
        "class": "land",
        "summary": cut,
        "fields": {
            "repo": "saiife-cli",
            "base_commit": "0123456789abcdef0123456789abcdef01234567",
            "target_ref": "saiife/box-b14",
            "diff_sha256": hx(&sha(b"diff14")),
            "shown": "part",
        },
        "nonce": hx(&[0xb4; 32]),
        "expires_at": 1_800_000_000u64,
    })
}

/// A guard approval whose target holds U+0131 (dotless i): a showable text,
/// but a non-wide field must be ASCII (L19), so not app-signable.
fn approval_homoglyph_action() -> Value {
    let mut a = approval_action();
    a["request_id"] = "9".into();
    a["nonce"] = hx(&[0xc9; 32]).into();
    a["fields"]["target"] = "POST https://api.str\u{131}pe.com/v1/refunds".into();
    a
}

/// The body of the approval vector, and the SHA-256 of its bytes.
const APPROVAL_BODY: &str = r#"{"amount":1250,"charge":"ch_1"}"#;

/// A guard approval (a connector call) as the daemon binds it
/// (`approvals::action_record`): what it sends is shown (`target`, the
/// `body` whole, the params) and the exact body's hash is bound.
fn approval_action() -> Value {
    json!({
        "instance_id": "000102030405060708090a0b0c0d0e0f",
        "request_id": "7",
        "class": "deploy",
        "summary": "#7 stripe refunds.create",
        "fields": {
            "type": "connector",
            "project": "/home/dev/shop",
            "service": "stripe",
            "operation": "refunds.create",
            "capability": "refunds:write",
            "env": "prod",
            "amount": "1250 EUR",
            "param.charge": "ch_1",
            "target": "POST https://api.stripe.com/v1/refunds",
            "header.idempotency-key": "k-7",
            "body": APPROVAL_BODY,
            "body_sha256": hx(&sha(APPROVAL_BODY.as_bytes())),
            "body_truncated": "false",
            "shown": "all",
        },
        "nonce": hx(&[0xc0; 32]),
        "expires_at": 1_800_000_000u64,
    })
}

/// A guard approval whose body is too long for one field: a cut summary
/// and the whole body's hash, `shown = part`, not app-signable.
fn approval_part_action() -> Value {
    let body = format!(r#"{{"memo":"{}"}}"#, "x".repeat(600));
    let summary = format!(r#"{{"memo":"{}..."#, "x".repeat(200 - 3 - 9));
    json!({
        "instance_id": "000102030405060708090a0b0c0d0e0f",
        "request_id": "8",
        "class": "deploy",
        "summary": "#8 stripe refunds.create",
        "fields": {
            "type": "connector",
            "project": "/home/dev/shop",
            "service": "stripe",
            "operation": "refunds.create",
            "target": "POST https://api.stripe.com/v1/refunds",
            "body_summary": summary,
            "body_sha256": hx(&sha(body.as_bytes())),
            "body_truncated": "false",
            "shown": "part",
        },
        "nonce": hx(&[0xd0; 32]),
        "expires_at": 1_800_000_000u64,
    })
}

/// The signed entry of `action` (a touch by `touch` from `device_id`).
fn signed_entry(touch: &EcdsaKeyPair, device_id: &str, action: Value, note: &str) -> Value {
    let rng = SystemRandom::new();
    let rec = record(&action);
    let ch = challenge(&rec);
    let cdj = client_data_json(&ch, device_id);
    let sb = signed_bytes(&cdj);
    let sig = b64::enc(touch.sign(&rng, &sb).unwrap().as_ref());
    let mut tp = [0u8; 65];
    tp.copy_from_slice(touch.public_key().as_ref());
    let cid = b64::enc(&app_credential_id(&tp));
    json!({
        "device_id": device_id,
        "rp_id": APP_RP_ID,
        "origin": app_origin(device_id),
        "action": action,
        "canonical": rec.canonical_action(),
        "preimage_hex": hx(&rec.preimage()),
        "challenge_hex": hx(&ch),
        "short_code": short_code(&ch),
        "signed_action": rec.signed_action(),
        "auth_data_hex": hx(&auth_data()),
        "client_data_json": cdj,
        "signed_bytes_hex": hx(&sb),
        "signature": sig,
        "credential_id": cid,
        "touch_proof": TouchProof {
            request_id: rec.request_id.to_string(),
            credential_id: cid.clone(),
            authenticator_data: b64::enc(&auth_data()),
            client_data_json: b64::enc(cdj.as_bytes()),
            signature: sig.clone(),
        },
        "app_signable": rec.signable(),
        "note": note,
    })
}

/// The unsigned entry of an action the app must not sign.
fn unsigned_entry(action: Value, note: &str) -> Value {
    let rec = record(&action);
    json!({
        "action": action,
        "canonical": rec.canonical_action(),
        "signed_action": rec.signed_action(),
        "app_signable": rec.signable(),
        "note": note,
    })
}

/// Every action entry of the file, signed by `touch`.
fn action_entries(touch: &EcdsaKeyPair, device_id: &str) -> Value {
    json!({
        "touch": signed_entry(touch, device_id, land_action(), "authData counter is always 0 (StrongBox/TEE keys do not count). The daemon accepts this assertion every time it is verified; replay protection is the daemon's single-use challenge (nonce spend), expiry and epoch, never the counter. Verify with now < expires_at."),
        "unsignable": unsigned_entry(unsignable_land_action(), "The summary holds U+2190 (an arrow), outside the signable text set: the daemon sends app_signable false, the app must not sign it, and the daemon refuses an app-key touch for it (touch_not_signable). The machine and the web Workspace still approve it."),
        "approval": signed_entry(touch, device_id, approval_action(), "A guard approval (approval.approve of a connector call). The app shows every field: target is where it goes, body the exact body (masked as the approver sees it) whole, body_sha256 the SHA-256 of the bytes that will be sent; header.* and param.* what goes with it. shown = all: the fields show the whole call. The daemon sends only bytes that hash to body_sha256 (else body_changed)."),
        "land_part": unsigned_entry(land_part_action(), "A land whose summary the daemon cut at 512 chars (a long path pushed the rest past the cut): shown = part. Only shown = all is app-signable (an allowlist): the daemon sends app_signable false and refuses an app-key touch (touch_not_signable); the machine or the web Workspace approves it."),
        "approval_homoglyph": unsigned_entry(approval_homoglyph_action(), "A guard approval whose target holds U+0131 (dotless i). Every text is in the signable set, but only body, body_summary, input, project, scope, repo and param.* may hold letters beyond ASCII; every other field value is printable ASCII. So app_signable is false."),
        "approval_unsignable": unsigned_entry(approval_part_action(), "A guard approval whose body cannot be shown whole (over 512 chars, or chars outside the signable set): body_summary is a showable cut of it, body_sha256 the whole body's hash, and shown = part. An action with shown = part is never app-signable even though every text is showable: the daemon sends app_signable false and refuses an app-key touch (touch_not_signable); the app sends the approver to the web Workspace or the machine."),
    })
}

/// Regenerates the action entries only (`touch`, `unsignable`, `approval`,
/// `approval_unsignable`), signed with the file's frozen touch key, so the
/// enrolment entries stay byte-stable:
/// `cargo test -p saiife-wire --test app_touch_vectors -- --ignored regenerate_actions --nocapture`
/// prints them; put each over the file's entry of the same name.
#[test]
#[ignore = "prints fresh action entries; the frozen file is not regenerated by a normal run"]
fn regenerate_actions() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let e = &v["enrol"];
    let touch = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &unhex(&s(e, "touch_priv_hex")),
        &pt(e, "touch_pub"),
        &SystemRandom::new(),
    )
    .unwrap();
    println!(
        "{}",
        ascii_json(&action_entries(&touch, &s(e, "device_id")))
    );
}
