//! Signatures made by the first releases (ed25519-dalek 2.2) must keep
//! verifying, and what they refused must stay refused. The values below were
//! written by that version with the throwaway seed `00 01 .. 1f`.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
#[cfg(unix)]
use saiife_audit::sign::AuditKey;
use saiife_audit::sign::{checkpoint_message, fingerprint_of, key_rotate_message, verify_b64};

const SPKI: &str = "ed25519:MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
const FINGERPRINT: &str =
    "ed25519:56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c";
const CHECKPOINT_SIG: &str =
    "P6LnwefrZ4z/vD/ooxAJsTPDU4AuuPxKP47i9bFS9ze3aSeg8i6GPtWrmCQHijGuur4BiAbJ0epQEgCalsLXCw==";
const ROTATE_SIG: &str =
    "dCTXKPQem4hDdBS2aR7FZisQUSXnYGhimJRqqdpgO7NcL/nm2sXVTZf0ErXc0fUWNWMPShmdj+dT80cFceOFBg==";

fn checkpoint() -> String {
    checkpoint_message(
        &"a".repeat(64),
        42,
        &"b".repeat(64),
        "2026-11-03T09:10:00.000Z",
    )
}

fn rotate() -> String {
    key_rotate_message(
        &"a".repeat(64),
        43,
        &"c".repeat(64),
        SPKI,
        "2026-11-03T09:11:00.000Z",
    )
}

fn spki_of(public: &[u8; 32]) -> String {
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(public);
    format!("ed25519:{}", B64.encode(der))
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn signatures_of_the_old_version_verify() {
    assert!(verify_b64(SPKI, checkpoint().as_bytes(), CHECKPOINT_SIG));
    assert!(verify_b64(SPKI, rotate().as_bytes(), ROTATE_SIG));
    assert_eq!(fingerprint_of(SPKI).as_deref(), Some(FINGERPRINT));
    // Not each other's.
    assert!(!verify_b64(SPKI, rotate().as_bytes(), CHECKPOINT_SIG));
}

/// The key file of an old installation gives the same key, and the same
/// message the same signature (Ed25519 is deterministic).
#[cfg(unix)]
#[test]
fn an_old_key_file_signs_the_same() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("state/keys");
    std::fs::create_dir_all(&keys).unwrap();
    for d in [dir.path().join("state"), keys.clone()] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = keys.join("audit.ed25519");
    let seed: Vec<u8> = (0u8..32).collect();
    std::fs::write(&path, seed).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (key, created) = AuditKey::load_or_create(&path).unwrap();
    assert!(!created);
    assert_eq!(key.spki(), SPKI);
    assert_eq!(key.fingerprint(), FINGERPRINT);
    assert_eq!(key.sign_b64(checkpoint().as_bytes()), CHECKPOINT_SIG);
    assert_eq!(key.sign_b64(rotate().as_bytes()), ROTATE_SIG);
}

/// Strict verification: a changed bit, `S + L` (malleable), and small-order
/// or non-canonical points as the key or as `R` are all refused.
#[test]
fn what_the_old_version_refused_stays_refused() {
    let msg = checkpoint();
    let good = B64.decode(CHECKPOINT_SIG).unwrap();
    for i in [0, 31, 32, 63] {
        let mut bad = good.clone();
        bad[i] ^= 1;
        assert!(
            !verify_b64(SPKI, msg.as_bytes(), &B64.encode(bad)),
            "byte {i}"
        );
    }
    // The group order L, little-endian.
    let l = hex32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut malleable = good.clone();
    let mut carry = 0u16;
    for (s, l) in malleable[32..].iter_mut().zip(l) {
        let t = u16::from(*s) + u16::from(l) + carry;
        *s = t as u8;
        carry = t >> 8;
    }
    assert_eq!(carry, 0);
    assert!(!verify_b64(SPKI, msg.as_bytes(), &B64.encode(malleable)));
    let weak = [
        // The eight small-order points.
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        // Non-canonical encodings of some of them.
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ]
    .map(hex32);
    for key in &weak {
        for r in &weak {
            // S = 0: without the strict checks, R + kA = 0 holds for some.
            let mut sig = r.to_vec();
            sig.extend([0u8; 32]);
            assert!(!verify_b64(
                &spki_of(key),
                msg.as_bytes(),
                &B64.encode(&sig)
            ));
            sig[32..].copy_from_slice(&good[32..]);
            assert!(!verify_b64(SPKI, msg.as_bytes(), &B64.encode(&sig)));
        }
    }
}
