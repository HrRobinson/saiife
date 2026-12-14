//! Signed image manifests (plan 52, R52-7, D52-1): a detached ed25519
//! signature over the canonical JSON of a manifest with `signature: null`,
//! stored as `ed25519:<key id>:<base64 signature>`. Both functions are pure;
//! which keys are trusted is policy (plan 53).

use super::Manifest;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value;

/// Why a manifest did not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// No signature.
    Unsigned,
    /// The signature is not `ed25519:<16 hex>:<base64 of 64 bytes>`.
    Malformed,
    /// Signed by a key that is not trusted (its key id).
    UnknownKey(String),
    /// A trusted key's signature does not match the manifest (its key id).
    BadSignature(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::Unsigned => write!(f, "the image manifest is not signed"),
            SignError::Malformed => write!(f, "the image manifest signature is malformed"),
            SignError::UnknownKey(id) => {
                write!(f, "the image is signed by an untrusted key {id}")
            }
            SignError::BadSignature(id) => {
                write!(f, "the image manifest signature of key {id} does not match")
            }
        }
    }
}

impl std::error::Error for SignError {}

fn write_sorted(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend(serde_json::to_vec(k).expect("string serializes"));
                out.push(b':');
                write_sorted(val, out);
            }
            out.push(b'}');
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, val) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_sorted(val, out);
            }
            out.push(b']');
        }
        scalar => out.extend(serde_json::to_vec(scalar).expect("scalar serializes")),
    }
}

/// The bytes that are signed: the manifest with `signature: null`, object
/// keys sorted by an explicit recursive sort (independent of the map type
/// `serde_json` is built with), no whitespace.
pub fn canonical(m: &Manifest) -> Vec<u8> {
    let mut v = serde_json::to_value(m).expect("manifest serializes");
    if let Value::Object(o) = &mut v {
        o.insert("signature".into(), Value::Null);
    }
    let mut out = Vec::new();
    write_sorted(&v, &mut out);
    out
}

/// The first 8 bytes of sha256(public key), 16 lowercase hex.
pub fn key_id(public: &[u8; 32]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, public);
    d.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// The public key of a seed.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Signs `m` with the key of `seed`, setting `m.signature`.
pub fn sign(m: &mut Manifest, seed: &[u8; 32]) {
    let key = SigningKey::from_bytes(seed);
    let id = key_id(&key.verifying_key().to_bytes());
    let sig = key.sign(&canonical(m));
    m.signature = Some(format!("ed25519:{id}:{}", STANDARD.encode(sig.to_bytes())));
}

fn is_key_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Verifies `m` against the trusted public keys; returns the signing key's id.
pub fn verify(m: &Manifest, trusted: &[[u8; 32]]) -> Result<String, SignError> {
    let text = m.signature.as_deref().ok_or(SignError::Unsigned)?;
    let mut parts = text.split(':');
    let (Some("ed25519"), Some(id), Some(b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(SignError::Malformed);
    };
    if !is_key_id(id) {
        return Err(SignError::Malformed);
    }
    let raw = STANDARD.decode(b64).map_err(|_| SignError::Malformed)?;
    let raw: [u8; 64] = raw.try_into().map_err(|_| SignError::Malformed)?;
    let sig = Signature::from_bytes(&raw);
    let Some(public) = trusted.iter().find(|k| key_id(k) == id) else {
        return Err(SignError::UnknownKey(id.to_string()));
    };
    let key =
        VerifyingKey::from_bytes(public).map_err(|_| SignError::BadSignature(id.to_string()))?;
    key.verify_strict(&canonical(m), &sig)
        .map_err(|_| SignError::BadSignature(id.to_string()))?;
    Ok(id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::tests::manifest_for;

    const SEED: [u8; 32] = [7u8; 32];

    fn m() -> Manifest {
        manifest_for(&"a".repeat(64))
    }

    #[test]
    fn sign_then_verify() {
        let mut m = m();
        sign(&mut m, &SEED);
        let public = public_key(&SEED);
        let id = verify(&m, &[public]).unwrap();
        assert_eq!(id, key_id(&public));
        assert!(m.signature.unwrap().starts_with(&format!("ed25519:{id}:")));
    }

    #[test]
    fn unsigned_refused() {
        assert_eq!(verify(&m(), &[public_key(&SEED)]), Err(SignError::Unsigned));
    }

    #[test]
    fn unknown_key_refused() {
        let mut m = m();
        sign(&mut m, &SEED);
        let other = public_key(&[9u8; 32]);
        assert_eq!(
            verify(&m, &[other]),
            Err(SignError::UnknownKey(key_id(&public_key(&SEED))))
        );
        assert!(matches!(verify(&m, &[]), Err(SignError::UnknownKey(_))));
    }

    #[test]
    fn tampered_manifest_refused() {
        let public = public_key(&SEED);
        let mut signed = m();
        sign(&mut signed, &SEED);
        let mut t = signed.clone();
        t.sha256 = "b".repeat(64);
        assert_eq!(
            verify(&t, &[public]),
            Err(SignError::BadSignature(key_id(&public)))
        );
        // Reordering keys in the JSON text changes no canonical byte.
        let value: Value = serde_json::from_str(&signed.to_json()).unwrap();
        let Value::Object(o) = value else { panic!() };
        let mut keys: Vec<&String> = o.keys().collect();
        keys.reverse();
        let text = format!(
            "{{{}}}",
            keys.iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), o[*k]))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_ne!(text, signed.to_json());
        let re: Manifest = serde_json::from_str(&text).unwrap();
        assert_eq!(canonical(&re), canonical(&signed));
        assert_eq!(verify(&re, &[public]), Ok(key_id(&public)));
        // Reordering capabilities (an array) does change them.
        let mut a = m();
        a.capabilities = vec!["claude_managed_settings".into(), "x".into()];
        let mut b = a.clone();
        b.capabilities.reverse();
        assert_ne!(canonical(&a), canonical(&b));
    }

    #[test]
    fn malformed_signature_refused() {
        let public = public_key(&SEED);
        let good = {
            let mut m = m();
            sign(&mut m, &SEED);
            m.signature.unwrap()
        };
        let b64 = good.rsplit(':').next().unwrap().to_string();
        for bad in [
            format!("ed25519:zz:{b64}"),
            format!("ed25519:{}", key_id(&public)),
            "ed25519".to_string(),
            format!("rsa:{}:{b64}", key_id(&public)),
            format!("ed25519:{}:{b64}:x", key_id(&public)),
            format!("ed25519:{}:AAAA", key_id(&public)),
            format!("ed25519:{}:!!!", key_id(&public)),
            format!("ed25519:{}:{b64}", key_id(&public).to_uppercase()),
            String::new(),
        ] {
            let mut m = m();
            m.signature = Some(bad.clone());
            assert_eq!(verify(&m, &[public]), Err(SignError::Malformed), "{bad}");
        }
    }

    /// Made by the first releases (ed25519-dalek 2.2) over [`EXPECTED`]
    /// with the throwaway [`SEED`]: still verifies, and is still what
    /// signing gives.
    const OLD_SIGNATURE: &str = "ed25519:fe812c12f3ab4ce6:+u32+pitggvoyU5748d9OjlESemqQ5Atf/bmvHDOLTCjfO2dmsAEOeMe1tH01DEBrFxZceiuevTVbMxFMqSWDw==";

    #[test]
    fn a_signature_of_the_old_version_verifies() {
        let public = public_key(&SEED);
        let mut old = m();
        assert_eq!(canonical(&old), EXPECTED.trim_end().as_bytes());
        let mut again = m();
        sign(&mut again, &SEED);
        assert_eq!(again.signature.as_deref(), Some(OLD_SIGNATURE));
        old.signature = Some(OLD_SIGNATURE.into());
        assert_eq!(verify(&old, &[public]), Ok(key_id(&public)));
    }

    /// The expected bytes are also asserted by the CLI test, where
    /// `serde_json/preserve_order` is unified on.
    pub const EXPECTED: &str = include_str!("../../tests/fixtures/canonical-manifest.json");

    #[test]
    fn canonical_is_stable() {
        let bytes = canonical(&manifest_for(&"a".repeat(64)));
        assert_eq!(String::from_utf8(bytes).unwrap(), EXPECTED.trim_end());
    }
}
