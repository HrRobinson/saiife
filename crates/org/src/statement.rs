//! The signed org statement, its canonical bytes and its touch challenge.

use crate::error::OrgError;
use crate::state::{Kind, OrgState};
use ring::digest;
use saiife_touch::Assertion;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write as _;

const DOMAIN: &[u8] = b"saiife-org-v1";

/// base64url (no padding) for `#[serde(with = "b64")]`.
pub(crate) mod b64 {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        URL_SAFE_NO_PAD.decode(s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub org: String,
    pub seq: u64,
    /// `sha256:<hex>`, empty at seq 0.
    pub prev: String,
    pub kind: Kind,
    pub state: OrgState,
    pub issued_at: u64,
    pub valid_from: u64,
    pub valid_until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OrgSig {
    Touch {
        member: String,
        assertion: Assertion,
    },
    Recovery {
        /// ASN.1 DER ECDSA P-256 SHA-256.
        #[serde(with = "b64")]
        signature: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStatement {
    pub statement: Statement,
    pub sigs: Vec<OrgSig>,
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// Compact JSON with object keys sorted, whatever serde_json's map type is.
fn write_sorted(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_sorted(&m[k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_sorted(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

impl Statement {
    /// Refuses what `preimage` cannot encode. Verifiers call this first.
    pub fn check(&self) -> Result<(), OrgError> {
        if self.org.len() > u16::MAX as usize {
            return Err(OrgError::Malformed);
        }
        Ok(())
    }

    /// Compact JSON, sorted keys, members sorted by id.
    pub fn canonical(&self) -> String {
        let mut s = self.clone();
        s.state.members.sort_by(|a, b| a.id.cmp(&b.id));
        let v = serde_json::to_value(&s).expect("plain data always serialises");
        let mut out = String::new();
        write_sorted(&v, &mut out);
        out
    }

    /// `sha256:` plus lowercase hex of SHA-256 over the canonical form.
    pub fn hash(&self) -> String {
        format!("sha256:{}", hex(&sha256(self.canonical().as_bytes())))
    }

    /// `saiife-org-v1` || org (u16 BE length + utf8) || seq (u64 BE) || SHA-256(canonical).
    /// `Malformed` when `check` fails (an org id over 65535 bytes, as an
    /// untrusted hub proposal may carry).
    pub fn preimage(&self) -> Result<Vec<u8>, OrgError> {
        self.check()?;
        let org = self.org.as_bytes();
        let len = u16::try_from(org.len()).map_err(|_| OrgError::Malformed)?;
        let mut p = Vec::with_capacity(DOMAIN.len() + 2 + org.len() + 8 + 32);
        p.extend_from_slice(DOMAIN);
        p.extend_from_slice(&len.to_be_bytes());
        p.extend_from_slice(org);
        p.extend_from_slice(&self.seq.to_be_bytes());
        p.extend_from_slice(&sha256(self.canonical().as_bytes()));
        Ok(p)
    }

    /// What every signer's touch is bound to (`Malformed` as `preimage`).
    pub fn challenge(&self) -> Result<[u8; 32], OrgError> {
        Ok(sha256(&self.preimage()?))
    }

    /// The six-digit code both screens show (`Malformed` as `preimage`).
    ///
    /// UX only; it never carries trust: an attacker who sees the statement
    /// first can grind it in under a second. Trust comes from
    /// `pin::fingerprint`, read from the admin's own CLI or app, never from
    /// the Workspace or any page the hub serves.
    pub fn short_code(&self) -> Result<String, OrgError> {
        Ok(saiife_touch::short_code(&self.challenge()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Member, Role};

    fn fixed() -> Statement {
        Statement {
            org: "org_t".into(),
            seq: 1,
            prev: String::new(),
            kind: Kind::Root,
            state: OrgState {
                root_threshold: 1,
                policy_threshold: 1,
                members: vec![Member {
                    id: "m_owner".into(),
                    name: "Owner".into(),
                    role: Role::Owner,
                    credentials: vec![],
                    device_keys: vec![],
                }],
                recovery_pub: "AA".into(),
                policy_sha256: None,
                audit_key: None,
            },
            issued_at: 100,
            valid_from: 100,
            valid_until: 200,
        }
    }

    #[test]
    fn canonical_is_pinned() {
        assert_eq!(
            fixed().canonical(),
            r#"{"issued_at":100,"kind":"root","org":"org_t","prev":"","seq":1,"state":{"audit_key":null,"members":[{"credentials":[],"device_keys":[],"id":"m_owner","name":"Owner","role":"owner"}],"policy_sha256":null,"policy_threshold":1,"recovery_pub":"AA","root_threshold":1},"valid_from":100,"valid_until":200}"#
        );
    }

    #[test]
    fn preimage_layout() {
        let p = fixed().preimage().unwrap();
        assert_eq!(p.len(), 13 + 2 + 5 + 8 + 32);
        assert!(p.starts_with(b"saiife-org-v1"));
        assert_eq!(&p[13..15], &[0, 5]);
        assert_eq!(&p[15..20], b"org_t");
        assert_eq!(&p[20..28], &1u64.to_be_bytes());
        assert_eq!(p[28..], sha256(fixed().canonical().as_bytes()));
        assert_eq!(fixed().challenge(), Ok(sha256(&p)));
    }

    #[test]
    fn oversized_org_id_is_malformed() {
        let mut s = fixed();
        assert_eq!(s.check(), Ok(()));
        s.org = "a".repeat(u16::MAX as usize + 1);
        assert_eq!(s.check(), Err(OrgError::Malformed));
        s.org = "a".repeat(u16::MAX as usize);
        assert_eq!(s.check(), Ok(()));
    }

    #[test]
    fn oversized_org_id_challenge_is_malformed_not_panic() {
        let mut s = fixed();
        s.org = "a".repeat(u16::MAX as usize + 1);
        assert_eq!(s.preimage(), Err(OrgError::Malformed));
        assert_eq!(s.challenge(), Err(OrgError::Malformed));
        assert_eq!(s.short_code(), Err(OrgError::Malformed));
        s.org = "a".repeat(u16::MAX as usize);
        assert_eq!(s.preimage().unwrap().len(), 13 + 2 + 65_535 + 8 + 32);
        assert!(s.short_code().is_ok());
    }

    #[test]
    fn short_code_is_six_digits() {
        let c = fixed().short_code().unwrap();
        assert_eq!(c.len(), 6);
        assert!(c.bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    fn unknown_field_rejected() {
        let mut v = serde_json::to_value(fixed()).unwrap();
        v["extra"] = Value::Bool(true);
        assert!(serde_json::from_str::<Statement>(&v.to_string()).is_err());
        let mut v = serde_json::to_value(fixed()).unwrap();
        v["state"]["extra"] = Value::Bool(true);
        assert!(serde_json::from_str::<Statement>(&v.to_string()).is_err());
    }

    #[test]
    fn members_sorted_in_canonical() {
        let mut a = fixed();
        let mut m2 = a.state.members[0].clone();
        m2.id = "m_a".into();
        a.state.members.push(m2);
        let mut b = a.clone();
        b.state.members.reverse();
        assert_eq!(a.canonical(), b.canonical());
        assert!(a.hash().starts_with("sha256:"));
    }
}
