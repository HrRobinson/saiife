//! The pin fingerprint: what an admin types to pin a head (spec 5.2, 6.1).
//!
//! A machine trusts a head at join or repin only when its local admin typed
//! this fingerprint, read from their own CLI or app (a machine that already
//! holds the head), never from the Workspace or any page the hub serves.
//! It is 100 bits of a hash over the org id and the statement, so a hub that
//! serves the statement cannot grind another one with the same value. The
//! six-digit `Statement::short_code` is UX only and never carries trust.

use crate::error::OrgError;
use crate::statement::Statement;
use ring::digest;

/// Domain of the pin fingerprint hash.
pub const PIN_DOMAIN: &[u8] = b"saiife-org-pin-v1\n";

/// RFC 4648 base32, lowercase.
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Characters in a fingerprint (5 bits each: 100 bits).
const CHARS: usize = 20;
/// Characters per shown group.
const GROUP: usize = 5;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for p in parts {
        ctx.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// The first `CHARS` base32 characters of `bytes`, most significant bit
/// first (RFC 4648 order).
fn base32_prefix(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(CHARS);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
            if out.len() == CHARS {
                return out;
            }
        }
        acc &= (1 << bits) - 1;
    }
    out
}

/// 20 chars of RFC 4648 base32 (lowercase alphabet
/// `abcdefghijklmnopqrstuvwxyz234567`): the first 100 bits of
/// SHA-256(`PIN_DOMAIN` ‖ u16be(len org_id) ‖ org_id ‖ SHA-256(canonical)),
/// shown as 4 groups of 5 joined by `-`: `abcde-fghij-klmno-pqrst`.
/// `Malformed` when `st` fails `Statement::check` or `org_id` is over
/// 65535 bytes.
pub fn fingerprint(org_id: &str, st: &Statement) -> Result<String, OrgError> {
    st.check()?;
    let len = u16::try_from(org_id.len()).map_err(|_| OrgError::Malformed)?;
    let canonical = sha256(&[st.canonical().as_bytes()]);
    let h = sha256(&[
        PIN_DOMAIN,
        &len.to_be_bytes(),
        org_id.as_bytes(),
        &canonical,
    ]);
    let code = base32_prefix(&h);
    let groups: Vec<&str> = (0..CHARS / GROUP)
        .map(|i| &code[i * GROUP..(i + 1) * GROUP])
        .collect();
    Ok(groups.join("-"))
}

/// A typed fingerprint, lowercased with `-` and ` ` dropped: exactly 20
/// base32 characters, else `None`.
pub fn normalize(typed: &str) -> Option<String> {
    let mut out = String::with_capacity(CHARS);
    for c in typed.chars() {
        if c == '-' || c == ' ' {
            continue;
        }
        let c = c.to_ascii_lowercase();
        if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) || out.len() == CHARS {
            return None;
        }
        out.push(c);
    }
    (out.len() == CHARS).then_some(out)
}

/// Whether `typed` is the fingerprint `want` (both normalized).
pub(crate) fn matches(typed: &str, want: &str) -> bool {
    match (normalize(typed), normalize(want)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Kind, Member, OrgState, Role};

    /// The `fixed()` statement of `statement.rs`'s tests (its canonical
    /// form is pinned there).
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

    fn zero_id() -> String {
        format!("sha256:{}", "0".repeat(64))
    }

    #[test]
    fn fingerprint_is_pinned() {
        assert_eq!(
            fixed().canonical(),
            r#"{"issued_at":100,"kind":"root","org":"org_t","prev":"","seq":1,"state":{"audit_key":null,"members":[{"credentials":[],"device_keys":[],"id":"m_owner","name":"Owner","role":"owner"}],"policy_sha256":null,"policy_threshold":1,"recovery_pub":"AA","root_threshold":1},"valid_from":100,"valid_until":200}"#
        );
        assert_eq!(
            fingerprint(&zero_id(), &fixed()).unwrap(),
            "ocq33-kc3rw-lrhyt-lel6c"
        );
    }

    #[test]
    fn fingerprint_has_100_bits() {
        let f = fingerprint(&zero_id(), &fixed()).unwrap();
        assert_eq!(f.len(), 23);
        let groups: Vec<&str> = f.split('-').collect();
        assert_eq!(groups.len(), 4);
        assert!(groups.iter().all(|g| g.len() == 5));
        let n = normalize(&f).unwrap();
        assert_eq!(n.len(), 20);
        assert!(n.bytes().all(|b| ALPHABET.contains(&b)));
    }

    #[test]
    fn fingerprint_binds_org_id_and_statement() {
        let a = fingerprint(&zero_id(), &fixed()).unwrap();
        let b = fingerprint("sha256:other", &fixed()).unwrap();
        assert_ne!(a, b);
        let mut st = fixed();
        st.state.members[0].name = "Owner2".into();
        assert_ne!(a, fingerprint(&zero_id(), &st).unwrap());
        let mut st = fixed();
        st.issued_at += 1;
        assert_ne!(a, fingerprint(&zero_id(), &st).unwrap());
    }

    #[test]
    fn fingerprint_of_a_malformed_statement_is_malformed() {
        let mut st = fixed();
        st.org = "a".repeat(u16::MAX as usize + 1);
        assert_eq!(fingerprint(&zero_id(), &st), Err(OrgError::Malformed));
        let long = "a".repeat(u16::MAX as usize + 1);
        assert_eq!(fingerprint(&long, &fixed()), Err(OrgError::Malformed));
    }

    #[test]
    fn base32_matches_rfc4648() {
        // RFC 4648 section 10: BASE32("foobar") = "MZXW6YTBOI======".
        let mut b = b"foobar".to_vec();
        b.extend_from_slice(&[0; 8]);
        assert!(base32_prefix(&b).starts_with("mzxw6ytboi"));
        assert_eq!(base32_prefix(&[0xff; 13]), "7".repeat(20));
        assert_eq!(base32_prefix(&[0; 13]), "a".repeat(20));
    }

    #[test]
    fn normalize_accepts_spacing_and_case() {
        assert_eq!(
            normalize("ABCDE fghij-KLMNO pqrst").as_deref(),
            Some("abcdefghijklmnopqrst")
        );
        assert_eq!(
            normalize("abcde-fghij-klmno-pqrst").as_deref(),
            Some("abcdefghijklmnopqrst")
        );
        for bad in [
            "",
            "abcde-fghij-klmno-pqrs",   // 19
            "abcde-fghij-klmno-pqrstu", // 21
            "abcde-fghij-klmno-pqrs0",
            "abcde-fghij-klmno-pqrs1",
            "abcde-fghij-klmno-pqrs8",
            "abcde_fghij_klmno_pqrst",
            "abcde-fghij-klmno-pqrs\u{e9}",
            "abcde\tfghij-klmno-pqrst",
        ] {
            assert_eq!(normalize(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn matches_compares_normalized() {
        let f = fingerprint(&zero_id(), &fixed()).unwrap();
        assert!(matches(&f.to_uppercase().replace('-', " "), &f));
        assert!(!matches("", &f));
        assert!(!matches("abcde", &f));
    }
}
