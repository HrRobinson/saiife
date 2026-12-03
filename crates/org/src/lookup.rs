//! Read-only lookups on a verified head: freshness, who may approve with a
//! credential, who owns a device key.

use crate::error::OrgError;
use crate::state::{Member, Role};
use crate::verify::Head;
use saiife_touch::Credential;

/// `Ok` while the head's roster is current: `now` is not past `valid_until`
/// and the statement is at most `max_age` seconds old. Otherwise `Expired`
/// (rule `org_roster_stale`). A clock before `issued_at` counts as age 0.
pub fn fresh(head: &Head, now: u64, max_age: u64) -> Result<(), OrgError> {
    let st = &head.statement;
    if now > st.valid_until || now.saturating_sub(st.issued_at) > max_age {
        return Err(OrgError::Expired);
    }
    Ok(())
}

/// The member and credential for `cred_id`, only when the member is an
/// approver, admin or owner. A plain member never approves.
pub fn approver_for<'a>(head: &'a Head, cred_id: &[u8]) -> Option<(&'a Member, &'a Credential)> {
    head.statement.state.members.iter().find_map(|m| {
        if !matches!(m.role, Role::Approver | Role::Admin | Role::Owner) {
            return None;
        }
        m.credentials
            .iter()
            .find(|c| c.id == cred_id)
            .map(|c| (m, c))
    })
}

/// The member holding exactly the base64url device key `key_b64`.
pub fn member_for_device_key<'a>(head: &'a Head, key_b64: &str) -> Option<&'a Member> {
    head.statement
        .state
        .members
        .iter()
        .find(|m| m.device_keys.iter().any(|k| k == key_b64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Kind, OrgState};
    use crate::statement::Statement;
    use saiife_touch::CoseKey;

    fn cred(n: u8) -> Credential {
        Credential {
            id: vec![n],
            public_key: CoseKey::Ed25519 { x: [n; 32] },
            kind: "fido2".into(),
            rp_id: "org.saiife.local".into(),
            origins: vec![],
            label: format!("k{n}"),
            owner_uid: 0,
            owner_sid: None,
            sign_count: 0,
            created: "2026-12-03".into(),
            aaguid: "00".into(),
        }
    }

    fn member(id: &str, role: Role, n: u8, key: &str) -> Member {
        Member {
            id: id.into(),
            name: id.into(),
            role,
            credentials: vec![cred(n)],
            device_keys: vec![key.to_string()],
        }
    }

    /// issued_at 1000, valid_until 5000.
    fn head() -> Head {
        let statement = Statement {
            org: "o".into(),
            seq: 0,
            prev: String::new(),
            kind: Kind::Root,
            state: OrgState {
                root_threshold: 1,
                policy_threshold: 1,
                members: vec![
                    member("own", Role::Owner, 1, "k-own"),
                    member("adm", Role::Admin, 2, "k-adm"),
                    member("apr", Role::Approver, 3, "k-apr"),
                    member("mem", Role::Member, 4, "k-mem"),
                ],
                recovery_pub: "R".into(),
                policy_sha256: None,
                audit_key: None,
            },
            issued_at: 1000,
            valid_from: 1000,
            valid_until: 5000,
        };
        let hash = statement.hash();
        Head {
            org_id: hash.clone(),
            statement,
            hash,
        }
    }

    #[test]
    fn fresh_within_window() {
        let h = head();
        assert_eq!(fresh(&h, 1500, 1000), Ok(()));
        // The edges are inclusive.
        assert_eq!(fresh(&h, 5000, 4000), Ok(()));
        assert_eq!(fresh(&h, 2000, 1000), Ok(()));
    }

    #[test]
    fn stale_by_valid_until() {
        let h = head();
        let e = fresh(&h, 5001, u64::MAX).unwrap_err();
        assert_eq!(e, OrgError::Expired);
        assert_eq!(e.rule(), "org_roster_stale");
    }

    #[test]
    fn stale_by_max_age() {
        let h = head();
        // 2001 - 1000 = 1001 > 1000, still before valid_until.
        let e = fresh(&h, 2001, 1000).unwrap_err();
        assert_eq!(e, OrgError::Expired);
        assert_eq!(e.rule(), "org_roster_stale");
    }

    #[test]
    fn member_role_is_not_approver() {
        let h = head();
        assert!(approver_for(&h, &[4]).is_none());
        assert_eq!(approver_for(&h, &[3]).unwrap().0.id, "apr");
        assert_eq!(approver_for(&h, &[2]).unwrap().0.id, "adm");
        let (m, c) = approver_for(&h, &[1]).unwrap();
        assert_eq!(m.id, "own");
        assert_eq!(c.id, vec![1]);
        assert!(approver_for(&h, &[9]).is_none());
    }

    #[test]
    fn device_key_lookup() {
        let h = head();
        assert_eq!(member_for_device_key(&h, "k-adm").unwrap().id, "adm");
        assert_eq!(member_for_device_key(&h, "k-mem").unwrap().id, "mem");
        assert!(member_for_device_key(&h, "K-ADM").is_none());
        assert!(member_for_device_key(&h, "k-ad").is_none());
        assert!(member_for_device_key(&h, "").is_none());
    }
}
