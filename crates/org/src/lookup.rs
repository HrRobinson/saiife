//! Read-only lookups on a verified head: freshness, who may approve with a
//! credential, who owns a device key.

use crate::error::OrgError;
use crate::rp::{RP_APP, RP_CLI, RP_WEB};
use crate::state::{Member, Role};
use crate::verify::Head;
use saiife_touch::app::uv_credible;
use saiife_touch::Credential;

/// `Ok` while the head's roster is current: `now` is not past `valid_until`
/// and the roster was renewed at most `max_age` seconds ago
/// (`Head::renewed_at`, which a power-removing statement never moves).
/// Otherwise `Expired` (rule `org_roster_stale`). A clock before
/// `renewed_at` counts as age 0.
pub fn fresh(head: &Head, now: u64, max_age: u64) -> Result<(), OrgError> {
    if now > head.statement.valid_until || now.saturating_sub(head.renewed_at) > max_age {
        return Err(OrgError::Expired);
    }
    Ok(())
}

/// The member and credential for `cred_id`, only when the member is an
/// approver, admin or owner (a plain member never approves) and the
/// credential's rp id is the app, CLI or Workspace one (never a hub
/// sign-in passkey, `saiife.com`) and is `uv_credible`. An app key carries no
/// verified evidence in a roster, so it never approves; app keys return with
/// TR2a's machine-verified evidence.
///
/// It does not decide where the approval was made: for classes with a quorum
/// of 2 or more, only approvals made in installed binaries count (spec 7.2,
/// evidence `via` `app` or `local`, not `web`). That rule is the caller's.
pub fn approver_for<'a>(head: &'a Head, cred_id: &[u8]) -> Option<(&'a Member, &'a Credential)> {
    head.statement.state.members.iter().find_map(|m| {
        if !matches!(m.role, Role::Approver | Role::Admin | Role::Owner) {
            return None;
        }
        m.credentials
            .iter()
            .find(|c| {
                c.id == cred_id
                    && matches!(c.rp_id.as_str(), RP_APP | RP_CLI | RP_WEB)
                    && uv_credible(c)
            })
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
            app_attest: None,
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
                    member("adm", Role::Admin, 2, "k-adm"),
                    member("apr", Role::Approver, 3, "k-apr"),
                    member("mem", Role::Member, 4, "k-mem"),
                    member("own", Role::Owner, 1, "k-own"),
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
            renewed_at: 1000,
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
    fn fresh_with_clock_before_issued_at() {
        let h = head();
        // A clock behind renewed_at (1000) counts as age 0.
        assert_eq!(fresh(&h, 0, 0), Ok(()));
        assert_eq!(fresh(&h, 999, 0), Ok(()));
        assert_eq!(fresh(&h, 1000, 0), Ok(()));
        assert_eq!(fresh(&h, 1001, 0), Err(OrgError::Expired));
    }

    #[test]
    fn fresh_counts_from_renewed_at_not_issued_at() {
        let mut h = head();
        // A later power-removing statement: issued later, not renewed.
        h.statement.issued_at = 4000;
        assert_eq!(fresh(&h, 2001, 1000), Err(OrgError::Expired));
        h.renewed_at = 4000;
        assert_eq!(fresh(&h, 2001, 1000), Ok(()));
    }

    /// `head()` with approver `apr`'s credential (id 3) under rp id `rp`.
    fn apr_with_rp(rp: &str) -> Head {
        let mut h = head();
        let apr = h
            .statement
            .state
            .members
            .iter_mut()
            .find(|m| m.id == "apr")
            .unwrap();
        apr.credentials[0].rp_id = rp.into();
        h
    }

    #[test]
    fn hub_credential_never_approves() {
        assert!(approver_for(&apr_with_rp("saiife.com"), &[3]).is_none());
        assert!(approver_for(&apr_with_rp("example.com"), &[3]).is_none());
        // An app credential carries no evidence in a roster (validate refuses
        // `app_attest`), so it never approves until TR2a.
        assert!(approver_for(&apr_with_rp("app.saiife.local"), &[3]).is_none());
        // CLI and Workspace credentials do approve (`via` is the caller's rule).
        for rp in ["org.saiife.local", "workspace.saiife.com"] {
            let h = apr_with_rp(rp);
            assert_eq!(approver_for(&h, &[3]).unwrap().0.id, "apr", "{rp}");
        }
    }

    #[test]
    fn app_credential_never_approves_without_evidence() {
        // No `app_attest`: the app credential is not uv_credible.
        let h = apr_with_rp("app.saiife.local");
        assert!(approver_for(&h, &[3]).is_none());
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
