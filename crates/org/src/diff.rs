//! Classify what a new statement changes against the previous one.

use crate::state::{Kind, Member, OrgState, Role};

/// What a statement changes. `grants` adds power; the `touches_*` flags say
/// which signing authority the change needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    pub grants: bool,
    pub touches_root: bool,
    /// Any member added, removed or changed.
    pub touches_roster: bool,
    pub touches_policy: bool,
    /// The policy body (`policy_sha256`) changed, not only `policy_threshold`.
    pub touches_policy_body: bool,
    pub touches_audit: bool,
    pub self_removal_of: Option<String>,
}

fn rank(r: Role) -> u8 {
    match r {
        Role::Member => 0,
        Role::Approver => 1,
        Role::Admin => 2,
        Role::Owner => 3,
    }
}

fn is_root_role(r: Role) -> bool {
    matches!(r, Role::Admin | Role::Owner)
}

fn find<'a>(s: &'a OrgState, id: &str) -> Option<&'a Member> {
    s.members.iter().find(|m| m.id == id)
}

/// `next` is `prev` minus some of its own keys, with nothing else changed.
fn only_loses(prev: &Member, next: &Member) -> bool {
    prev.name == next.name
        && prev.role == next.role
        && next
            .credentials
            .iter()
            .all(|c| prev.credentials.contains(c))
        && next
            .device_keys
            .iter()
            .all(|k| prev.device_keys.contains(k))
}

/// The one member whose own removal is the whole change, if there is one.
fn self_removal(prev: &OrgState, next: &OrgState) -> Option<String> {
    if prev.root_threshold != next.root_threshold
        || prev.policy_threshold != next.policy_threshold
        || prev.recovery_pub != next.recovery_pub
        || prev.policy_sha256 != next.policy_sha256
        || prev.audit_key != next.audit_key
        || next.members.iter().any(|n| find(prev, &n.id).is_none())
    {
        return None;
    }
    let mut who = None;
    for p in &prev.members {
        let changed = match find(next, &p.id) {
            None => true,
            Some(n) if n == p => false,
            Some(n) if only_loses(p, n) => true,
            Some(_) => return None,
        };
        if changed {
            if who.is_some() {
                return None;
            }
            who = Some(p.id.clone());
        }
    }
    who
}

/// Classify the change from `prev` to `next`; the `*_until` are the two
/// statements' `valid_until`.
pub fn diff(prev: &OrgState, next: &OrgState, prev_until: u64, next_until: u64) -> Diff {
    let renewed = next_until > prev_until;
    let mut grants = renewed
        || next.root_threshold < prev.root_threshold
        || next.policy_threshold < prev.policy_threshold
        || next.policy_sha256 != prev.policy_sha256
        || next.audit_key != prev.audit_key
        || next.recovery_pub != prev.recovery_pub;
    let mut touches_root =
        next.root_threshold != prev.root_threshold || next.recovery_pub != prev.recovery_pub;
    let touches_policy_body = next.policy_sha256 != prev.policy_sha256;
    let touches_policy = touches_policy_body || next.policy_threshold != prev.policy_threshold;
    let touches_audit = next.audit_key != prev.audit_key;

    let mut touches_roster = false;
    for n in &next.members {
        match find(prev, &n.id) {
            None => {
                grants = true;
                touches_roster = true;
                touches_root |= is_root_role(n.role);
            }
            Some(p) => {
                if n != p {
                    touches_roster = true;
                    // Any change to an admin or owner entry (role, name, a key
                    // added or stripped) is a root change, so one admin can't
                    // rename or strip another. The member's own trim stays
                    // cheap through `self_removal_of`: `kind_matches` and the
                    // verifier then accept that member's signature alone.
                    if is_root_role(n.role) || is_root_role(p.role) {
                        touches_root = true;
                    }
                }
                // Full equality: a same-id credential with any changed field is new.
                let gains = n.credentials.iter().any(|c| !p.credentials.contains(c))
                    || n.device_keys.iter().any(|k| !p.device_keys.contains(k));
                if gains || rank(n.role) > rank(p.role) || n.name != p.name {
                    grants = true;
                }
            }
        }
    }
    for p in &prev.members {
        if find(next, &p.id).is_none() {
            touches_roster = true;
            touches_root |= is_root_role(p.role);
        }
    }

    let self_removal_of = if grants {
        None
    } else {
        self_removal(prev, next)
    };
    Diff {
        grants,
        touches_root,
        touches_roster,
        touches_policy,
        touches_policy_body,
        touches_audit,
        self_removal_of,
    }
}

/// Whether a statement of this kind may carry this change. A member's own
/// removal fits `Roster` even when it touches root (spec 6.3: leaving needs
/// only their own signature); the verifier keeps owners >= root_threshold.
/// `Root` carries any change except one to the policy body
/// (`policy_sha256`: a root or roster statement keeps it, hub contract 2.5),
/// a `policy_threshold` repair included (owners lowering it while removing a
/// compromised admin).
pub fn kind_matches(kind: Kind, d: &Diff) -> bool {
    match kind {
        Kind::Root => !d.touches_policy_body,
        Kind::Roster if d.self_removal_of.is_some() => true,
        Kind::Roster => !d.touches_root && !d.touches_policy && !d.touches_audit,
        Kind::Policy => !d.touches_root && !d.touches_audit && !d.touches_roster,
        Kind::AuditKey => !d.touches_root && !d.touches_policy && !d.touches_roster,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saiife_touch::{CoseKey, Credential};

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

    fn member(id: &str, role: Role, creds: &[u8], keys: &[&str]) -> Member {
        Member {
            id: id.into(),
            name: id.into(),
            role,
            credentials: creds.iter().map(|n| cred(*n)).collect(),
            device_keys: keys.iter().map(|k| k.to_string()).collect(),
        }
    }

    fn base() -> OrgState {
        OrgState {
            root_threshold: 2,
            policy_threshold: 2,
            members: vec![
                member("a", Role::Owner, &[1], &["ka"]),
                member("b", Role::Member, &[2, 3], &["kb"]),
                member("c", Role::Approver, &[4], &[]),
            ],
            recovery_pub: "R".into(),
            policy_sha256: Some("p".into()),
            audit_key: Some("au".into()),
        }
    }

    fn d(prev: &OrgState, next: &OrgState) -> Diff {
        diff(prev, next, 100, 100)
    }

    #[test]
    fn remove_member_is_not_grant() {
        let p = base();
        let mut n = base();
        n.members.retain(|m| m.id != "b");
        let r = d(&p, &n);
        assert!(!r.grants);
        assert!(!r.touches_root && !r.touches_policy && !r.touches_audit);
        assert_eq!(r.self_removal_of.as_deref(), Some("b"));
        // Removing a credential or a device key is not a grant either.
        let mut n = base();
        n.members[1].credentials.pop();
        n.members[0].device_keys.clear();
        assert!(!d(&p, &n).grants);
        // Raising a threshold is not a grant.
        let mut n = base();
        n.root_threshold = 3;
        n.policy_threshold = 3;
        assert!(!d(&p, &n).grants);
        // Removing an owner touches root.
        let mut n = base();
        n.members.retain(|m| m.id != "a");
        let r = d(&p, &n);
        assert!(!r.grants && r.touches_root);
    }

    #[test]
    fn remove_and_add_is_grant() {
        let p = base();
        let mut n = base();
        n.members.retain(|m| m.id != "b");
        n.members.push(member("e", Role::Member, &[9], &[]));
        let r = d(&p, &n);
        assert!(r.grants);
        assert_eq!(r.self_removal_of, None);
        // A new credential, or a new device key, alone.
        let mut n = base();
        n.members[2].credentials.push(cred(8));
        assert!(d(&p, &n).grants);
        let mut n = base();
        n.members[2].device_keys.push("kc".into());
        assert!(d(&p, &n).grants);
        // Swapping a key for another is a grant.
        let mut n = base();
        n.members[1].device_keys = vec!["other".into()];
        assert!(d(&p, &n).grants);
    }

    #[test]
    fn renewal_is_grant() {
        let s = base();
        assert!(diff(&s, &s, 100, 200).grants);
        assert!(!diff(&s, &s, 100, 100).grants);
        assert!(!diff(&s, &s, 100, 50).grants);
        // A removal that also renews is a grant, not a self-removal.
        let mut n = base();
        n.members.retain(|m| m.id != "b");
        let r = diff(&s, &n, 100, 200);
        assert!(r.grants);
        assert_eq!(r.self_removal_of, None);
    }

    #[test]
    fn role_up_is_grant_role_down_is_not() {
        let p = base();
        let mut n = base();
        n.members[1].role = Role::Approver;
        let r = d(&p, &n);
        assert!(r.grants && !r.touches_root);
        assert_eq!(r.self_removal_of, None);
        let mut n = base();
        n.members[2].role = Role::Member;
        let r = d(&p, &n);
        assert!(!r.grants && !r.touches_root);
        let mut n = base();
        n.members[2].role = Role::Admin;
        assert!(d(&p, &n).grants);
    }

    #[test]
    fn self_removal_detected() {
        let p = base();
        let mut n = base();
        n.members[1].credentials.remove(0);
        n.members[1].device_keys.clear();
        assert_eq!(d(&p, &n).self_removal_of.as_deref(), Some("b"));
        // Leaving entirely.
        let mut n = base();
        n.members.retain(|m| m.id != "c");
        assert_eq!(d(&p, &n).self_removal_of.as_deref(), Some("c"));
        // Two members losing something is nobody's self-removal.
        let mut n = base();
        n.members[1].device_keys.clear();
        n.members[2].credentials.clear();
        assert_eq!(d(&p, &n).self_removal_of, None);
        // Losing a key and changing a role is not a self-removal.
        let mut n = base();
        n.members[1].device_keys.clear();
        n.members[1].role = Role::Approver;
        assert_eq!(d(&p, &n).self_removal_of, None);
        // Losing a key while the policy changes is not a self-removal.
        let mut n = base();
        n.members[1].device_keys.clear();
        n.policy_threshold = 3;
        assert_eq!(d(&p, &n).self_removal_of, None);
        // No change at all.
        assert_eq!(d(&p, &base()).self_removal_of, None);
    }

    #[test]
    fn admin_role_change_touches_root() {
        let p = base();
        let mut n = base();
        n.members[1].role = Role::Admin;
        let r = d(&p, &n);
        assert!(r.touches_root && r.grants);
        // Demoting an Owner: root, not a grant.
        let mut n = base();
        n.members[0].role = Role::Member;
        let r = d(&p, &n);
        assert!(r.touches_root && !r.grants);
        // Approver <-> Member does not touch root.
        let mut n = base();
        n.members[2].role = Role::Member;
        assert!(!d(&p, &n).touches_root);
        // A new Admin touches root.
        let mut n = base();
        n.members.push(member("e", Role::Admin, &[], &[]));
        assert!(d(&p, &n).touches_root);
        // Thresholds and recovery key.
        let mut n = base();
        n.root_threshold = 1;
        let r = d(&p, &n);
        assert!(r.touches_root && r.grants);
        let mut n = base();
        n.recovery_pub = "R2".into();
        let r = d(&p, &n);
        assert!(r.touches_root && r.grants);
    }

    #[test]
    fn roster_kind_refuses_policy_change() {
        let p = base();
        let mut n = base();
        n.policy_sha256 = Some("p2".into());
        let r = d(&p, &n);
        assert!(r.touches_policy && r.touches_policy_body && r.grants && !r.touches_root);
        assert!(!kind_matches(Kind::Roster, &r));
        assert!(kind_matches(Kind::Policy, &r));
        // N6: a root statement may not change the policy body.
        assert!(!kind_matches(Kind::Root, &r));
        assert!(!kind_matches(Kind::AuditKey, &r));
        let mut n = base();
        n.policy_threshold = 1;
        let r = d(&p, &n);
        assert!(r.touches_policy && !r.touches_policy_body && r.grants);
        assert!(kind_matches(Kind::Root, &r));
        let mut n = base();
        n.audit_key = None;
        let r = d(&p, &n);
        assert!(r.touches_audit && r.grants);
        assert!(!kind_matches(Kind::Roster, &r));
        assert!(!kind_matches(Kind::Policy, &r));
        assert!(kind_matches(Kind::AuditKey, &r));
        let mut n = base();
        n.members[1].device_keys.clear();
        let r = d(&p, &n);
        assert!(kind_matches(Kind::Roster, &r));
        assert!(!kind_matches(Kind::Policy, &r));
        assert!(!kind_matches(Kind::AuditKey, &r));
        let mut n = base();
        n.root_threshold = 3;
        let r = d(&p, &n);
        assert!(!kind_matches(Kind::Roster, &r));
        assert!(!kind_matches(Kind::Policy, &r));
        assert!(kind_matches(Kind::Root, &r));
    }

    fn is_grant(mutate: impl FnOnce(&mut OrgState)) -> bool {
        let mut n = base();
        mutate(&mut n);
        d(&base(), &n).grants
    }

    #[test]
    fn same_id_new_public_key_is_grant() {
        assert!(is_grant(
            |n| n.members[1].credentials[0].public_key = CoseKey::Ed25519 { x: [99; 32] }
        ));
    }

    #[test]
    fn same_id_new_rp_id_is_grant() {
        assert!(is_grant(
            |n| n.members[1].credentials[0].rp_id = "saiife.com".into()
        ));
    }

    #[test]
    fn same_id_added_origin_is_grant() {
        assert!(is_grant(|n| n.members[1].credentials[0]
            .origins
            .push("https://x".into())));
    }

    #[test]
    fn rename_member_is_grant() {
        assert!(is_grant(|n| n.members[1].name = "Other".into()));
    }

    fn root_after(idx: usize, mutate: impl FnOnce(&mut OrgState)) -> bool {
        let mut p = base();
        p.members[1].role = Role::Admin;
        let mut n = p.clone();
        n.members[idx].device_keys.push("new".into());
        mutate(&mut n);
        diff(&p, &n, 100, 100).touches_root
    }

    #[test]
    fn key_added_to_owner_touches_root() {
        assert!(root_after(0, |_| {}));
    }

    #[test]
    fn key_added_to_admin_touches_root() {
        assert!(root_after(1, |_| {}));
        // Also when the same change demotes the admin.
        assert!(root_after(1, |n| n.members[1].role = Role::Member));
    }

    #[test]
    fn key_added_to_approver_does_not_touch_root() {
        assert!(!root_after(2, |_| {}));
    }

    #[test]
    fn owner_self_removal_matches_roster_kind() {
        let p = base();
        let mut n = base();
        n.members.retain(|m| m.id != "a");
        let r = d(&p, &n);
        assert!(r.touches_root);
        assert_eq!(r.self_removal_of.as_deref(), Some("a"));
        assert!(kind_matches(Kind::Roster, &r));
        // A non-self change touching root is still refused.
        let mut n = base();
        n.members[1].role = Role::Admin;
        assert!(!kind_matches(Kind::Roster, &d(&p, &n)));
    }

    #[test]
    fn admin_renames_owner_touches_root() {
        let p = base();
        let mut n = base();
        n.members[0].name = "Renamed".into();
        let r = d(&p, &n);
        assert!(r.touches_root && r.grants);
        assert_eq!(r.self_removal_of, None);
        assert!(!kind_matches(Kind::Roster, &r));
        assert!(kind_matches(Kind::Root, &r));
        // Renaming an admin too.
        let mut p = base();
        p.members[1].role = Role::Admin;
        let mut n = p.clone();
        n.members[1].name = "Renamed".into();
        assert!(diff(&p, &n, 100, 100).touches_root);
        // Renaming a plain member does not touch root.
        let p = base();
        let mut n = base();
        n.members[2].name = "Renamed".into();
        assert!(!d(&p, &n).touches_root);
    }

    #[test]
    fn admin_strips_owner_key_touches_root() {
        let p = base();
        let mut n = base();
        n.members[0].device_keys.clear();
        let r = d(&p, &n);
        assert!(r.touches_root && !r.grants);
        // It is the owner's own trim, so only the owner's own signature may
        // carry it as a roster statement (the verifier checks the signer).
        assert_eq!(r.self_removal_of.as_deref(), Some("a"));
        assert!(kind_matches(Kind::Roster, &r));
        // Stripping a credential from an admin also touches root.
        let mut p = base();
        p.members[1].role = Role::Admin;
        let mut n = p.clone();
        n.members[1].credentials.pop();
        let r = diff(&p, &n, 100, 100);
        assert!(r.touches_root && !r.grants);
        assert_eq!(r.self_removal_of.as_deref(), Some("b"));
        // A plain member losing a key does not touch root.
        let p = base();
        let mut n = base();
        n.members[1].credentials.pop();
        assert!(!d(&p, &n).touches_root);
    }

    #[test]
    fn policy_kind_refuses_roster_change() {
        let p = base();
        let mut n = base();
        n.policy_sha256 = Some("p2".into());
        n.members[2].role = Role::Member;
        let r = d(&p, &n);
        assert!(r.touches_roster && r.touches_policy);
        assert!(!kind_matches(Kind::Policy, &r));
        assert!(!kind_matches(Kind::AuditKey, &r));
        assert!(!kind_matches(Kind::Root, &r) && !kind_matches(Kind::Roster, &r));
    }
}
