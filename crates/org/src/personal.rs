//! Personal account-rule chains (R3): pure statement builders for a chain of
//! one owner. No signing, no verification: the caller gets a `Statement` to
//! have signed, and `verify_genesis` / `Chain::apply` judge it as any other.

use crate::state::{Kind, Member, OrgState, Role};
use crate::statement::Statement;
use crate::verify::MAX_VALIDITY;
use saiife_touch::Credential;

/// The one member of a personal chain.
pub const OWNER_ID: &str = "owner";

/// Genesis of a personal chain: seq 0, no `prev`, kind root, one owner with
/// the given CLI credential, both thresholds 1, no rules yet, valid for
/// `MAX_VALIDITY` from `now`.
pub fn genesis(org: &str, owner: Credential, recovery_pub: String, now: u64) -> Statement {
    Statement {
        org: org.to_string(),
        seq: 0,
        prev: String::new(),
        kind: Kind::Root,
        state: OrgState {
            root_threshold: 1,
            policy_threshold: 1,
            members: vec![Member {
                id: OWNER_ID.into(),
                name: "Owner".into(),
                role: Role::Owner,
                credentials: vec![owner],
                device_keys: vec![],
            }],
            recovery_pub,
            policy_sha256: None,
            audit_key: None,
        },
        issued_at: now,
        valid_from: now,
        valid_until: now.saturating_add(MAX_VALIDITY),
    }
}

/// The statement after `head` that sets the rule set to `policy_sha256`
/// (`None` removes all account rules): seq + 1, `prev` = head's hash, kind
/// policy, the rest of the state unchanged, a fresh window from `now`.
pub fn next_policy(head: &Statement, policy_sha256: Option<String>, now: u64) -> Statement {
    let mut state = head.state.clone();
    state.policy_sha256 = policy_sha256;
    Statement {
        org: head.org.clone(),
        seq: head.seq.saturating_add(1),
        prev: head.hash(),
        kind: Kind::Policy,
        state,
        issued_at: now,
        valid_from: now,
        valid_until: now.saturating_add(MAX_VALIDITY),
    }
}
