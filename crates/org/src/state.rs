//! The org's roster state: who holds which role and which keys.

use crate::error::OrgError;
use crate::verify::{RP_APP, RP_CLI};
use saiife_touch::Credential;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Admin,
    Approver,
    Member,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub id: String,
    pub name: String,
    pub role: Role,
    /// Touch credentials; the rp id says where they sign (spec 6.5).
    pub credentials: Vec<Credential>,
    /// base64url SEC1 P-256 wire device keys.
    pub device_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgState {
    pub root_threshold: u8,
    pub policy_threshold: u8,
    /// Sorted by id.
    pub members: Vec<Member>,
    /// base64url SEC1 P-256.
    pub recovery_pub: String,
    pub policy_sha256: Option<String>,
    pub audit_key: Option<String>,
}

impl OrgState {
    /// Refuses a state no statement may carry (`Malformed`): duplicate member
    /// ids, a credential id or device key held twice anywhere in the org, a
    /// zero threshold, no owner, fewer grant-capable owners than
    /// `root_threshold`, or fewer grant-capable admins and owners than
    /// `policy_threshold`. Grant-capable: holds an app or CLI credential, the
    /// only ones that may sign root and policy statements (spec 6.5), so the
    /// org can't lock itself out.
    pub fn validate(&self) -> Result<(), OrgError> {
        if self.root_threshold == 0 || self.policy_threshold == 0 {
            return Err(OrgError::Malformed);
        }
        let mut ids = HashSet::new();
        let mut creds = HashSet::new();
        let mut keys = HashSet::new();
        let mut owners = 0usize;
        let mut root_signers = 0usize;
        let mut policy_signers = 0usize;
        for m in &self.members {
            if !ids.insert(m.id.as_str()) {
                return Err(OrgError::Malformed);
            }
            let grant_capable = m
                .credentials
                .iter()
                .any(|c| c.rp_id == RP_APP || c.rp_id == RP_CLI);
            if m.role == Role::Owner {
                owners += 1;
                root_signers += usize::from(grant_capable);
            }
            if matches!(m.role, Role::Owner | Role::Admin) {
                policy_signers += usize::from(grant_capable);
            }
            for c in &m.credentials {
                if !creds.insert(c.id.as_slice()) {
                    return Err(OrgError::Malformed);
                }
            }
            for k in &m.device_keys {
                if !keys.insert(k.as_str()) {
                    return Err(OrgError::Malformed);
                }
            }
        }
        if owners == 0
            || root_signers < usize::from(self.root_threshold)
            || policy_signers < usize::from(self.policy_threshold)
        {
            return Err(OrgError::Malformed);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Root,
    Roster,
    Policy,
    AuditKey,
}
