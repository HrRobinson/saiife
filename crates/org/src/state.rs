//! The org's roster state: who holds which role and which keys.

use saiife_touch::Credential;
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Root,
    Roster,
    Policy,
    AuditKey,
}
