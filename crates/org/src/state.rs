//! The org's roster state: who holds which role and which keys.

use crate::error::OrgError;
use crate::rp::{RP_APP, RP_CLI, RP_WEB};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use saiife_touch::app::uv_credible;
use saiife_touch::{CoseKey, Credential};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// The most members a roster may list.
pub const MAX_MEMBERS: usize = 1024;
/// The most credentials one member may hold.
pub const MAX_CREDENTIALS_PER_MEMBER: usize = 16;
/// The most device keys one member may hold.
pub const MAX_DEVICE_KEYS_PER_MEMBER: usize = 16;
/// The longest member id, member name or credential label, in bytes.
pub const MAX_TEXT_LEN: usize = 256;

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
    /// Strictly ascending by id (`validate`).
    pub members: Vec<Member>,
    /// base64url SEC1 P-256, uncompressed (65 bytes, `0x04` first).
    pub recovery_pub: String,
    pub policy_sha256: Option<String>,
    pub audit_key: Option<String>,
}

/// A credential public key as a hashable value: (algorithm tag, x, y).
fn key_id(k: &CoseKey) -> (u8, [u8; 32], [u8; 32]) {
    match k {
        CoseKey::Es256 { x, y } => (0, *x, *y),
        CoseKey::Ed25519 { x } => (1, *x, [0u8; 32]),
    }
}

/// `s` is base64url (no padding) of an uncompressed SEC1 P-256 point.
fn is_sec1_p256(s: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(s)
        .is_ok_and(|b| b.len() == 65 && b[0] == 0x04)
}

impl OrgState {
    /// Refuses a state no statement may carry (`Malformed`):
    /// - members not in strictly ascending id order (so no duplicate ids);
    /// - a credential whose rp id is not the app, CLI or Workspace one
    ///   (spec 6.5: a hub sign-in passkey, rp `saiife.com`, is never an org
    ///   credential, so it can never reach a head);
    /// - a credential id, a credential public key or a device key held twice
    ///   anywhere in the org;
    /// - a `recovery_pub` that is not base64url of a 65-byte uncompressed
    ///   SEC1 point (`0x04` first);
    /// - a credential that carries `app_attest` (a roster holds no declared
    ///   attestation: an app key's evidence must be verified by each machine,
    ///   never taken from a signed statement; until then app keys are in the
    ///   roster but never sign or approve, see `saiife_touch::app::uv_credible`);
    /// - more than `MAX_MEMBERS` members, `MAX_CREDENTIALS_PER_MEMBER`
    ///   credentials or `MAX_DEVICE_KEYS_PER_MEMBER` device keys on one
    ///   member, or a member id, member name or credential label over
    ///   `MAX_TEXT_LEN` bytes (the hub is untrusted: bound the work `diff`
    ///   does before any signature is checked);
    /// - a device key that is not base64url of a 65-byte uncompressed SEC1
    ///   point, like `recovery_pub`;
    /// - a credential whose `owner_uid` is not 0 or whose `owner_sid` is set.
    ///   `owner_uid` 0 is a placeholder with no meaning across machines, never
    ///   "root": lookups ignore it, and nothing in this crate or its callers
    ///   may map it to a local account;
    /// - a zero threshold, no owner, fewer grant-capable owners than
    ///   `root_threshold`, or fewer grant-capable admins and owners than
    ///   `policy_threshold`. Grant-capable: holds an app or CLI credential
    ///   that is `uv_credible` (the only ones that may sign root and policy
    ///   statements, spec 6.5; an app key without verified evidence never is),
    ///   so the org can't lock itself out.
    pub fn validate(&self) -> Result<(), OrgError> {
        if self.root_threshold == 0 || self.policy_threshold == 0 {
            return Err(OrgError::Malformed);
        }
        if !is_sec1_p256(&self.recovery_pub) || self.members.len() > MAX_MEMBERS {
            return Err(OrgError::Malformed);
        }
        let mut last: Option<&str> = None;
        let mut creds = HashSet::new();
        let mut public_keys = HashSet::new();
        let mut keys = HashSet::new();
        let mut owners = 0usize;
        let mut root_signers = 0usize;
        let mut policy_signers = 0usize;
        for m in &self.members {
            if last.is_some_and(|l| m.id.as_str() <= l) {
                return Err(OrgError::Malformed);
            }
            last = Some(m.id.as_str());
            if m.id.len() > MAX_TEXT_LEN
                || m.name.len() > MAX_TEXT_LEN
                || m.credentials.len() > MAX_CREDENTIALS_PER_MEMBER
                || m.device_keys.len() > MAX_DEVICE_KEYS_PER_MEMBER
                || m.credentials.iter().any(|c| c.label.len() > MAX_TEXT_LEN)
            {
                return Err(OrgError::Malformed);
            }
            let grant_capable = m
                .credentials
                .iter()
                .any(|c| (c.rp_id == RP_APP || c.rp_id == RP_CLI) && uv_credible(c));
            if m.role == Role::Owner {
                owners += 1;
                root_signers += usize::from(grant_capable);
            }
            if matches!(m.role, Role::Owner | Role::Admin) {
                policy_signers += usize::from(grant_capable);
            }
            for c in &m.credentials {
                if !matches!(c.rp_id.as_str(), RP_APP | RP_CLI | RP_WEB) {
                    return Err(OrgError::Malformed);
                }
                if c.app_attest.is_some() || c.owner_uid != 0 || c.owner_sid.is_some() {
                    return Err(OrgError::Malformed);
                }
                if !creds.insert(c.id.as_slice()) || !public_keys.insert(key_id(&c.public_key)) {
                    return Err(OrgError::Malformed);
                }
            }
            for k in &m.device_keys {
                if !is_sec1_p256(k) || !keys.insert(k.as_str()) {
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
