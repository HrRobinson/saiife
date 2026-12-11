//! Org errors and the policy rule each maps to.
//!
//! Which error a refusal gets, across the crate:
//! - `Malformed`: the input can never be accepted, whatever head the
//!   machine holds: `Statement::check` or `OrgState::validate` fails, the
//!   roster carries a credential with `app_attest`, a nonzero `owner_uid` or
//!   an `owner_sid`, the validity window is inconsistent or out of bounds against `now`, a
//!   recovery's timing is off (delay too short, received too late), a
//!   recovery keeps the old `recovery_pub`, or a second recovery arrives
//!   while one is pending.
//! - `Chain`: a well-formed statement that does not extend the held head
//!   (`org`, `seq`, `prev`), or, while a recovery is pending, anything that
//!   is not shaped as an owner cancel.
//! - `Kind`: the statement's `kind` can't carry its diff.
//! - `Threshold`: the signatures are of the wrong type (a recovery
//!   signature on the touch path, a touch on the recovery path, a bad
//!   recovery signature) or the distinct signers do not reach the role and
//!   count the diff needs.
//! - `WebGrant`, `HubRp`, `Touch`: one signature's credential or touch (an
//!   app credential is `Touch(NotVerified)`: no verified evidence).
//! - `Expired`: past `valid_until` at verification, a stale head
//!   (`lookup::fresh`), or a recovery that can never activate.
//! - `NotYetValid`: `Head::pin` of a statement whose `valid_from` is more
//!   than `MAX_SKEW` ahead (rule `org_not_yet_valid`).
//! - `PinMismatch`: `Head::pin` with a typed fingerprint that is not
//!   `pin::fingerprint` of the statement, or a genesis whose hash is not the
//!   org id (rule `org_pin_mismatch`). A local refusal.

use saiife_touch::TouchError;
use std::fmt;

/// Why an org statement was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgError {
    Chain,
    Threshold,
    WebGrant,
    HubRp,
    Kind,
    Expired,
    /// `valid_from` more than `MAX_SKEW` ahead (`Head::pin`).
    NotYetValid,
    /// The typed pin fingerprint is not the statement's (`Head::pin`).
    PinMismatch,
    Malformed,
    Touch(TouchError),
}

impl OrgError {
    /// The audit/deny rule name.
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Chain => "org_chain",
            Self::Threshold => "org_threshold",
            Self::WebGrant => "org_web_grant",
            Self::HubRp => "org_hub_rp",
            Self::Kind => "org_kind",
            Self::Expired => "org_roster_stale",
            Self::NotYetValid => "org_not_yet_valid",
            Self::PinMismatch => "org_pin_mismatch",
            Self::Malformed => "org_malformed",
            Self::Touch(_) => "org_touch",
        }
    }
}

impl fmt::Display for OrgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Touch(t) => write!(f, "org_touch: {t}"),
            _ => f.write_str(self.rule()),
        }
    }
}

impl std::error::Error for OrgError {}

impl From<TouchError> for OrgError {
    fn from(t: TouchError) -> Self {
        Self::Touch(t)
    }
}
