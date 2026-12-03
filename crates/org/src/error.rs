//! Org errors and the policy rule each maps to.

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
    NotYetValid,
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
