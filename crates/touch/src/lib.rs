//! saiife touch approvals: action-bound FIDO2 and WebAuthn assertions, verified on ring.
//! Tokio-free: the hook path may link this crate.

#![forbid(unsafe_code)]

pub mod action;
pub mod app;
pub mod authdata;
#[doc(hidden)]
pub mod cbor;
pub mod client;
pub(crate) mod codec;
pub mod cose;
pub mod error;
pub mod showable;
#[cfg(any(test, feature = "soft"))]
pub mod soft;
pub mod store;
pub mod verify;

pub use action::{
    challenge, short_code, ActionRecord, SignedAction, TouchClass, SHOWN, SHOWN_ALL, SHOWN_PART,
};
pub use app::{
    app_credential, app_credential_id, app_origin, uv_credible, AppKeyAttestation, KeySecurity,
    APP_ORIGIN_PREFIX, APP_RP_ID,
};
pub use client::{EnrolRequest, Touch, TouchRequest};
pub use cose::CoseKey;
pub use error::TouchError;
pub use showable::{
    showable_field, showable_name, showable_summary, showable_text, wide_field, MAX_TEXT,
};
pub use store::{check_label, credential_from_attestation, CoseAlg, Credential, CredentialFile};
pub use verify::{reverify, verify, verify_parts, Assertion, TouchEvidence};

/// The relying party id of local (CTAP2) touches.
pub const LOCAL_RP_ID: &str = "saiife.local";
/// The relying party name shown on the device.
pub const RP_NAME: &str = "saiife";
/// How long an issued challenge lives.
pub const CHALLENGE_TTL_SECS: u64 = 300;
/// How long the device prompt waits for a touch.
pub const PROMPT_TIMEOUT_SECS: u64 = 120;
