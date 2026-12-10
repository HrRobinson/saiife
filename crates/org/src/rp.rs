//! The relying-party ids an org credential may carry (spec 6.5).

/// The app's touch key (grants allowed).
pub const RP_APP: &str = saiife_touch::app::APP_RP_ID;
/// The CLI's FIDO2 key (grants allowed).
pub const RP_CLI: &str = "org.saiife.local";
/// The Workspace roster credential: power-removing statements only.
pub const RP_WEB: &str = "workspace.saiife.com";
/// Hub sign-in passkeys: never an org signature.
pub const RP_HUB: &str = "saiife.com";
