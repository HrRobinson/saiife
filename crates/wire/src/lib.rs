//! saiife Workspace wire: signed frames, access levels, pairing, sealing and the box source seam.
#![forbid(unsafe_code)]

pub mod apple_attest;
pub mod attest;
pub mod b64;
#[cfg(feature = "fake")]
pub mod conformance;
pub mod device;
pub mod events;
#[cfg(feature = "fake")]
pub mod fake;
pub mod frame;
pub mod level;
pub mod pair;
pub mod rules;
pub mod seal;
pub mod sig;
pub mod source;
pub mod text;
pub mod verify;

mod error;
pub use error::WireError;
pub use level::{level_for, Level};
pub use source::BoxSource;
