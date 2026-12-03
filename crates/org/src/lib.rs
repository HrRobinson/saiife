//! saiife Team org statements. Pure and sans-IO: no tokio, no files, no network.

#![forbid(unsafe_code)]

pub mod diff;
pub mod error;
pub mod state;
pub mod statement;
pub mod verify;

pub use error::OrgError;
pub use state::{Kind, Member, OrgState, Role};
pub use statement::{OrgSig, SignedStatement, Statement};
