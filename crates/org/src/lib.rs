//! saiife Team org statements. Pure and sans-IO: no tokio, no files, no network.
//!
//! Daemons advance an org head only through `recovery::Chain::apply` and
//! `Chain::tick`, never `verify::verify_next` directly while a recovery may
//! be pending, and persist the whole `Chain` (`head` and `pending`, a serde
//! type) atomically. At join or repin the head is `Head::pin`, on the
//! `pin::fingerprint` the local admin typed (short codes are UX only).

#![forbid(unsafe_code)]

pub mod diff;
pub mod error;
pub mod lookup;
pub mod personal;
pub mod pin;
pub mod recovery;
pub mod rp;
pub mod state;
pub mod statement;
pub mod verify;

pub use error::OrgError;
pub use recovery::{Applied, Chain, RECOVERY_DELAY};
pub use state::{Kind, Member, OrgState, Role};
pub use statement::{OrgSig, SignedStatement, Statement};
pub use verify::Head;
