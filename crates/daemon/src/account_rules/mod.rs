//! Account rules (R3): the signed rule set of the owner's personal chain.
//!
//! - [`engine`] is the pure pipeline: verify a statement against the held
//!   chain (`saiife_org::Chain::apply`), classify its bundle against the
//!   applied one (AR-5), keep loosening items back as the `loosen` mode says
//!   (AR-6) and refuse what does not compile. A statement that fails
//!   verification never moves the head (AR-2); refused content moves the
//!   head but never the applied rules (R-R6).
//! - [`store`] holds the daemon's files in `<config dir>/account-rules/`.

pub mod engine;
pub mod store;
