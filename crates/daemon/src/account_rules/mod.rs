//! Account rules: the signed rule set of the owner's personal chain.
//!
//! - [`engine`] is the pure pipeline: verify a statement against the held
//!   chain (`saiife_org::Chain::apply`), classify its bundle against the
//!   applied one, keep loosening items back as the `loosen` mode says
//!   and refuse what does not compile. A statement that fails
//!   verification never moves the head; refused content moves the
//!   head but never the applied rules.
//! - [`store`] holds the daemon's files in `<config dir>/account-rules/`.
//! - [`service`] is the [`Rules`] service in `Ctx`: the hub link's outbox
//!   (`rules_want`, signed `rules_ack`, CLI requests), the hub's messages
//!   (`workspace.hub.rules`), policy reload, start-up and audit records.
//! - [`ops`] is the CLI's control ops (`account_rules.*`).

pub mod engine;
pub mod ops;
pub mod service;
pub mod store;

pub use service::{prepare, Engine, Loader, Rules, Signer, Wait};
