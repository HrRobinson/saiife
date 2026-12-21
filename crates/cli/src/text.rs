//! Text rules shared by the terminal table and the HTML report; they live
//! in `saiife_audit::text` so `saiife doctor` uses the same ones.

pub use saiife_audit::text::sanitize;

/// The most bytes of an error about a file that an agent and the audit log get.
const MAX_ERROR_BYTES: usize = 2000;

/// An error that already leaves out what its file holds, for an agent and the
/// audit log: the names in it masked, visible and bounded.
pub fn for_agent(error: &str) -> String {
    sanitize(&saiife_audit::mask::mask_cut(error, MAX_ERROR_BYTES))
}
