//! Break-glass recovery when all owners lose their devices (spec 6.4).
//!
//! The recovery key alone may sign one `root` statement. `verify_recovery`
//! checks it; `Chain` then holds it as pending until its `valid_from`, at
//! least `RECOVERY_DELAY` after `issued_at`. In that window the only
//! statement accepted is an owner's cancel (`verify_cancel`): any other
//! would let an admin stop the recovery, or break its `prev`, by advancing
//! the chain. `tick` makes the pending statement the head once both its
//! `valid_from` and `RECOVERY_DELAY` after this machine received it have
//! passed, so a backdated statement still waits 72 h by the machine's clock.
//! An expired pending recovery is dropped, never activated, and one that
//! could never activate (`valid_until` before receipt + `RECOVERY_DELAY`)
//! is refused on receipt (`Expired`).
//!
//! `Chain` is a serde type: daemons persist it whole and atomically.

use crate::error::OrgError;
use crate::statement::{OrgSig, SignedStatement};
use crate::verify::{verify_cancel, verify_next, verify_recovery, Head};
use serde::{Deserialize, Serialize};

/// The least time from a recovery's `issued_at` to its `valid_from`: 72 h.
pub const RECOVERY_DELAY: u64 = 72 * 3600;

/// A machine's verified head plus a recovery waiting out its delay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    pub head: Head,
    /// The verified recovery waiting out its delay, and the verifier's
    /// `now` when `apply` accepted it (its receipt time).
    pub pending: Option<(SignedStatement, u64)>,
}

/// What `Chain::apply` or `Chain::tick` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The head moved forward; no recovery was pending.
    Advanced,
    /// A recovery was verified and waits for its `valid_from`.
    PendingRecovery,
    /// The head moved forward and the pending recovery was dropped.
    RecoveryCancelled,
    /// The pending recovery became the head.
    RecoveryActivated,
}

/// Whether `s` takes the recovery path: it carries a recovery signature.
fn is_recovery(s: &SignedStatement) -> bool {
    s.sigs.iter().any(|x| matches!(x, OrgSig::Recovery { .. }))
}

impl Chain {
    /// A chain at `head` with no recovery pending.
    pub fn new(head: Head) -> Self {
        Self {
            head,
            pending: None,
        }
    }

    /// For a chain a daemon deserialized from disk: `Head::check_loaded` on
    /// the head, and `Statement::check` plus `OrgState::validate` on a
    /// pending recovery's statement. Any failure is `Malformed`. Daemons must
    /// call it after loading and refuse the chain on error. It re-checks
    /// shape, roster rules and the head hash only: it does not re-verify
    /// signatures, nor that the pending recovery extends the head, so it is
    /// no defence against a file an attacker rewrote. Keep the chain file
    /// writable by the daemon (root) only.
    pub fn check_loaded(&self) -> Result<(), OrgError> {
        self.head.check_loaded()?;
        if let Some((s, _)) = &self.pending {
            s.statement.check()?;
            s.statement.state.validate()?;
        }
        Ok(())
    }

    /// Applies `s` at time `now`. A pending recovery whose `valid_from` has
    /// passed is activated first (so a late owner statement can't cancel it);
    /// call `tick` before `apply` to see that `RecoveryActivated` event.
    ///
    /// - A statement with a recovery signature is checked by
    ///   `verify_recovery` and held as pending (`PendingRecovery`) with
    ///   `now` as its receipt time. One that could never activate,
    ///   `valid_until < now + RECOVERY_DELAY`, is refused (`Expired`). A
    ///   second one while one is pending is refused (`Malformed`).
    /// - While a recovery is pending (spec 6.4), the only other statement
    ///   accepted is an owner cancel (`verify_cancel`): a `root` statement
    ///   extending the head with the head's state, where only the window and
    ///   `recovery_pub` may change (cancel and retire the code in one step),
    ///   signed through the app or CLI by one current owner when the state is
    ///   unchanged, or by `root_threshold` owners when it rotates
    ///   `recovery_pub`. It becomes the head and drops
    ///   the recovery (`RecoveryCancelled`). Anything else is refused:
    ///   `Chain` for another kind or state, `Threshold` without an owner
    ///   signer or with fewer than `root_threshold` owners on a rotating
    ///   cancel, `WebGrant`/`HubRp` for a web or hub credential.
    /// - With nothing pending, a statement must pass `verify_next` against
    ///   the head and becomes the head (`Advanced`).
    ///
    /// On error nothing changes, apart from that activation.
    pub fn apply(&mut self, s: SignedStatement, now: u64) -> Result<Applied, OrgError> {
        self.tick(now);
        if is_recovery(&s) {
            if self.pending.is_some() {
                return Err(OrgError::Malformed);
            }
            verify_recovery(&self.head, &s, now)?;
            // `tick` activates it no earlier than receipt + RECOVERY_DELAY.
            if s.statement.valid_until < now.saturating_add(RECOVERY_DELAY) {
                return Err(OrgError::Expired);
            }
            self.pending = Some((s, now));
            return Ok(Applied::PendingRecovery);
        }
        if self.pending.is_some() {
            self.head = verify_cancel(&self.head, &s, now)?;
            self.pending = None;
            return Ok(Applied::RecoveryCancelled);
        }
        self.head = verify_next(&self.head, &s, now)?;
        Ok(Applied::Advanced)
    }

    /// Activates the pending recovery once `now >= valid_from` and
    /// `now >=` its receipt time `+ RECOVERY_DELAY` (the delay counts on this
    /// machine's clock, whatever the signer wrote). It was fully verified
    /// (shape, `OrgState::validate`, chain, signature) when applied. It is
    /// dropped instead (returns `None`) once `valid_until < now`, or if it no
    /// longer chains onto the head. The new head's `renewed_at` is the
    /// recovery's `issued_at`.
    pub fn tick(&mut self, now: u64) -> Option<Applied> {
        let (pending, since) = self.pending.as_ref()?;
        if pending.statement.valid_until < now {
            self.pending = None;
            return None;
        }
        let due = pending
            .statement
            .valid_from
            .max(since.saturating_add(RECOVERY_DELAY));
        if now < due {
            return None;
        }
        let st = self.pending.take()?.0.statement;
        if self.head.statement.seq.checked_add(1) != Some(st.seq) || st.prev != self.head.hash {
            return None;
        }
        self.head = Head {
            org_id: self.head.org_id.clone(),
            hash: st.hash(),
            renewed_at: st.issued_at,
            statement: st,
        };
        Some(Applied::RecoveryActivated)
    }
}
