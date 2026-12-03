//! Break-glass recovery when all owners lose their devices (spec 6.4).
//!
//! The recovery key alone may sign one `root` statement. `verify_recovery`
//! checks it; `Chain` then holds it as pending until its `valid_from`, at
//! least `RECOVERY_DELAY` after `issued_at`. Any statement that passes
//! `verify_next` against the current head in that window advances the head
//! and so cancels the recovery (it no longer chains). `tick` makes the
//! pending statement the head once its `valid_from` is reached.

use crate::error::OrgError;
use crate::statement::{OrgSig, SignedStatement};
use crate::verify::{verify_next, verify_recovery, Head};

/// The least time from a recovery's `issued_at` to its `valid_from`: 72 h.
pub const RECOVERY_DELAY: u64 = 72 * 3600;

/// A machine's verified head plus a recovery waiting out its delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub head: Head,
    pub pending_recovery: Option<SignedStatement>,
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
            pending_recovery: None,
        }
    }

    /// Applies `s` at time `now`. A pending recovery whose `valid_from` has
    /// passed is activated first (so a late owner statement can't cancel it);
    /// call `tick` before `apply` to see that `RecoveryActivated` event.
    ///
    /// - A statement with a recovery signature is checked by
    ///   `verify_recovery` and held as pending (`PendingRecovery`). A second
    ///   one while one is pending is refused (`Malformed`).
    /// - Any other statement must pass `verify_next` against the head; it
    ///   becomes the head (`Advanced`), and drops a pending recovery
    ///   (`RecoveryCancelled`).
    ///
    /// On error nothing changes, apart from that activation.
    pub fn apply(&mut self, s: SignedStatement, now: u64) -> Result<Applied, OrgError> {
        self.tick(now);
        if is_recovery(&s) {
            if self.pending_recovery.is_some() {
                return Err(OrgError::Malformed);
            }
            verify_recovery(&self.head, &s, now)?;
            self.pending_recovery = Some(s);
            return Ok(Applied::PendingRecovery);
        }
        self.head = verify_next(&self.head, &s, now)?;
        if self.pending_recovery.take().is_some() {
            Ok(Applied::RecoveryCancelled)
        } else {
            Ok(Applied::Advanced)
        }
    }

    /// Activates the pending recovery once `now >= valid_from`. It was fully
    /// verified (shape, `OrgState::validate`, chain, signature) when applied;
    /// it is dropped instead if it no longer chains onto the head.
    pub fn tick(&mut self, now: u64) -> Option<Applied> {
        let pending = self.pending_recovery.as_ref()?;
        if now < pending.statement.valid_from {
            return None;
        }
        let st = self.pending_recovery.take()?.statement;
        if self.head.statement.seq.checked_add(1) != Some(st.seq) || st.prev != self.head.hash {
            return None;
        }
        self.head = Head {
            org_id: self.head.org_id.clone(),
            hash: st.hash(),
            statement: st,
        };
        Some(Applied::RecoveryActivated)
    }
}
