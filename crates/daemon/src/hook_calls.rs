//! Which hook runs belong to one tool call (personal mode only).
//!
//! Claude Code can run two saiife hook entries for one tool call: the one in
//! the project's shared settings (*base*) and a personal one that blocks when
//! it fails (*blocking*). Both send the same `call`, a hash of the session and
//! Claude Code's id of the tool call. This memory answers two questions:
//!
//! - did a blocking run announce itself for this call? Only then may the base
//!   run wait for an approval;
//! - which approval did the first run of this call use? A grant is used up
//!   once; the other run of the same call gets the same answer, once. A third
//!   run gets none, also when the call's id comes back for another call.
//!
//! `call` is the caller's claim. It opens nothing on its own: a remembered
//! answer is bound to the caller and to the exact command, folder and session
//! (the grant's slot), and it ends with the process, with any lockdown and
//! after [`MEMORY`].

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long a call is remembered after it was last written to: longer than a
/// hook can wait (two minutes).
pub const MEMORY: Duration = Duration::from_secs(180);

/// At most this many calls; one more is not remembered.
pub const MAX_CALLS: usize = 512;

/// One tool call of one caller.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallId {
    pub uid: u32,
    /// Windows: the caller's SID.
    pub sid: Option<String>,
    /// The grant's slot: command, folder and session.
    pub slot: [u8; 32],
    pub call: [u8; 32],
}

/// Which of the two hook runs asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Base,
    Blocking,
}

/// What [`HookCalls::take_used`] says about a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Used {
    /// No run of this call has used a grant: look for one.
    No,
    /// The other run used this approval; this run has the same answer, now
    /// used up as well.
    Same(u64),
    /// This run had its answer: no grant, whatever there is.
    Spent,
}

#[derive(Debug)]
struct Entry {
    at: Instant,
    blocking: bool,
    request: Option<u64>,
    used: Option<u64>,
    base_done: bool,
    blocking_done: bool,
}

impl Entry {
    fn done(&mut self, role: Role) -> &mut bool {
        match role {
            Role::Base => &mut self.base_done,
            Role::Blocking => &mut self.blocking_done,
        }
    }
}

#[derive(Default)]
struct Memory {
    calls: HashMap<CallId, Entry>,
    /// Counts [`HookCalls::clear`].
    epoch: u64,
}

#[derive(Default)]
pub struct HookCalls {
    mem: Mutex<Memory>,
    /// Held by an op that looks a call up and then writes what it did for it:
    /// the two runs of a call must not pass each other there.
    turn: tokio::sync::Mutex<()>,
}

impl HookCalls {
    /// One look-up-then-write at a time.
    pub async fn turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.turn.lock().await
    }

    /// The blocking run of `k` announced itself. Whether that is remembered.
    pub fn note_blocking(&self, k: &CallId, now: Instant) -> bool {
        self.write(k, now, |e| e.blocking = true)
    }

    pub fn is_blocking(&self, k: &CallId, now: Instant) -> bool {
        self.read(k, now, |e| e.blocking).unwrap_or(false)
    }

    /// Changes with every [`HookCalls::clear`]; take it before the grant.
    pub fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// `role`'s run of `k` used the grant of `approval`. Not remembered when
    /// everything was forgotten since `epoch`.
    pub fn note_used(&self, k: &CallId, role: Role, approval: u64, epoch: u64, now: Instant) {
        let mut m = self.lock();
        if m.epoch != epoch {
            return;
        }
        write(&mut m, k, now, |e| {
            e.used = Some(approval);
            *e.done(role) = true;
        });
    }

    /// What is known for `role`'s run of `k`; an answer is given once.
    pub fn take_used(&self, k: &CallId, role: Role, now: Instant) -> Used {
        let mut m = self.lock();
        let Some(e) = m.calls.get_mut(k).filter(|e| live(e, now)) else {
            return Used::No;
        };
        let Some(n) = e.used else {
            return Used::No;
        };
        if std::mem::replace(e.done(role), true) {
            Used::Spent
        } else {
            Used::Same(n)
        }
    }

    /// `request` is the approval request of `k`.
    pub fn link(&self, k: &CallId, request: u64, now: Instant) {
        self.write(k, now, |e| e.request = Some(request));
    }

    pub fn linked(&self, k: &CallId, now: Instant) -> Option<u64> {
        self.read(k, now, |e| e.request)?
    }

    /// Forgets everything (lockdown).
    pub fn clear(&self) {
        let mut m = self.lock();
        m.calls.clear();
        m.epoch += 1;
    }

    /// Whether anything is remembered.
    #[cfg(test)]
    pub fn any(&self) -> bool {
        !self.lock().calls.is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, Memory> {
        self.mem.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn read<T>(&self, k: &CallId, now: Instant, f: impl FnOnce(&Entry) -> T) -> Option<T> {
        self.lock().calls.get(k).filter(|e| live(e, now)).map(f)
    }

    fn write(&self, k: &CallId, now: Instant, f: impl FnOnce(&mut Entry)) -> bool {
        write(&mut self.lock(), k, now, f)
    }
}

/// `false`: the memory is full and `k` is new.
fn write(m: &mut Memory, k: &CallId, now: Instant, f: impl FnOnce(&mut Entry)) -> bool {
    m.calls.retain(|_, e| live(e, now));
    if m.calls.len() >= MAX_CALLS && !m.calls.contains_key(k) {
        return false;
    }
    let e = m.calls.entry(k.clone()).or_insert(Entry {
        at: now,
        blocking: false,
        request: None,
        used: None,
        base_done: false,
        blocking_done: false,
    });
    e.at = now;
    f(e);
    true
}

fn live(e: &Entry, now: Instant) -> bool {
    now.saturating_duration_since(e.at) < MEMORY
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(call: u16) -> CallId {
        let mut c = [0; 32];
        c[..2].copy_from_slice(&call.to_be_bytes());
        CallId {
            uid: 1000,
            sid: None,
            slot: [1; 32],
            call: c,
        }
    }

    #[test]
    fn one_answer_per_role() {
        for (first, second) in [(Role::Base, Role::Blocking), (Role::Blocking, Role::Base)] {
            let (m, t, k) = (HookCalls::default(), Instant::now(), id(1));
            assert_eq!(m.take_used(&k, first, t), Used::No);
            m.note_used(&k, first, 7, m.epoch(), t);
            assert_eq!(m.take_used(&k, first, t), Used::Spent);
            assert_eq!(m.take_used(&k, second, t), Used::Same(7));
            assert_eq!(m.take_used(&k, second, t), Used::Spent);
            assert_eq!(m.take_used(&k, first, t), Used::Spent);
            assert_eq!(m.take_used(&id(2), second, t), Used::No);
        }
    }

    #[test]
    fn memory_ends() {
        let (m, t, k) = (HookCalls::default(), Instant::now(), id(1));
        assert!(m.note_blocking(&k, t));
        m.link(&k, 5, t);
        m.note_used(&k, Role::Base, 5, m.epoch(), t);
        let last = t + MEMORY - Duration::from_millis(1);
        assert!(m.is_blocking(&k, last));
        assert_eq!(m.linked(&k, last), Some(5));
        let over = t + MEMORY;
        assert!(!m.is_blocking(&k, over));
        assert_eq!(m.linked(&k, over), None);
        assert_eq!(m.take_used(&k, Role::Blocking, over), Used::No);
        // A restart.
        assert!(!HookCalls::default().is_blocking(&k, t));
    }

    #[test]
    fn a_full_memory_takes_no_new_call() {
        let (m, t) = (HookCalls::default(), Instant::now());
        for n in 0..MAX_CALLS as u16 {
            assert!(m.note_blocking(&id(n), t), "{n}");
        }
        let new = id(MAX_CALLS as u16);
        assert!(!m.note_blocking(&new, t));
        assert!(!m.is_blocking(&new, t));
        assert!(m.note_blocking(&id(0), t), "a known one still counts");
        // Room again once the old ones are over.
        assert!(m.note_blocking(&new, t + MEMORY));
    }

    #[test]
    fn a_use_from_before_a_clear_is_not_remembered() {
        let (m, t, k) = (HookCalls::default(), Instant::now(), id(1));
        let epoch = m.epoch();
        m.note_blocking(&k, t);
        m.clear();
        assert!(!m.is_blocking(&k, t));
        m.note_used(&k, Role::Base, 7, epoch, t);
        assert_eq!(m.take_used(&k, Role::Blocking, t), Used::No);
    }
}
