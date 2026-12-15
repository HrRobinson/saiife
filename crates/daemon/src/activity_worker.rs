//! The worker of a `type = "hub"` forward target: it reads the audit log,
//! rolls the owner's events into batches ([`crate::activity`]) and hands
//! each batch to the hub link through the [`Outbox`] until the hub says it
//! is done with it.
//!
//! - **What is sent does not show how much the machine logs.** A batch is
//!   cut when it carries an approval, when it is full, or [`HOLD`] after the
//!   last one was sent (at the start: after the worker started, or the claim
//!   began), and only when it has an item. Before it looks at the time the
//!   worker reads to the end the log had when it began to catch up, so the
//!   number of records never makes a batch go sooner, later or in other
//!   pieces, and a log that keeps growing holds nothing back. Records that
//!   are no events move the local cursor only.
//! - **A number names one content.** A batch is written to the state file
//!   with its epoch and number before it is first sent, and is sent again
//!   exactly like that, over reconnects and restarts, until its own
//!   `events_ok`. The next number is used only after that.
//! - **Each run has its own epoch**, and so has each claim and each start at
//!   the end of the log: a state file put back from a backup never puts new
//!   items under numbers the hub has.
//! - **Only for the confirmed owner.** With no owner nothing is read and
//!   nothing is kept in memory. Every wait looks at the owner each
//!   [`POLL`]. Under another claim (or another local user) than the state
//!   file's, the stored batch is thrown away and the worker starts at the
//!   end of the log.
//!
//! The state file `state/forward-<name>.hubstate` (0600, replaced
//! atomically, through the target's [`CursorGuard`]) holds the claim and its
//! owner, the cursor up to which every line is dealt with, and the batch
//! that waits for its `events_ok`. The open batch is in memory only: a
//! restart reads its lines again from the cursor. A file that is not
//! exactly what this worker writes is not used at all. The log is synced
//! before each state that names one of its lines: else a power cut could
//! take the line and leave the cursor, and the whole log would be sent
//! again.
//!
//! The audit log is read as the other targets read it
//! ([`crate::forwarder`]): after a retention gap or a new chain the worker
//! goes on at the oldest line left, and a gap is one `backlog_dropped`
//! record. Only a listed month file that cannot be opened is an error here
//! ([`Listed::Strict`]).

use crate::activity::{
    events_text, map_line, Answer, ClearOnDrop, Mapped, OpenBatch, Outbox, Pending, ANSWER_WAIT,
    DROPPED_REASON, HOLD, LATER_SECS, MAX_N, NO_ANSWER_FIRST, NO_ANSWER_MAX,
};
use crate::forwarder::{
    hub_state_path, line_hash, locate, locate_end, log_end, read_batch, stopped, write_private,
    Clock, Cursor, CursorGuard, Host, Listed, Pos, ReadErr, Setup, BACKOFF_MAX, BACKOFF_MIN, POLL,
};
use crate::workspace::{now_secs, ActivityOwner};
use saiife_audit::{store, Record};
use saiife_wire::events::{
    canonical_items, is_claim_id, is_epoch, validate_items, MAX_ITEMS, MAX_MSG_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{oneshot, watch};

/// The version of the state file.
const STATE_VERSION: u32 = 1;
/// The largest state file that is read: a full batch is at most 64 KiB, and
/// its quotes are escaped in the file.
const MAX_STATE_BYTES: u64 = 256 * 1024;
/// While there are no events the cursor is saved at most this often.
const SAVE_EVERY: Duration = Duration::from_secs(60);
/// One read of the log: this many lines and about this many bytes.
const READ_LINES: usize = MAX_ITEMS;
const READ_BYTES: usize = 1 << 20;

/// A [`Cursor`] on disk: there it always has its line's hash.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mark {
    seq: u64,
    hash: String,
}

impl Mark {
    fn of(c: &Cursor) -> Option<Mark> {
        c.hash.clone().map(|hash| Mark { seq: c.seq, hash })
    }

    fn cursor(&self) -> Cursor {
        Cursor {
            seq: self.seq,
            hash: Some(self.hash.clone()),
        }
    }

    fn valid(&self) -> bool {
        self.hash.len() == 64
            && self
                .hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }
}

/// The batch that waits for its `events_ok`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InFlight {
    epoch: String,
    n: u64,
    /// The canonical items, sent as they are.
    canonical: String,
    /// The last line the batch covers.
    end: Mark,
}

/// The state file. No `Debug`: it holds the claim id.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HubState {
    v: u32,
    /// The claim, and the local user it was confirmed for, that everything
    /// below belongs to.
    claim: String,
    user: String,
    uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
    /// Every line up to here is dealt with.
    cursor: Option<Mark>,
    in_flight: Option<InFlight>,
}

impl HubState {
    fn new(o: &ActivityOwner) -> HubState {
        HubState {
            v: STATE_VERSION,
            claim: o.claim.clone(),
            user: o.user.clone(),
            uid: o.uid,
            sid: o.sid.clone(),
            cursor: None,
            in_flight: None,
        }
    }

    /// Whether this is the state of `o`'s claim.
    fn is_of(&self, o: &ActivityOwner) -> bool {
        self.claim == o.claim && self.user == o.user && o.is(self.uid, self.sid.as_deref())
    }

    /// Whether every part is something this worker writes.
    fn valid(&self) -> bool {
        self.v == STATE_VERSION
            && is_claim_id(&self.claim)
            && self.cursor.as_ref().is_none_or(Mark::valid)
            && self.in_flight.as_ref().is_none_or(InFlight::valid)
    }
}

impl InFlight {
    fn valid(&self) -> bool {
        is_epoch(&self.epoch)
            && (1..=MAX_N).contains(&self.n)
            && self.end.valid()
            && self.items().is_some()
            && self.fits(MAX_MSG_BYTES)
    }

    /// Whether the whole message is at most `limit` bytes.
    fn fits(&self, limit: usize) -> bool {
        let claim = "0".repeat(32);
        events_text(
            &self.epoch,
            self.n,
            &claim,
            self.canonical.as_bytes(),
            &[0; 64],
        )
        .is_some_and(|t| t.len() <= limit)
    }

    /// The items, if `canonical` is the canonical text of a batch of the
    /// vocabulary. Their times are not compared with the clock: a batch
    /// stays what it is when the clock is changed.
    fn items(&self) -> Option<Value> {
        let items: Value = serde_json::from_str(&self.canonical).ok()?;
        let same = canonical_items(&items).ok()? == self.canonical.as_bytes();
        (same && validate_items(&items, u64::MAX).is_ok()).then_some(items)
    }
}

/// What is at the state file's path.
enum Stored {
    Missing,
    /// Not a file this worker wrote.
    Garbled,
    State(Box<HubState>),
}

/// Reads the state file. `Err` is an I/O error, worth another try; it names
/// nothing of the content.
fn read_state(path: &Path) -> io::Result<Stored> {
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Stored::Missing),
        Err(e) => return Err(e),
    };
    if crate::fsx::is_link(&md) || !md.is_file() || md.len() > MAX_STATE_BYTES {
        return Ok(Stored::Garbled);
    }
    let f = store::open_regular(path).ok_or_else(|| io::Error::other("cannot open it"))?;
    let mut body = Vec::new();
    f.take(MAX_STATE_BYTES + 1).read_to_end(&mut body)?;
    if body.len() as u64 > MAX_STATE_BYTES {
        return Ok(Stored::Garbled);
    }
    Ok(match serde_json::from_slice::<HubState>(&body) {
        Ok(s) if s.valid() => Stored::State(Box::new(s)),
        _ => Stored::Garbled,
    })
}

fn new_epoch() -> Result<String, String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| format!("no randomness: {e}"))?;
    Ok(saiife_wire::b64::hex(&b))
}

/// One line that was read: its cursor (with a `seq`) and what it maps to.
struct Step {
    cursor: Option<Cursor>,
    mapped: Mapped,
}

/// Which local I/O went wrong: a write error is not over because the next
/// read went well.
#[derive(Clone, Copy)]
enum Io {
    Read,
    Write,
}

/// The waits after local I/O errors, and whether this run of errors was
/// warned about.
struct Trouble {
    next: Duration,
    warned: bool,
}

impl Trouble {
    const NONE: Trouble = Trouble {
        next: BACKOFF_MIN,
        warned: false,
    };
}

/// The batch's answer, if one will come.
async fn answered(rx: &mut Option<oneshot::Receiver<Answer>>) -> Option<Answer> {
    rx.as_mut()?.await.ok()
}

enum Flow {
    Go,
    Stop,
}

/// Why a wait ended.
enum Woke {
    Time,
    Append,
    Answer(Answer),
    /// The activity owner is not the one the worker works for.
    Owner,
    Stop,
}

/// The worker of one `hub` target.
pub struct HubWorker {
    name: String,
    guard: Arc<CursorGuard>,
    gen: u64,
    audit_dir: PathBuf,
    state_path: PathBuf,
    outbox: Arc<Outbox>,
    host: Weak<dyn Host>,
    clock: Arc<dyn Clock>,
    appended: watch::Receiver<u64>,
    /// The writer is there (else the log is only polled).
    appends: bool,
    stop: watch::Receiver<bool>,
    /// The most bytes of a message ([`MAX_MSG_BYTES`]; tests use less).
    limit: usize,
    /// A first batch of this run was acknowledged (recorded once).
    connected: bool,
    reads: Trouble,
    writes: Trouble,

    /// The owner everything below belongs to.
    owner: Option<ActivityOwner>,
    /// `None` until the state file was read.
    state: Option<HubState>,
    /// `state` is ahead of the file: it is saved before anything else.
    unsaved: bool,
    /// The epoch of this run and the last number used in it.
    run: Option<(String, u64)>,
    /// Go to the end of the log first.
    need_end: bool,
    /// Where to read on; `None`: to be found from `read`.
    pos: Option<Pos>,
    /// The end the log had when the worker began to catch up: there it
    /// looks whether something is due.
    goal: Option<Pos>,
    /// The last line read that has a `seq`.
    read: Option<Cursor>,
    /// Lines that were read but are not in a batch yet: the rest of one
    /// read after a full batch was cut.
    queue: VecDeque<Step>,
    open: OpenBatch,
    /// The last line dealt with in `open`.
    open_end: Option<Cursor>,
    /// When a batch last went to the outbox, or when this owner's work
    /// began.
    last_sent: Duration,
    last_saved: Duration,
    /// The next wait after an unanswered batch.
    backoff: Duration,
}

impl HubWorker {
    /// The worker of target `name`; it writes only while `gen` is `guard`'s
    /// generation.
    pub(crate) fn new(
        name: String,
        setup: &Setup,
        gen: u64,
        guard: Arc<CursorGuard>,
        stop: watch::Receiver<bool>,
    ) -> HubWorker {
        let now = setup.clock.now();
        HubWorker {
            state_path: hub_state_path(&setup.state_dir, &name),
            name,
            guard,
            gen,
            audit_dir: setup.audit_dir.clone(),
            outbox: Arc::clone(&setup.activity),
            host: setup.host.clone(),
            clock: Arc::clone(&setup.clock),
            appended: setup.appended.clone(),
            appends: true,
            stop,
            limit: MAX_MSG_BYTES,
            connected: false,
            reads: Trouble::NONE,
            writes: Trouble::NONE,
            owner: None,
            state: None,
            unsaved: false,
            run: None,
            need_end: false,
            pos: None,
            goal: None,
            read: None,
            queue: VecDeque::new(),
            open: OpenBatch::new(MAX_MSG_BYTES),
            open_end: None,
            last_sent: now,
            last_saved: now,
            backoff: NO_ANSWER_FIRST,
        }
    }

    pub async fn run(mut self) {
        while let Flow::Go = self.step().await {}
        self.save_at_stop().await;
    }

    fn warn(&self, what: &str) {
        eprintln!("saiife: warning: forward {}: {what}", self.name);
    }

    fn record(&self, event: &str, fill: impl FnOnce(&mut Record)) {
        let Some(h) = self.host.upgrade() else {
            return;
        };
        let mut r = h.new_forward_record(&format!("forward {} {event}", self.name));
        r.extra.insert("event".into(), event.into());
        r.extra.insert("target".into(), self.name.clone().into());
        fill(&mut r);
        h.append_forward_record(r);
    }

    fn owner_now(&self) -> Option<ActivityOwner> {
        // Without a claim id there is nothing to send under (fail closed).
        self.host
            .upgrade()
            .and_then(|h| h.activity_owner())
            .filter(|o| is_claim_id(&o.claim))
    }

    /// Work for `owner` from now on: everything in memory is dropped.
    fn begin(&mut self, owner: Option<ActivityOwner>) {
        let now = self.clock.now();
        self.owner = owner;
        self.state = None;
        self.unsaved = false;
        self.run = None;
        self.need_end = false;
        self.pos = None;
        self.read = None;
        self.queue = VecDeque::new();
        self.reset_open();
        self.last_sent = now;
        self.last_saved = now;
        self.backoff = NO_ANSWER_FIRST;
        self.reads = Trouble::NONE;
        self.writes = Trouble::NONE;
    }

    fn reset_open(&mut self) {
        self.open = OpenBatch::new(self.limit);
        self.open_end = None;
        self.goal = None;
    }

    /// Waits until the clock shows `until`, the next append (`on_append`),
    /// the answer, a stop or another owner. No sleep is longer than
    /// [`POLL`], so a changed owner is noticed within it.
    async fn wait(
        &mut self,
        until: Duration,
        on_append: bool,
        mut answer: Option<oneshot::Receiver<Answer>>,
    ) -> Woke {
        loop {
            if self.host.strong_count() == 0 || *self.stop.borrow() {
                return Woke::Stop;
            }
            if self.owner_now() != self.owner {
                return Woke::Owner;
            }
            let now = self.clock.now();
            if now >= until {
                return Woke::Time;
            }
            let nap = self.clock.sleep((until - now).min(POLL));
            tokio::select! {
                biased;
                _ = stopped(&mut self.stop) => return Woke::Stop,
                a = answered(&mut answer), if answer.is_some() => match a {
                    Some(a) => return Woke::Answer(a),
                    // Another batch took its place: no answer will come.
                    None => answer = None,
                },
                r = self.appended.changed(), if on_append && self.appends => {
                    if r.is_ok() {
                        return Woke::Append;
                    }
                    self.appends = false;
                }
                _ = nap => {}
            }
        }
    }

    async fn pause(&mut self, d: Duration, on_append: bool) -> Flow {
        let until = self.clock.now().saturating_add(d);
        match self.wait(until, on_append, None).await {
            Woke::Stop => Flow::Stop,
            _ => Flow::Go,
        }
    }

    /// A local I/O error: one warning for each run of them, and a growing
    /// wait.
    async fn trouble(&mut self, io: Io, what: &str) -> Flow {
        let t = match io {
            Io::Read => &mut self.reads,
            Io::Write => &mut self.writes,
        };
        let d = t.next;
        t.next = (d * 2).min(BACKOFF_MAX);
        if !std::mem::replace(&mut t.warned, true) {
            self.warn(what);
        }
        self.pause(d, false).await
    }

    /// Work that only reads, off the async threads. `Err`: a stop, or
    /// another owner meanwhile (a whole log can take a while); the work ends
    /// by itself and its result is not used. How much of it can be left
    /// behind is bounded ([`CursorGuard::blocking`]).
    async fn reading<T: Send + 'static>(
        &mut self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<Result<T, String>, Flow> {
        let guard = Arc::clone(&self.guard);
        let work = guard.blocking(f);
        tokio::pin!(work);
        loop {
            let nap = self.clock.sleep(POLL);
            tokio::select! {
                biased;
                _ = stopped(&mut self.stop) => return Err(Flow::Stop),
                r = &mut work => return Ok(r),
                _ = nap => {
                    if self.owner_now() != self.owner {
                        return Err(Flow::Go);
                    }
                }
            }
        }
    }

    /// Replaces the state file with `s`, once every line `s` names is
    /// durable. Never cancelled half-way. `false`: another worker took over,
    /// nothing was written.
    async fn write(&self, s: &HubState) -> Result<bool, String> {
        let body = serde_json::to_vec(s).map_err(|_| "cannot encode the state".to_string())?;
        if s.cursor.is_some() || s.in_flight.is_some() {
            self.sync_log().await?;
        }
        let (guard, gen, path) = (Arc::clone(&self.guard), self.gen, self.state_path.clone());
        self.guard
            .blocking(move || guard.write_with(gen, || write_private(&path, &body)))
            .await?
            .map_err(|e| format!("cannot write the activity state: {e}"))
    }

    /// Makes the log durable up to every line read so far: its lines by the
    /// audit writer, the name of a new month file here.
    async fn sync_log(&self) -> Result<(), String> {
        let synced = match self.host.upgrade() {
            Some(h) => h.sync_log(),
            None => return Err("the daemon is stopping".into()),
        };
        synced.await?;
        let dir = self.audit_dir.clone();
        self.guard
            .blocking(move || crate::fsx::sync_dir(&dir))
            .await?
            .map_err(|e| format!("cannot sync the audit directory: {e}"))
    }

    /// One thing to do. Nothing is sent, read or cut before the owner was
    /// compared with the one the memory belongs to.
    async fn step(&mut self) -> Flow {
        if self.host.strong_count() == 0 || *self.stop.borrow() {
            return Flow::Stop;
        }
        let owner = self.owner_now();
        if owner != self.owner {
            self.begin(owner);
        }
        let Some(owner) = self.owner.clone() else {
            return self.pause(POLL, true).await;
        };
        if self.state.is_none() {
            return self.load(&owner).await;
        }
        if self.unsaved {
            return self.save().await;
        }
        if let Some(f) = self.state.as_ref().and_then(|s| s.in_flight.clone()) {
            return self.deliver(f, owner).await;
        }
        if self.need_end {
            return self.go_to_end().await;
        }
        while let Some(s) = self.queue.front() {
            if !self.open.add(&s.mapped) {
                return self.cut().await;
            }
            if let Some(Step {
                cursor: Some(c), ..
            }) = self.queue.pop_front()
            {
                self.open_end = Some(c);
            }
        }
        let Some(pos) = self.pos.clone() else {
            return self.find().await;
        };
        self.read_on(pos, owner).await
    }

    /// Reads the state file for `owner`. Anything but a good state of this
    /// very claim starts at the end of the log.
    async fn load(&mut self, owner: &ActivityOwner) -> Flow {
        let (guard, path) = (Arc::clone(&self.guard), self.state_path.clone());
        let stored = match self
            .reading(move || guard.read_with(|| read_state(&path)))
            .await
        {
            Err(f) => return f,
            Ok(Ok(Ok(s))) => s,
            Ok(Ok(Err(e))) => {
                return self
                    .trouble(Io::Read, &format!("cannot read the activity state: {e}"))
                    .await
            }
            Ok(Err(e)) => return self.trouble(Io::Read, &e).await,
        };
        self.reads = Trouble::NONE;
        if let Stored::Garbled = stored {
            self.warn("the activity state file is not valid; starting at the end of the log");
        }
        let state = match stored {
            Stored::State(s) if s.is_of(owner) => *s,
            _ => HubState::new(owner),
        };
        let last = state.in_flight.as_ref().map(|f| &f.end);
        self.read = last.or(state.cursor.as_ref()).map(Mark::cursor);
        self.need_end = self.read.is_none();
        self.state = Some(state);
        Flow::Go
    }

    async fn save(&mut self) -> Flow {
        let Some(s) = self.state.clone() else {
            return Flow::Go;
        };
        match self.write(&s).await {
            Ok(true) => {
                self.unsaved = false;
                self.last_saved = self.clock.now();
                self.writes = Trouble::NONE;
                Flow::Go
            }
            Ok(false) => Flow::Stop,
            Err(e) => self.trouble(Io::Write, &e).await,
        }
    }

    /// Skips what is in the log. The numbers of a batch made after a skip
    /// do not go on from those before it.
    async fn go_to_end(&mut self) -> Flow {
        let dir = self.audit_dir.clone();
        self.appended.borrow_and_update();
        let end = match self.reading(move || locate_end(&dir, Listed::Strict)).await {
            Err(f) => return f,
            Ok(Ok(Ok(end))) => end,
            Ok(Ok(Err(e)) | Err(e)) => return self.trouble(Io::Read, &e).await,
        };
        self.reads = Trouble::NONE;
        self.need_end = false;
        self.run = None;
        // An empty log: nothing to skip.
        let (cursor, pos) = end.map_or((None, None), |(c, p)| (c, Some(p)));
        if let Some(s) = &mut self.state {
            s.cursor = cursor.as_ref().and_then(Mark::of);
        }
        self.read = cursor;
        self.pos = pos;
        self.unsaved = true;
        Flow::Go
    }

    /// Finds the place after the last line read.
    async fn find(&mut self) -> Flow {
        let (dir, c) = (self.audit_dir.clone(), self.read.clone());
        self.appended.borrow_and_update();
        match self
            .reading(move || locate(&dir, c.as_ref(), Listed::Strict))
            .await
        {
            Err(f) => f,
            Ok(Ok(Ok(Some((pos, dropped))))) => {
                self.reads = Trouble::NONE;
                if let Some((from, to)) = dropped {
                    self.record("backlog_dropped", |r| {
                        r.extra.insert("from_seq".into(), from.into());
                        r.extra.insert("to_seq".into(), to.into());
                        r.reason =
                            Some("retention deleted records this target had not received".into());
                    });
                    // In memory only: no line to hash.
                    self.read = Some(Cursor {
                        seq: to,
                        hash: None,
                    });
                }
                self.pos = Some(pos);
                Flow::Go
            }
            // No log yet.
            Ok(Ok(Ok(None))) => self.pause(POLL, true).await,
            Ok(Ok(Err(e)) | Err(e)) => self.trouble(Io::Read, &e).await,
        }
    }

    /// Reads the next lines into the queue. At the goal and at the end of
    /// the log it does what is due there; at the end, it else waits.
    async fn read_on(&mut self, pos: Pos, owner: ActivityOwner) -> Flow {
        if self.goal.as_ref().is_some_and(|g| pos.reached(g)) {
            self.goal = None;
            if let Some(f) = self.due().await {
                return f;
            }
        }
        // Appends before this read are in it: only a later one wakes.
        self.appended.borrow_and_update();
        let (dir, name) = (self.audit_dir.clone(), self.name.clone());
        let now = now_secs();
        let goal = self.goal.take();
        let work = move || {
            // Looked up before the read: at the latest an empty read is
            // past it.
            let goal = match goal {
                Some(g) => Some(g),
                None => log_end(&dir)?,
            };
            let b = read_batch(&dir, &pos, READ_LINES, READ_BYTES)?;
            let steps: VecDeque<Step> = b
                .lines
                .iter()
                .map(|l| {
                    let (seq, mapped) = map_line(l, &name, now, Some(&owner));
                    let cursor = seq.map(|seq| Cursor {
                        seq,
                        hash: Some(line_hash(l)),
                    });
                    Step { cursor, mapped }
                })
                .collect();
            Ok::<_, ReadErr>((steps, b.next, goal))
        };
        let (steps, next, goal) = match self.reading(work).await {
            Err(f) => return f,
            Ok(Ok(Ok(x))) => x,
            Ok(Ok(Err(ReadErr::Gone))) => {
                // The file was replaced or deleted: find the place again.
                // With no line to find it by, that is the end of the log.
                self.pos = None;
                self.need_end = self.read.is_none();
                return self.pause(POLL, false).await;
            }
            Ok(Ok(Err(ReadErr::Io(e))) | Err(e)) => return self.trouble(Io::Read, &e).await,
        };
        self.reads = Trouble::NONE;
        self.pos = Some(next);
        if !steps.is_empty() {
            if let Some(c) = steps.iter().rev().find_map(|s| s.cursor.clone()) {
                self.read = Some(c);
            }
            self.queue = steps;
            self.goal = goal;
            return Flow::Go;
        }
        if let Some(f) = self.due().await {
            return f;
        }
        let nap = if self.open.is_empty() {
            POLL
        } else {
            let hold = self.last_sent.saturating_add(HOLD);
            POLL.min(hold.saturating_sub(self.clock.now()))
        };
        self.pause(nap, true).await
    }

    /// Cuts the open batch if it is time to; with no item in it, moves the
    /// cursor on if it is time to. `None`: nothing is due.
    async fn due(&mut self) -> Option<Flow> {
        let now = self.clock.now();
        if self.open.is_empty() {
            let save = now >= self.last_saved.saturating_add(SAVE_EVERY);
            return (save && self.pass_by()).then_some(Flow::Go);
        }
        let due =
            self.open.urgent() || self.open.is_full() || now >= self.last_sent.saturating_add(HOLD);
        if due {
            return Some(self.cut().await);
        }
        None
    }

    /// With no item in the open batch: moves the cursor past its lines, to
    /// be saved. `false` when it is there already.
    fn pass_by(&mut self) -> bool {
        let Some(m) = self.open_end.as_ref().and_then(Mark::of) else {
            return false;
        };
        let Some(s) = &mut self.state else {
            return false;
        };
        s.cursor = Some(m);
        self.unsaved = true;
        self.note_dropped();
        self.reset_open();
        true
    }

    /// One local `forward` record counting the open batch's dropped
    /// records.
    fn note_dropped(&self) {
        let count = self.open.dropped();
        if count > 0 {
            self.record("activity_dropped", |r| {
                r.extra.insert("count".into(), count.into());
                r.reason = Some(DROPPED_REASON.into());
            });
        }
    }

    /// Gives the open batch its number and stores it. Only a stored batch
    /// is ever sent; after a write error the batch stays open.
    async fn cut(&mut self) -> Flow {
        let (Some(state), Some(end)) = (&self.state, self.open_end.as_ref().and_then(Mark::of))
        else {
            // Every item's line has a cursor.
            return self
                .trouble(Io::Write, "an activity batch without a cursor")
                .await;
        };
        let name = match &self.run {
            Some((e, n)) if *n < MAX_N => Ok((e.clone(), n + 1)),
            _ => new_epoch().map(|e| (e, 1)),
        };
        let (epoch, n) = match name {
            Ok(x) => x,
            Err(e) => return self.trouble(Io::Write, &e).await,
        };
        let canonical = canonical_items(&self.open.items())
            .ok()
            .and_then(|c| String::from_utf8(c).ok());
        let Some(canonical) = canonical else {
            return self
                .trouble(Io::Write, "activity items do not encode")
                .await;
        };
        let mut next = state.clone();
        next.in_flight = Some(InFlight {
            epoch: epoch.clone(),
            n,
            canonical,
            end,
        });
        match self.write(&next).await {
            Ok(true) => {
                self.writes = Trouble::NONE;
                self.state = Some(next);
                self.last_saved = self.clock.now();
                self.run = Some((epoch, n));
                self.note_dropped();
                self.reset_open();
                Flow::Go
            }
            Ok(false) => Flow::Stop,
            Err(e) => self.trouble(Io::Write, &e).await,
        }
    }

    /// Hands the stored batch to the hub link and waits for the answer;
    /// without an `events_ok` the same batch goes again after a wait.
    async fn deliver(&mut self, f: InFlight, owner: ActivityOwner) -> Flow {
        let Some(items) = f.items() else {
            return self
                .trouble(Io::Write, "the stored activity batch is not valid")
                .await;
        };
        let outbox = Arc::clone(&self.outbox);
        let id = outbox.next_id();
        let rx = outbox.put(Pending {
            id,
            epoch: f.epoch,
            n: f.n,
            claim: owner.claim.clone(),
            canonical: f.canonical.into_bytes(),
            items,
            owner: Some(owner),
        });
        let clear = ClearOnDrop(&outbox, id);
        self.last_sent = self.clock.now();
        let until = self.last_sent.saturating_add(ANSWER_WAIT);
        let woke = self.wait(until, false, Some(rx)).await;
        drop(clear);
        match woke {
            Woke::Stop => Flow::Stop,
            Woke::Owner | Woke::Append => Flow::Go,
            Woke::Answer(Answer::Ok { .. }) => {
                if let Some(s) = &mut self.state {
                    s.cursor = Some(f.end);
                    s.in_flight = None;
                }
                self.unsaved = true;
                self.backoff = NO_ANSWER_FIRST;
                if !self.connected {
                    self.connected = true;
                    self.record("connected", |_| {});
                }
                Flow::Go
            }
            Woke::Answer(Answer::Later(s)) => {
                self.backoff = NO_ANSWER_FIRST;
                let s = s.clamp(*LATER_SECS.start(), *LATER_SECS.end());
                self.pause(Duration::from_secs(s), false).await
            }
            // Built for an owner that is no longer the owner.
            Woke::Answer(Answer::Rebuild) => self.pause(POLL, false).await,
            Woke::Time => {
                let d = self.backoff;
                self.backoff = d.saturating_mul(2).min(NO_ANSWER_MAX);
                self.pause(d, false).await
            }
        }
    }

    /// At a stop: one try to save how far the worker came. Lines whose
    /// items were not cut yet are read again.
    async fn save_at_stop(&mut self) {
        if self.state.is_none() || self.owner_now() != self.owner {
            return;
        }
        let waits = self.state.as_ref().is_some_and(|s| s.in_flight.is_some());
        if !waits && self.open.is_empty() {
            self.pass_by();
        }
        if !self.unsaved {
            return;
        }
        if let Some(Err(e)) = match &self.state {
            Some(s) => Some(self.write(s).await),
            None => None,
        } {
            self.warn(&e);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::forwarder::SyncFuture;
    use serde_json::json;
    use std::future::Future;
    use std::io::Write;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    const CLAIM: &str = "0123456789abcdef0123456789abcdef";
    const CLAIM2: &str = "fedcba9876543210fedcba9876543210";
    const EPOCH: &str = "00112233aabbccdd";
    const TS: &str = "2025-12-09T11:34:56.789Z";
    const MINUTE: Duration = Duration::from_secs(60);
    const SEC: Duration = Duration::from_secs(1);

    fn owner() -> ActivityOwner {
        ActivityOwner {
            v: 2,
            user: "alice".into(),
            uid: 1000,
            sid: None,
            since: 0,
            claim: CLAIM.into(),
        }
    }

    /// The same user, confirmed in the same second under another claim.
    fn owner2() -> ActivityOwner {
        ActivityOwner {
            claim: CLAIM2.into(),
            ..owner()
        }
    }

    /// Tokio's paused time: it moves only while every task waits and no
    /// file is being read or written.
    struct PausedClock(tokio::time::Instant);

    impl Clock for PausedClock {
        fn now(&self) -> Duration {
            self.0.elapsed()
        }
        fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            Box::pin(tokio::time::sleep(d))
        }
    }

    /// More owner checks than any test makes at one instant of the paused
    /// time.
    const SPIN: usize = 50_000;

    struct TestHost {
        owner: Arc<Mutex<Option<ActivityOwner>>>,
        records: Mutex<Vec<Record>>,
        /// Runs at each look at the owner: the worker looks before each
        /// thing it does.
        hook: Mutex<Option<Box<dyn FnMut() + Send>>>,
        /// The instant of the last look, and the looks at that instant.
        looks: Mutex<(Option<tokio::time::Instant>, usize)>,
        spun: AtomicBool,
        state_path: PathBuf,
        /// What the state file held at each sync of the log.
        syncs: Mutex<Vec<Option<Value>>>,
        sync_fails: AtomicBool,
    }

    impl TestHost {
        /// Paused time stands still while a worker never waits, and with it
        /// every timeout of the test: such a worker panics here.
        fn watch(&self) {
            let now = tokio::time::Instant::now();
            let n = {
                let mut l = self.looks.lock().unwrap();
                *l = match *l {
                    (Some(at), n) if at == now => (Some(at), n + 1),
                    _ => (Some(now), 1),
                };
                l.1
            };
            if n > SPIN {
                self.spun.store(true, Ordering::SeqCst);
                panic!("the worker never waits");
            }
        }
    }

    impl Host for TestHost {
        fn new_forward_record(&self, input: &str) -> Record {
            serde_json::from_value(json!({"v": 2, "ts": TS, "uid": 0, "agent": "saiife",
                "project": "", "kind": "forward", "tool": "forward", "input": input,
                "decision": "allow", "saiife": "test"}))
            .unwrap()
        }
        fn append_forward_record(&self, rec: Record) {
            self.records.lock().unwrap().push(rec);
        }
        fn notify_forward_failing(&self, _target: &str, _summary: &str) {}
        fn activity_owner(&self) -> Option<ActivityOwner> {
            self.watch();
            if let Some(f) = &mut *self.hook.lock().unwrap() {
                f();
            }
            self.owner.lock().unwrap().clone()
        }
        fn sync_log(&self) -> SyncFuture {
            let body = std::fs::read(&self.state_path).ok();
            let state = body.and_then(|b| serde_json::from_slice(&b).ok());
            self.syncs.lock().unwrap().push(state);
            let fails = self.sync_fails.load(Ordering::SeqCst);
            Box::pin(async move {
                if fails {
                    return Err("no sync".into());
                }
                Ok(())
            })
        }
    }

    fn deny(agent: &str) -> Value {
        json!({"decision": "deny", "agent": agent, "pack": "core.git",
            "rule": "x", "rule_id": "force-push"})
    }

    fn allow() -> Value {
        json!({"decision": "allow"})
    }

    /// An item that never rolls up and is not urgent.
    fn lockdown() -> Value {
        json!({"kind": "lockdown", "action": "on"})
    }

    fn approval(id: u64) -> Value {
        json!({"kind": "approval", "action": "created", "decision": "ask",
            "id": id, "type": "command"})
    }

    /// A log, a state dir, an outbox and at most one worker.
    struct W {
        tmp: tempfile::TempDir,
        log: PathBuf,
        seq: u64,
        tx: watch::Sender<u64>,
        outbox: Arc<Outbox>,
        host: Arc<TestHost>,
        clock: Arc<PausedClock>,
        guard: Arc<CursorGuard>,
        limit: usize,
        live: Option<(watch::Sender<bool>, tokio::task::JoinHandle<()>)>,
    }

    impl W {
        /// A log with two records, written before any worker started.
        fn new() -> W {
            let tmp = tempfile::tempdir().unwrap();
            let audit = tmp.path().join("audit");
            std::fs::create_dir_all(&audit).unwrap();
            let state_path = hub_state_path(&tmp.path().join("root"), "hub");
            let mut w = W {
                log: audit.join("2000-01.jsonl"),
                tmp,
                seq: 0,
                tx: watch::channel(0).0,
                outbox: Arc::default(),
                host: Arc::new(TestHost {
                    owner: Arc::new(Mutex::new(Some(owner()))),
                    records: Mutex::default(),
                    hook: Mutex::default(),
                    looks: Mutex::default(),
                    spun: AtomicBool::new(false),
                    state_path,
                    syncs: Mutex::default(),
                    sync_fails: AtomicBool::new(false),
                }),
                clock: Arc::new(PausedClock(tokio::time::Instant::now())),
                guard: Arc::default(),
                limit: MAX_MSG_BYTES,
                live: None,
            };
            w.append([approval(900), allow()]);
            w
        }

        async fn started() -> W {
            let mut w = W::new();
            w.start().await;
            w
        }

        fn line(&mut self, v: &Value) -> String {
            self.seq += 1;
            let mut r = json!({"v": 2, "seq": self.seq, "ts": TS, "uid": 1000,
                "agent": "claude", "project": "/home/u/zqproj", "tool": "Bash",
                "input": "zqinput", "decision": "allow", "saiife": "1.0.0"});
            for (k, x) in v.as_object().unwrap() {
                r[k] = x.clone();
            }
            format!("{r}\n")
        }

        fn append(&mut self, recs: impl IntoIterator<Item = Value>) {
            let text: String = recs.into_iter().map(|v| self.line(&v)).collect();
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log)
                .unwrap();
            f.write_all(text.as_bytes()).unwrap();
            self.tx.send_modify(|n| *n += 1);
        }

        fn allows(&mut self, n: usize) {
            self.append((0..n).map(|_| allow()));
        }

        fn state_dir(&self) -> PathBuf {
            self.tmp.path().join("root")
        }

        fn state_path(&self) -> PathBuf {
            hub_state_path(&self.state_dir(), "hub")
        }

        fn state(&self) -> Value {
            serde_json::from_slice(&std::fs::read(self.state_path()).unwrap()).unwrap()
        }

        fn put_state(&self, body: &[u8]) {
            let p = self.state_path();
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }

        /// No state can be written (or read) until [`Self::mend`].
        fn break_state(&self) {
            let d = self.state_dir();
            std::fs::rename(d.join("state"), d.join("away")).unwrap();
            std::fs::write(d.join("state"), "").unwrap();
        }

        fn mend(&self) {
            let d = self.state_dir();
            std::fs::remove_file(d.join("state")).unwrap();
            std::fs::rename(d.join("away"), d.join("state")).unwrap();
        }

        /// No log can be read (or written) until [`Self::mend_log`].
        fn break_log(&self) {
            let dir = self.log.parent().unwrap();
            std::fs::rename(dir, dir.with_file_name("away")).unwrap();
            std::fs::write(dir, "").unwrap();
        }

        fn mend_log(&self) {
            let dir = self.log.parent().unwrap();
            std::fs::remove_file(dir).unwrap();
            std::fs::rename(dir.with_file_name("away"), dir).unwrap();
        }

        /// From now on the log grows by one record each time the worker
        /// does something, `most` times; how many there are so far.
        fn grows(&mut self, most: usize) -> Arc<AtomicUsize> {
            let lines: Vec<String> = (0..most).map(|_| self.line(&allow())).collect();
            let mut lines = lines.into_iter();
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&self.log)
                .unwrap();
            let grown = Arc::new(AtomicUsize::new(0));
            let n = Arc::clone(&grown);
            *self.host.hook.lock().unwrap() = Some(Box::new(move || {
                if let Some(l) = lines.next() {
                    f.write_all(l.as_bytes()).unwrap();
                    n.fetch_add(1, Ordering::SeqCst);
                }
            }));
            grown
        }

        /// A worker that does not run, and its stop.
        fn worker(&self) -> (watch::Sender<bool>, HubWorker) {
            let host: Arc<dyn Host> = self.host.clone();
            let setup = Setup {
                audit_dir: self.log.parent().unwrap().to_path_buf(),
                state_dir: self.state_dir(),
                appended: self.tx.subscribe(),
                clock: self.clock.clone(),
                host: Arc::downgrade(&host),
                make: Arc::new(|_, _| Err("no transport".into())),
                activity: Arc::clone(&self.outbox),
                send_timeout: SEC,
            };
            let (tx, rx) = watch::channel(false);
            let gen = self.guard.next_gen();
            let mut w = HubWorker::new("hub".into(), &setup, gen, Arc::clone(&self.guard), rx);
            w.limit = self.limit;
            (tx, w)
        }

        async fn start(&mut self) {
            assert!(self.live.is_none());
            let (tx, w) = self.worker();
            self.live = Some((tx, tokio::spawn(w.run())));
            self.settle().await;
        }

        async fn stop(&mut self) {
            let (tx, join) = self.live.take().unwrap();
            tx.send(true).unwrap();
            tokio::time::timeout(SEC, join)
                .await
                .expect("the worker did not stop")
                .unwrap();
            assert_eq!(self.outbox.pending(), None);
        }

        /// As a crash: nothing is saved.
        async fn kill(&mut self) {
            let (_tx, join) = self.live.take().unwrap();
            join.abort();
            assert!(join.await.unwrap_err().is_cancelled());
        }

        /// Until the worker has done all it can do now.
        async fn settle(&self) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        fn set_owner(&self, o: Option<ActivityOwner>) {
            *self.host.owner.lock().unwrap() = o;
        }

        /// The next batch in the outbox, and how long it took.
        async fn next(&self, within: Duration) -> (Pending, Duration) {
            let from = tokio::time::Instant::now();
            loop {
                if let Some(p) = self.outbox.pending() {
                    return (p, from.elapsed());
                }
                assert!(from.elapsed() <= within, "no batch within {within:?}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        async fn now(&self) -> Pending {
            self.next(Duration::from_millis(100)).await.0
        }

        /// No batch comes for `d`.
        async fn quiet(&self, d: Duration) {
            let from = tokio::time::Instant::now();
            while from.elapsed() < d {
                assert_eq!(self.outbox.pending(), None, "after {:?}", from.elapsed());
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }

        /// Until the worker stops offering the batch (no answer came).
        async fn unanswered(&self) {
            tokio::time::sleep(ANSWER_WAIT + Duration::from_millis(100)).await;
            assert_eq!(self.outbox.pending(), None);
        }

        async fn ok(&self, p: &Pending) {
            let a = Answer::Ok {
                epoch: p.epoch.clone(),
                n: p.n,
            };
            assert!(self.outbox.answer(p.id, a, p.owner.as_ref().unwrap()));
            self.settle().await;
        }

        async fn later(&self, p: &Pending, s: u64) {
            let o = p.owner.as_ref().unwrap();
            assert!(self.outbox.answer(p.id, Answer::Later(s), o));
            self.settle().await;
        }

        fn events(&self) -> Vec<String> {
            let r = self.host.records.lock().unwrap();
            r.iter()
                .map(|r| r.extra["event"].as_str().unwrap().to_string())
                .collect()
        }
    }

    impl Drop for W {
        fn drop(&mut self) {
            let spun = self.host.spun.load(Ordering::SeqCst);
            if spun && !std::thread::panicking() {
                panic!("the worker never waited");
            }
        }
    }

    fn same_batch(a: &Pending, b: &Pending) {
        assert_eq!((&a.epoch, a.n, &a.canonical), (&b.epoch, b.n, &b.canonical));
        assert_eq!((&a.claim, &a.items), (&b.claim, &b.items));
        assert_ne!(a.id, b.id, "the link sends an id once per connection");
    }

    fn len(p: &Pending) -> usize {
        p.items.as_array().unwrap().len()
    }

    /// The approval ids in a batch.
    fn requests(p: &Pending) -> Vec<u64> {
        let a = p.items.as_array().unwrap();
        a.iter()
            .filter_map(|i| i["attrs"]["request"].as_u64())
            .collect()
    }

    fn text(p: &Pending) -> String {
        events_text(&p.epoch, p.n, &p.claim, &p.canonical, &[7; 64]).unwrap()
    }

    /// A state file of [`owner`] with a batch that waits.
    fn stored() -> Value {
        let items = json!([{"kind": "lockdown", "at": 1_765_280_040, "count": 1,
            "attrs": {"on": true}}]);
        json!({"v": 1, "claim": CLAIM, "user": "alice", "uid": 1000,
            "cursor": null,
            "in_flight": {"epoch": EPOCH, "n": 7,
                "canonical": String::from_utf8(canonical_items(&items).unwrap()).unwrap(),
                "end": {"seq": 1, "hash": "ab".repeat(32)}}})
    }

    // ---- a number names one content ----

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_batch_is_repeated_as_it_was_after_a_restart() {
        let mut w = W::started().await;
        w.append([deny("claude"), deny("codex")]);
        let (p, _) = w.next(HOLD + SEC).await;
        assert_eq!((p.n, len(&p)), (1, 2));
        use std::os::unix::fs::PermissionsExt;
        let md = std::fs::metadata(w.state_path()).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        w.unanswered().await;
        // Written meanwhile: not in the repeated batch.
        w.append([deny("claude"), approval(7)]);
        w.stop().await;
        w.start().await;
        let q = w.now().await;
        same_batch(&p, &q);
        // The same after a crash, with the batch in the outbox.
        w.kill().await;
        w.start().await;
        let r = w.now().await;
        same_batch(&p, &r);
        // What was written meanwhile comes next, once.
        w.ok(&r).await;
        let s = w.now().await;
        assert_eq!((requests(&s), len(&s)), (vec![7], 2));
        assert_eq!(s.items[0]["count"], 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_batch_after_a_restart_opens_a_new_epoch() {
        let mut w = W::started().await;
        w.append([approval(1)]);
        let p = w.now().await;
        w.ok(&p).await;
        w.append([approval(2)]);
        let p2 = w.now().await;
        assert_eq!((&p2.epoch, p2.n), (&p.epoch, 2));
        w.append([approval(3)]);
        w.stop().await;
        w.start().await;
        // First the stored one under its old name, then the new epoch.
        let q = w.now().await;
        same_batch(&p2, &q);
        w.ok(&q).await;
        let r = w.now().await;
        assert!(is_epoch(&r.epoch) && r.epoch != p.epoch);
        assert_eq!((r.n, requests(&r)), (1, vec![3]));
        w.ok(&r).await;
        // With nothing stored: a new epoch too.
        w.stop().await;
        w.start().await;
        w.append([approval(4)]);
        let s = w.now().await;
        assert!(s.epoch != r.epoch && s.epoch != p.epoch);
        assert_eq!((s.n, requests(&s)), (1, vec![4]));
    }

    #[tokio::test(start_paused = true)]
    async fn n_moves_only_after_events_ok() {
        let mut w = W::started().await;
        w.append([approval(1)]);
        let p = w.now().await;
        assert_eq!(p.n, 1);
        w.append([approval(2)]);
        // No answer, "later", and an `events_ok` for another number or
        // epoch: the same batch.
        for (epoch, n) in [(p.epoch.clone(), 2), (EPOCH.to_string(), 1)] {
            let a = Answer::Ok { epoch, n };
            assert!(!w.outbox.answer(p.id, a, &owner()));
        }
        w.unanswered().await;
        let (q, _) = w.next(NO_ANSWER_FIRST).await;
        same_batch(&p, &q);
        w.later(&q, 10).await;
        let (r, _) = w.next(11 * SEC).await;
        same_batch(&p, &r);
        w.ok(&r).await;
        let s = w.now().await;
        assert_eq!((&s.epoch, s.n, requests(&s)), (&p.epoch, 2, vec![2]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_write_error_sends_nothing() {
        let mut w = W::started().await;
        w.break_state();
        w.append([approval(1)]);
        w.quiet(10 * MINUTE).await;
        w.append([approval(2)]);
        w.quiet(MINUTE).await;
        // Nothing was lost, and the number was not used.
        w.mend();
        let (p, _) = w.next(BACKOFF_MAX + SEC).await;
        assert_eq!((p.n, requests(&p)), (1, vec![1, 2]));
        assert_eq!(w.state()["in_flight"]["n"], 1);
    }

    /// `events_ok` came, but that cannot be saved: the next batch waits for
    /// it, and after a crash the same batch goes again.
    #[tokio::test(start_paused = true)]
    async fn the_next_batch_waits_until_events_ok_is_saved() {
        let mut w = W::started().await;
        w.append([approval(1)]);
        let p = w.now().await;
        w.break_state();
        w.ok(&p).await;
        w.append([approval(2)]);
        w.quiet(5 * MINUTE).await;
        w.kill().await;
        w.mend();
        w.start().await;
        let q = w.now().await;
        same_batch(&p, &q);
        w.break_state();
        w.ok(&q).await;
        w.quiet(5 * MINUTE).await;
        w.mend();
        let (r, _) = w.next(BACKOFF_MAX + SEC).await;
        assert_eq!((r.n, requests(&r)), (1, vec![2]));
        assert_ne!(r.epoch, p.epoch);
    }

    /// A worker that was replaced writes nothing and sends nothing more.
    #[tokio::test(start_paused = true)]
    async fn a_replaced_worker_writes_and_sends_nothing() {
        let mut w = W::started().await;
        let before = w.state();
        w.guard.next_gen();
        w.append([approval(1)]);
        w.quiet(MINUTE).await;
        assert!(w.live.as_ref().unwrap().1.is_finished());
        assert_eq!(w.state(), before);
    }

    /// The state file is durable at once, the log is not: each state that
    /// names a line is written after the log was synced.
    #[tokio::test(start_paused = true)]
    async fn the_log_is_synced_before_each_state_that_names_a_line() {
        let mut w = W::started().await;
        assert_eq!(w.state()["cursor"]["seq"], 2);
        w.append([approval(1)]);
        let p = w.now().await;
        assert_eq!(w.state()["in_flight"]["end"]["seq"], 3);
        w.ok(&p).await;
        assert_eq!(w.state()["cursor"]["seq"], 3);
        w.allows(1);
        w.quiet(SAVE_EVERY + SEC).await;
        assert_eq!(w.state()["cursor"]["seq"], 4);
        w.allows(1);
        w.settle().await;
        w.stop().await;
        assert_eq!(w.state()["cursor"]["seq"], 5);
        // (cursor, end of the batch) in the file at each sync: always the
        // state before.
        let syncs = w.host.syncs.lock().unwrap();
        let seen: Vec<_> = syncs
            .iter()
            .map(|s| {
                let s = s.as_ref()?;
                let seq = |v: &Value| v["seq"].as_u64();
                Some((seq(&s["cursor"]), seq(&s["in_flight"]["end"])))
            })
            .collect();
        assert_eq!(
            seen,
            [
                None,
                Some((Some(2), None)),
                Some((Some(2), Some(3))),
                Some((Some(3), None)),
                Some((Some(4), None)),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_sync_of_the_log_saves_and_sends_nothing() {
        let mut w = W::started().await;
        let before = w.state();
        w.host.sync_fails.store(true, Ordering::SeqCst);
        w.append([approval(1)]);
        w.quiet(10 * MINUTE).await;
        assert_eq!(w.state(), before);
        // Tried again with growing waits.
        let tries = w.host.syncs.lock().unwrap().len();
        assert!((10..30).contains(&tries), "{tries}");
        w.host.sync_fails.store(false, Ordering::SeqCst);
        let (p, _) = w.next(BACKOFF_MAX + SEC).await;
        assert_eq!((p.n, requests(&p)), (1, vec![1]));
        // Nor is the first state of a claim written.
        let mut w = W::new();
        w.host.sync_fails.store(true, Ordering::SeqCst);
        w.start().await;
        w.append([approval(1)]);
        w.quiet(10 * MINUTE).await;
        assert!(!w.state_path().exists());
    }

    // ---- the owner ----

    /// Each place the worker can wait in, reached with `approval(1)` (or a
    /// deny) of the first claim read.
    async fn waiting_in(phase: &str) -> W {
        let mut w = W::started().await;
        match phase {
            "outbox" => {
                w.append([approval(1)]);
                w.now().await;
            }
            "backoff" => {
                w.append([approval(1)]);
                for _ in 0..5 {
                    w.next(NO_ANSWER_MAX + SEC).await;
                    w.unanswered().await;
                }
                w.quiet(2 * MINUTE).await;
            }
            "later" => {
                w.append([approval(1)]);
                let p = w.now().await;
                w.later(&p, 3600).await;
            }
            "hold" => {
                w.append([deny("claude")]);
                w.quiet(MINUTE).await;
            }
            "write error" => {
                w.break_state();
                w.append([approval(1)]);
                w.quiet(5 * MINUTE).await;
                w.mend();
            }
            "read error" => {
                w.break_log();
                w.quiet(5 * MINUTE).await;
                w.mend_log();
                w.append([approval(1)]);
            }
            _ => w.quiet(MINUTE).await,
        }
        w
    }

    const PHASES: [&str; 7] = [
        "outbox",
        "backoff",
        "later",
        "hold",
        "write error",
        "read error",
        "idle",
    ];

    #[tokio::test(start_paused = true)]
    async fn a_new_claim_throws_the_stored_batch_away() {
        for phase in PHASES {
            let mut w = waiting_in(phase).await;
            let old = w.state()["in_flight"]["epoch"].clone();
            w.set_owner(Some(owner2()));
            tokio::time::sleep(POLL + Duration::from_millis(100)).await;
            // Noticed at once, so the new owner's first event is not lost.
            assert_eq!(w.outbox.pending(), None, "{phase}");
            let s = w.state();
            assert_eq!(s["claim"], CLAIM2, "{phase}");
            assert_eq!(s["in_flight"], Value::Null, "{phase}");
            assert_eq!(s["cursor"]["seq"], w.seq, "{phase}");
            w.append([deny("codex")]);
            // The hold counts from the new claim.
            let (p, after) = w.next(HOLD + SEC).await;
            assert!(after > HOLD - 2 * SEC, "{phase} {after:?}");
            assert_eq!((p.claim.as_str(), p.n, len(&p)), (CLAIM2, 1, 1), "{phase}");
            assert_eq!(p.items[0]["attrs"]["agent"], "codex", "{phase}");
            assert!(old != p.epoch.as_str(), "{phase}");
            w.stop().await;
        }
    }

    /// A state file of another claim, or of another local user under the
    /// same claim: nothing of it is ever put in the outbox.
    #[tokio::test(start_paused = true)]
    async fn a_stored_batch_of_another_claim_is_never_sent() {
        let bob = ActivityOwner {
            user: "bob".into(),
            uid: 1001,
            ..owner()
        };
        let renamed = ActivityOwner {
            user: "bob".into(),
            ..owner()
        };
        let sid = ActivityOwner {
            sid: Some("S-1-5-21-1".into()),
            ..owner()
        };
        for o in [owner2(), bob, renamed, sid] {
            let mut w = W::new();
            w.put_state(&serde_json::to_vec(&stored()).unwrap());
            w.set_owner(Some(o.clone()));
            w.start().await;
            w.quiet(10 * MINUTE).await;
            assert_eq!(w.state()["in_flight"], Value::Null);
            w.append([approval(5)]);
            let p = w.now().await;
            assert_eq!((p.n, requests(&p)), (1, vec![5]));
            assert!(p.epoch != EPOCH && p.owner == Some(o));
        }
        // The same claim and user, confirmed again at another time: kept.
        let mut w = W::new();
        w.put_state(&serde_json::to_vec(&stored()).unwrap());
        w.set_owner(Some(ActivityOwner {
            since: 9,
            ..owner()
        }));
        w.start().await;
        let p = w.now().await;
        assert_eq!((p.epoch.as_str(), p.n), (EPOCH, 7));
    }

    #[tokio::test(start_paused = true)]
    async fn no_owner_reads_and_keeps_nothing() {
        let mut w = W::new();
        w.set_owner(None);
        w.start().await;
        w.append([approval(1), deny("claude")]);
        w.quiet(10 * MINUTE).await;
        assert!(!w.state_path().exists());
        // The owner's events start now: nothing from before, though its
        // `since` would allow it.
        w.set_owner(Some(owner()));
        tokio::time::sleep(POLL + Duration::from_millis(100)).await;
        assert_eq!(w.state()["cursor"]["seq"], w.seq);
        w.append([approval(2)]);
        let p = w.now().await;
        assert_eq!((p.n, requests(&p), len(&p)), (1, vec![2], 1));
        // An owner without a claim id is none.
        w.stop().await;
        w.set_owner(Some(ActivityOwner {
            claim: String::new(),
            ..owner()
        }));
        w.start().await;
        w.append([approval(3)]);
        w.quiet(10 * MINUTE).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_removed_owner_stops_everything() {
        for phase in PHASES {
            let mut w = waiting_in(phase).await;
            let before = w.state();
            w.set_owner(None);
            tokio::time::sleep(POLL + Duration::from_millis(100)).await;
            assert_eq!(w.outbox.pending(), None, "{phase}");
            w.append([approval(2)]);
            w.quiet(70 * MINUTE).await;
            w.stop().await;
            assert_eq!(w.state(), before, "{phase}");
        }
    }

    /// The owner changes at any point of a start with a long log to catch
    /// up on: nothing of the old claim stays, nothing goes to the new one.
    #[tokio::test(start_paused = true)]
    async fn an_owner_change_while_catching_up() {
        let mut switched_late = false;
        for (at, new) in (0..40).flat_map(|k| [(k, Some(owner2())), (k, None)]) {
            let mut w = W::started().await;
            w.append([deny("claude")]);
            w.settle().await;
            w.stop().await;
            let before = w.state();
            w.allows(700);
            w.append([approval(1)]);
            w.allows(600);
            let (cell, to, mut n) = (Arc::clone(&w.host.owner), new.clone(), 0);
            *w.host.hook.lock().unwrap() = Some(Box::new(move || {
                if n == at {
                    *cell.lock().unwrap() = to.clone();
                }
                n += 1;
            }));
            w.start().await;
            switched_late |= w.outbox.pending().is_some_and(|p| p.claim == CLAIM);
            tokio::time::sleep(MINUTE).await;
            assert_eq!(w.outbox.pending(), None, "{at}");
            let s = w.state();
            w.append([approval(2)]);
            if new.is_some() {
                assert_eq!(s["claim"], CLAIM2, "{at}");
                assert_eq!(s["in_flight"], Value::Null, "{at}");
                assert_eq!(s["cursor"]["seq"], w.seq - 1, "{at}");
                let p = w.now().await;
                assert_eq!((p.claim.as_str(), p.n), (CLAIM2, 1), "{at}");
                assert_eq!((requests(&p), len(&p)), (vec![2], 1), "{at}");
            } else {
                // At most the batch was stored before the change.
                assert_eq!(s["cursor"], before["cursor"], "{at}");
                w.quiet(10 * MINUTE).await;
                assert_eq!(w.state(), s, "{at}");
            }
            w.stop().await;
        }
        assert!(switched_late, "every step before the batch is covered");
    }

    /// The real time after which a test's hung read ends by itself, so that
    /// a failing test ends too. Far longer than any machine needs.
    const HUNG: Duration = Duration::from_secs(60);

    /// One long read of the log: another owner, or a stop, ends the wait
    /// for it.
    #[tokio::test(start_paused = true)]
    async fn an_owner_change_ends_a_read_under_way() {
        for stops in [false, true] {
            let w = W::new();
            let (stop, mut hw) = w.worker();
            hw.begin(Some(owner()));
            if stops {
                stop.send(true).unwrap();
            } else {
                w.set_owner(Some(owner2()));
            }
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let read = hw.reading(move || {
                let _ = rx.recv_timeout(HUNG);
            });
            let (r, ()) = tokio::join!(read, tokio::time::advance(2 * POLL));
            match r {
                Err(Flow::Go) => assert!(!stops),
                Err(Flow::Stop) => assert!(stops),
                Ok(_) => panic!("the read was waited for"),
            }
            drop(tx);
        }
    }

    /// Reads that hang are left behind when the owner changes, but at most
    /// [`crate::forwarder::HUB_WORK`] run at once; the worker goes on once
    /// one ended.
    #[tokio::test(start_paused = true)]
    async fn reads_left_behind_do_not_pile_up() {
        let w = W::new();
        let (_stop, mut hw) = w.worker();
        let started = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(Mutex::new(rx));
        let end = std::time::Instant::now() + HUNG;
        for _ in 0..6 {
            hw.begin(Some(owner()));
            w.set_owner(Some(owner2()));
            let (started, rx) = (Arc::clone(&started), Arc::clone(&rx));
            let read = hw.reading(move || {
                started.fetch_add(1, Ordering::SeqCst);
                // Until the sender is gone.
                let rx = rx.lock().unwrap_or_else(|e| e.into_inner());
                let left = end.saturating_duration_since(std::time::Instant::now());
                let _ = rx.recv_timeout(left);
            });
            let (r, ()) = tokio::join!(read, tokio::time::advance(2 * POLL));
            assert!(matches!(r, Err(Flow::Go)));
        }
        // Real time: the blocking threads start on their own.
        let real_until = |what: &str, done: &dyn Fn() -> bool| {
            let end = std::time::Instant::now() + HUNG / 2;
            while !done() {
                assert!(std::time::Instant::now() < end, "timed out: {what}");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        real_until("the first reads", &|| {
            started.load(Ordering::SeqCst) >= crate::forwarder::HUB_WORK
        });
        assert_eq!(hw.guard.free_places(), 0);
        drop(tx);
        hw.begin(Some(owner2()));
        assert!(matches!(hw.reading(|| 7).await, Ok(Ok(7))));
        // Once no read is left, run or not, the count is final.
        real_until("the last read", &|| Arc::strong_count(&started) == 1);
        assert_eq!(started.load(Ordering::SeqCst), crate::forwarder::HUB_WORK);
    }

    /// The owner changes while the log cannot be read: the new claim starts
    /// at the end once it can be.
    #[tokio::test(start_paused = true)]
    async fn an_owner_change_during_a_read_error() {
        for new in [Some(owner2()), None] {
            let mut w = W::started().await;
            w.append([deny("claude")]);
            w.settle().await;
            w.break_log();
            w.quiet(MINUTE).await;
            let before = w.state();
            w.set_owner(new.clone());
            w.quiet(5 * MINUTE).await;
            assert_eq!(w.state(), before);
            w.mend_log();
            w.append([approval(1)]);
            w.quiet(BACKOFF_MAX + SEC).await;
            if new.is_none() {
                assert_eq!(w.state(), before);
                continue;
            }
            let s = w.state();
            assert_eq!(
                (&s["claim"], &s["cursor"]["seq"]),
                (&json!(CLAIM2), &json!(w.seq))
            );
            w.append([approval(2)]);
            let p = w.now().await;
            assert_eq!(
                (p.claim.as_str(), requests(&p), len(&p)),
                (CLAIM2, vec![2], 1)
            );
        }
    }

    /// The tests' own guard: paused time would stand still for ever.
    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "the worker never waits")]
    async fn a_worker_that_never_waits_fails_its_test() {
        let w = W::new();
        loop {
            w.host.activity_owner();
        }
    }

    // ---- when a batch goes ----

    /// The log grows as fast as it is read: what is due goes when the
    /// worker reached the end there was when it began to catch up.
    #[tokio::test(start_paused = true)]
    async fn a_growing_log_does_not_hold_a_batch_back() {
        const MOST: usize = 3000;
        for rec in [approval(1), deny("claude")] {
            let mut w = W::started().await;
            w.quiet(2 * HOLD).await;
            w.allows(600);
            w.append([rec]);
            let grown = w.grows(MOST);
            let p = w.now().await;
            let n = grown.load(Ordering::SeqCst);
            assert!(n < 100, "{n} records later");
            assert_eq!((p.n, len(&p)), (1, 1));
        }
        // Nor the cursor, when there are no events.
        let mut w = W::started().await;
        w.quiet(2 * HOLD).await;
        w.allows(1);
        w.grows(MOST);
        w.settle().await;
        let at = w.state()["cursor"]["seq"].as_u64().unwrap();
        assert!(at > 2 && at < 100, "{at}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_send_time_does_not_depend_on_the_record_count() {
        // (waited before the records, how long the deny then waits)
        for (idle, want) in [(MINUTE, HOLD - MINUTE), (2 * HOLD, Duration::ZERO)] {
            let mut seen = Vec::new();
            for n in [0, 255, 256, 10_000] {
                let mut w = W::started().await;
                w.quiet(idle).await;
                let recs = (0..n / 2).map(|_| allow());
                let recs = recs.chain([deny("claude")]);
                w.append(recs.chain((0..n - n / 2).map(|_| allow())));
                let (p, after) = w.next(HOLD).await;
                assert_eq!((p.n, len(&p)), (1, 1), "{n}");
                seen.push((n, after, p.canonical));
            }
            for (n, after, canonical) in &seen {
                assert_eq!((after, canonical), (&seen[0].1, &seen[0].2), "{n}");
                assert!(*after >= want.saturating_sub(SEC), "{n} {after:?}");
                assert!(*after <= want + Duration::from_millis(100), "{n} {after:?}");
            }
        }
    }

    /// Two denies around many records are one batch, as without them.
    #[tokio::test(start_paused = true)]
    async fn the_record_count_does_not_split_a_batch() {
        for n in [0, 10_000] {
            let mut w = W::started().await;
            w.quiet(2 * HOLD).await;
            let many = (0..n).map(|_| allow());
            w.append(
                [deny("claude")]
                    .into_iter()
                    .chain(many)
                    .chain([deny("codex")]),
            );
            assert_eq!(len(&w.now().await), 2, "{n}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_approval_behind_a_thousand_records_goes_at_once() {
        let mut w = W::started().await;
        w.append([deny("claude")]);
        w.allows(1000);
        w.append([approval(1)]);
        w.allows(10);
        let p = w.now().await;
        assert_eq!((requests(&p), len(&p)), (vec![1], 2));
    }

    /// The hold counts from the last batch sent, and at first from the
    /// worker's start, so a restart never sends sooner.
    #[tokio::test(start_paused = true)]
    async fn a_batch_waits_out_the_hold_an_approval_does_not() {
        let near = |got: Duration, want: Duration| {
            let d = Duration::from_millis(600);
            assert!(got + d >= want && got <= want + d, "{got:?}, not {want:?}");
        };
        let mut w = W::started().await;
        w.append([deny("claude")]);
        w.quiet(4 * MINUTE).await;
        w.stop().await;
        w.start().await;
        let (p, after) = w.next(HOLD + SEC).await;
        near(after, HOLD);
        assert_eq!(len(&p), 1);
        w.ok(&p).await;
        w.append([deny("codex")]);
        w.quiet(MINUTE).await;
        w.append([approval(1)]);
        let p = w.now().await;
        assert_eq!((p.n, len(&p)), (2, 2));
        w.ok(&p).await;
        w.append([deny("gemini")]);
        let (p, after) = w.next(HOLD + SEC).await;
        near(after, HOLD);
        assert_eq!(p.n, 3);
        // An old batch that is answered late starts a new hold: at most one
        // batch each 5 minutes.
        w.append([deny("claude")]);
        w.unanswered().await;
        let (q, _) = w.next(NO_ANSWER_FIRST).await;
        same_batch(&p, &q);
        w.ok(&q).await;
        let (_, after) = w.next(HOLD + SEC).await;
        near(after, HOLD);
    }

    #[tokio::test(start_paused = true)]
    async fn records_without_events_send_nothing() {
        let mut w = W::started().await;
        assert_eq!(w.state()["cursor"]["seq"], 2);
        w.allows(600);
        w.quiet(30 * SEC).await;
        // The cursor moves at most once a minute.
        assert_eq!(w.state()["cursor"]["seq"], 2);
        w.quiet(31 * SEC).await;
        assert_eq!(w.state()["cursor"]["seq"], 602);
        w.allows(5);
        w.quiet(30 * SEC).await;
        assert_eq!(w.state()["cursor"]["seq"], 602);
        // And at a stop.
        w.stop().await;
        assert_eq!(w.state()["cursor"]["seq"], 607);
        assert_eq!(w.state()["in_flight"], Value::Null);
        w.start().await;
        w.allows(1);
        w.quiet(20 * MINUTE).await;
        assert!(w.events().is_empty());
        // The next batch is number 1: the quiet time used no numbers.
        w.append([approval(1)]);
        assert_eq!(w.now().await.n, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn item_257_opens_the_next_batch() {
        let mut w = W::started().await;
        w.append((0..257).map(|_| lockdown()));
        let p = w.now().await;
        assert_eq!((p.n, len(&p)), (1, 256));
        // The cursor is at a record boundary: after a crash item 257 is
        // neither lost nor sent twice.
        assert_eq!(w.state()["in_flight"]["end"]["seq"], 2 + 256);
        w.kill().await;
        w.start().await;
        let q = w.now().await;
        same_batch(&p, &q);
        w.ok(&q).await;
        let (r, _) = w.next(HOLD + SEC).await;
        assert_eq!((r.n, len(&r)), (1, 1));
        w.ok(&r).await;
        w.quiet(HOLD + SEC).await;
    }

    /// Catching up: full batches follow each other after each `events_ok`
    /// with no hold; the rest waits for it. Exactly 256 items are full.
    #[tokio::test(start_paused = true)]
    async fn full_batches_follow_each_other() {
        let mut w = W::started().await;
        w.append((0..600).map(|_| lockdown()));
        for n in 1..=2 {
            let p = w.now().await;
            assert_eq!((p.n, len(&p)), (n, 256));
            w.ok(&p).await;
        }
        w.quiet(4 * MINUTE).await;
        w.append((0..168).map(|_| lockdown()));
        let p = w.now().await;
        assert_eq!((p.n, len(&p)), (3, 256));
        w.ok(&p).await;
        w.quiet(HOLD + SEC).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_batch_is_cut_before_the_message_limit() {
        let mut w = W::new();
        // Room for three of these items.
        let item = r#"{"at":1765280040,"attrs":{"on":true},"count":1,"kind":"lockdown"}"#;
        let around = events_text(EPOCH, MAX_N, CLAIM, b"[]", &[0; 64]).unwrap();
        w.limit = around.len() + 3 * item.len() + 2;
        w.start().await;
        w.append((0..7).map(|_| lockdown()));
        for want in [3, 3] {
            let p = w.now().await;
            assert_eq!(len(&p), want);
            assert!(text(&p).len() <= w.limit);
            w.ok(&p).await;
        }
        let (p, _) = w.next(HOLD + SEC).await;
        assert_eq!((p.n, len(&p)), (3, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_backs_off_5_10_20_40_60_min() {
        let mut w = W::started().await;
        w.append([approval(1)]);
        let p = w.now().await;
        let wait = |m: u32| ANSWER_WAIT + m * MINUTE;
        let mut last = tokio::time::Instant::now();
        let mut gap = |want: Duration| {
            let got = last.elapsed();
            last = tokio::time::Instant::now();
            let d = Duration::from_millis(200);
            assert!(got + d >= want && got <= want + d, "{got:?}, not {want:?}");
        };
        for m in [5, 10, 20, 40, 60, 60] {
            // The link no longer sends a batch nobody waits for.
            w.unanswered().await;
            let (q, _) = w.next(NO_ANSWER_MAX + SEC).await;
            same_batch(&p, &q);
            gap(wait(m));
        }
        // Any answer starts the waits again.
        let q = w.now().await;
        w.later(&q, 7).await;
        w.next(8 * SEC).await;
        gap(7 * SEC);
        w.unanswered().await;
        let (q, _) = w.next(6 * MINUTE).await;
        gap(wait(5));
        w.ok(&q).await;
        w.append([approval(2)]);
        w.now().await;
        w.unanswered().await;
        // A stop does not wait for the backoff.
        w.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn events_later_waits_as_told() {
        let mut w = W::started().await;
        w.append([approval(1)]);
        let p = w.now().await;
        let mut q = p.clone();
        for (after, secs) in [(90, 90), (0, 1), (1, 1), (3600, 3600), (u64::MAX, 3600)] {
            w.later(&q, after).await;
            let (r, took) = w.next(3601 * SEC).await;
            same_batch(&q, &r);
            let want = Duration::from_secs(secs);
            assert!(
                took + SEC / 10 >= want && took <= want + SEC / 10,
                "{took:?}"
            );
            q = r;
        }
        assert_eq!(p.n, q.n);
    }

    // ---- the state file ----

    #[tokio::test(start_paused = true)]
    async fn a_garbled_state_file_starts_at_the_end() {
        let edit = |f: &dyn Fn(&mut Value)| {
            let mut v = stored();
            f(&mut v);
            serde_json::to_vec(&v).unwrap()
        };
        let flight = |k: &str, x: Value| edit(&|v| v["in_flight"][k] = x.clone());
        let good = stored()["in_flight"]["canonical"]
            .as_str()
            .unwrap()
            .to_string();
        let mut long = stored();
        long["user"] = "a".repeat(MAX_STATE_BYTES as usize).into();
        let mut cases = vec![
            b"".to_vec(),
            b"7 abc\n".to_vec(),
            b"{\"v\":1".to_vec(),
            edit(&|v| v["v"] = 2.into()),
            edit(&|v| v["claim"] = CLAIM.to_uppercase().into()),
            edit(&|v| v["extra"] = 1.into()),
            edit(&|v| v["cursor"] = json!({"seq": 1, "hash": "xyz"})),
            edit(&|v| v["cursor"] = json!({"seq": 1})),
            flight("epoch", "00112233AABBCCDD".into()),
            flight("epoch", "0011".into()),
            flight("n", 0.into()),
            flight("n", (MAX_N + 1).into()),
            flight("n", json!(1.5)),
            flight("end", json!({"seq": 1, "hash": null})),
            serde_json::to_vec(&long).unwrap(),
        ];
        for canonical in [
            "[]".to_string(),
            "{}".to_string(),
            good.replace(':', ": "),
            good.replace("\"attrs\":{\"on\":true},", "")
                .replace("\"count\":1", "\"count\":1,\"attrs\":{\"on\":true}"),
            good.replace("lockdown", "zqkind"),
            good.replace("true", "\"zqfree text\""),
            good.replace("\"count\":1", "\"count\":2"),
            format!("{good} "),
            format!("[{}]", vec![good.trim_matches(['[', ']']); 257].join(",")),
        ] {
            assert_ne!(canonical, good);
            cases.push(flight("canonical", canonical.into()));
        }
        for body in cases {
            let what = String::from_utf8_lossy(&body[..body.len().min(400)]).into_owned();
            let mut w = W::new();
            w.put_state(&body);
            w.start().await;
            w.quiet(MINUTE).await;
            let s = w.state();
            assert_eq!((&s["v"], &s["claim"]), (&json!(1), &json!(CLAIM)), "{what}");
            assert_eq!(s["cursor"]["seq"], 2, "{what}");
            assert_eq!(s["in_flight"], Value::Null, "{what}");
            w.append([approval(1)]);
            let p = w.now().await;
            assert_eq!((p.n, requests(&p)), (1, vec![1]), "{what}");
            assert_ne!(p.epoch, EPOCH, "{what}");
        }
        // A link to a good file is not followed, and replaced.
        let mut w = W::new();
        w.put_state(b"");
        let real = w.tmp.path().join("real");
        std::fs::write(&real, serde_json::to_vec(&stored()).unwrap()).unwrap();
        std::fs::remove_file(w.state_path()).unwrap();
        std::os::unix::fs::symlink(&real, w.state_path()).unwrap();
        w.start().await;
        w.quiet(MINUTE).await;
        assert!(std::fs::symlink_metadata(w.state_path()).unwrap().is_file());
        assert_eq!(
            std::fs::read(&real).unwrap(),
            serde_json::to_vec(&stored()).unwrap()
        );
        // Something that cannot be replaced: nothing is sent.
        let mut w = W::new();
        std::fs::create_dir_all(w.state_path().join("x")).unwrap();
        w.start().await;
        w.append([approval(1)]);
        w.quiet(10 * MINUTE).await;
    }

    /// A good stored batch is sent as it is, whatever its times say now.
    #[tokio::test(start_paused = true)]
    async fn a_stored_batch_is_kept_when_the_clock_changed() {
        for at in ["1765280040", "1600000020", "9999999960"] {
            let mut v = stored();
            let c = v["in_flight"]["canonical"].as_str().unwrap();
            let c = c.replace("1765280040", at);
            v["in_flight"]["canonical"] = c.clone().into();
            let mut w = W::new();
            let log = std::fs::read_to_string(&w.log).unwrap();
            let last = line_hash(log.lines().last().unwrap().as_bytes());
            v["in_flight"]["end"] = json!({"seq": w.seq, "hash": last});
            w.put_state(&serde_json::to_vec(&v).unwrap());
            w.start().await;
            let p = w.now().await;
            assert_eq!((p.epoch.as_str(), p.n), (EPOCH, 7), "{at}");
            assert_eq!(p.canonical, c.as_bytes(), "{at}");
            w.ok(&p).await;
            assert_eq!(w.state()["in_flight"], Value::Null, "{at}");
        }
    }

    // ---- the log ----

    /// Retention took lines that were not read: one record says so, and the
    /// rest goes on.
    #[tokio::test(start_paused = true)]
    async fn a_retention_gap_is_recorded() {
        let mut w = W::started().await;
        w.stop().await;
        w.append([approval(1), approval(2)]);
        std::fs::remove_file(&w.log).unwrap();
        w.log = w.log.with_file_name("2000-02.jsonl");
        w.append([approval(3)]);
        w.start().await;
        let p = w.now().await;
        assert_eq!(requests(&p), [3]);
        assert_eq!(w.events(), ["backlog_dropped"]);
        {
            let r = w.host.records.lock().unwrap();
            assert_eq!(
                (&r[0].extra["from_seq"], &r[0].extra["to_seq"]),
                (&json!(3), &json!(4))
            );
        }
        w.ok(&p).await;
        assert_eq!(w.events(), ["backlog_dropped", "connected"]);
        assert_eq!(w.state()["cursor"]["seq"], 5);
    }

    /// A new month file while the worker runs: it reads on there, and what
    /// is open stays open.
    #[tokio::test(start_paused = true)]
    async fn a_new_month_file_is_read_on() {
        let mut w = W::started().await;
        w.append([deny("claude")]);
        w.quiet(MINUTE).await;
        w.log = w.log.with_file_name("2000-02.jsonl");
        w.append([deny("codex")]);
        w.quiet(MINUTE).await;
        // The old one goes: everything in it was read.
        std::fs::remove_file(w.log.with_file_name("2000-01.jsonl")).unwrap();
        w.append([approval(1)]);
        let p = w.now().await;
        assert_eq!((requests(&p), len(&p)), (vec![1], 3));
        assert!(w.events().is_empty());
    }

    /// The log was replaced and no line read so far can be found: lines
    /// without a `seq` are no place to go on from, so the worker starts at
    /// the end again.
    #[tokio::test(start_paused = true)]
    async fn a_replaced_log_without_a_known_line_is_history() {
        let mut w = W::new();
        std::fs::write(&w.log, "{\"foreign\":\"no seq here\"}\n".repeat(60)).unwrap();
        w.start().await;
        let new = w.tmp.path().join("new");
        let body = w.line(&approval(1)) + &w.line(&approval(2));
        std::fs::write(&new, body).unwrap();
        std::fs::rename(&new, &w.log).unwrap();
        w.quiet(MINUTE).await;
        assert_eq!(w.state()["cursor"]["seq"], w.seq);
        w.append([approval(3)]);
        assert_eq!(requests(&w.now().await), [3]);
    }

    /// A month file that is listed but cannot be opened is an error: the
    /// worker waits, and never takes an earlier place for the end, nor the
    /// start of the log for the place after its cursor.
    #[tokio::test(start_paused = true)]
    async fn a_month_file_that_cannot_be_opened_is_waited_for() {
        // At the end of the log.
        let mut w = W::new();
        let next = w.log.with_file_name("2000-02.jsonl");
        std::fs::create_dir(&next).unwrap();
        w.start().await;
        w.quiet(5 * MINUTE).await;
        assert!(!w.state_path().exists());
        std::fs::remove_dir(&next).unwrap();
        w.log = next;
        w.append([approval(1)]);
        w.quiet(BACKOFF_MAX + SEC).await;
        assert_eq!(w.state()["cursor"]["seq"], 3);
        // At the cursor.
        w.stop().await;
        let away = w.tmp.path().join("away");
        std::fs::rename(&w.log, &away).unwrap();
        std::fs::create_dir(&w.log).unwrap();
        w.start().await;
        w.quiet(5 * MINUTE).await;
        std::fs::remove_dir(&w.log).unwrap();
        std::fs::rename(&away, &w.log).unwrap();
        w.append([approval(2)]);
        let (p, _) = w.next(BACKOFF_MAX + SEC).await;
        assert_eq!((requests(&p), w.events().len()), (vec![2], 0));
    }

    /// A log that cannot be read is tried again after a growing wait.
    #[tokio::test(start_paused = true)]
    async fn a_read_error_backs_off_and_recovers() {
        let mut w = W::started().await;
        w.append([deny("claude")]);
        w.settle().await;
        w.break_log();
        w.quiet(10 * MINUTE).await;
        w.mend_log();
        w.append([approval(1)]);
        let (p, _) = w.next(BACKOFF_MAX + SEC).await;
        assert_eq!((requests(&p), len(&p)), (vec![1], 2));
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_items_write_one_local_note() {
        let mut w = W::started().await;
        let secret = "zqSECRET-/home/u/.env";
        let bad = || {
            let mut v = deny("claude");
            v["ts"] = secret.into();
            v["reason"] = secret.into();
            v
        };
        w.append([deny("claude"), bad(), bad(), approval(1)]);
        let p = w.now().await;
        assert_eq!(len(&p), 2);
        // Unanswered, then sent again: still one note for the batch.
        w.unanswered().await;
        let (p, _) = w.next(NO_ANSWER_FIRST + SEC).await;
        w.ok(&p).await;
        assert_eq!(w.events(), ["activity_dropped", "connected"]);
        {
            let r = w.host.records.lock().unwrap();
            assert_eq!(r[0].extra["target"], "hub");
            assert_eq!(r[0].extra["count"], 2);
            assert_eq!(r[0].reason.as_deref(), Some(DROPPED_REASON));
            let text = serde_json::to_string(&*r).unwrap();
            assert!(
                !text.contains("zqSECRET") && !text.contains(CLAIM),
                "{text}"
            );
            // The note is not an event of its own target.
            let m = crate::activity::to_activity(&r[0], "hub", Some(&owner()));
            assert_eq!(m, Mapped::NotEvent);
        }
        // Only dropped records: one note, and nothing is sent.
        w.append([bad()]);
        w.quiet(10 * MINUTE).await;
        assert_eq!(w.events()[2..], ["activity_dropped"]);
        let r = w.host.records.lock().unwrap();
        assert_eq!(r[2].extra["count"], 1);
    }

    /// The whole message for the same events among few and among many
    /// records: equal but for the random epoch. So no `seq`, cursor, line
    /// count or record count is in it.
    #[tokio::test(start_paused = true)]
    async fn no_seq_leaves_the_machine() {
        let mut texts: Vec<Vec<String>> = Vec::new();
        for (first, n) in [(0, 0), (777_000_000_000_000, 4321)] {
            let mut w = W::new();
            w.seq += first;
            w.allows(1);
            w.start().await;
            let mut got = Vec::new();
            for id in [1, 2] {
                w.allows(n);
                w.append([deny("claude"), deny("claude"), approval(id)]);
                w.allows(n);
                let p = w.now().await;
                let t = text(&p).replace(&p.epoch, "");
                for word in [
                    "seq", "cursor", "from", "to\"", "hash", "777000", "4321", "zq",
                ] {
                    assert!(!t.contains(word), "{word} in {t}");
                }
                got.push(t);
                w.ok(&p).await;
            }
            texts.push(got);
        }
        assert_eq!(texts[0], texts[1]);
    }
}
