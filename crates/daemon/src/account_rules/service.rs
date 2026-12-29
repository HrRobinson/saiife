//! The account rules service: the [`engine`] and the [`store`] wired to
//! the hub link.
//!
//! - Outbox (`workspace.hub.outbox`, key `rules: [{id, msg}]`): while
//!   `[account_rules]` is set and the chain is pinned, a `rules_want{chain,
//!   have}` on the first poll of each new connection (nonce), again after a
//!   gap or a short page, and every [`WANT_EVERY`]; the ack of the last
//!   processed statement, signed by the machine key over the poll's nonce
//!   (`RULES_ACK_DOMAIN`), under a fresh id on each new connection and every
//!   [`ACK_EVERY`] until the hub answers `rules_ack_ok`; and the texts of
//!   waiting CLI requests ([`Rules::request`]; a probe's follow-up only
//!   waits until [`Rules::probe`] gives it a want). The link sends each id
//!   once per connection.
//! - Hub (`workspace.hub.rules`): a `rules` page (or one chunk of it) runs
//!   [`engine::step`] per statement in order, stopping at the first that does
//!   not advance. Per statement the files are written in this order:
//!   `current.json` (the old one kept as `current.prev.json`), the policy
//!   reload, `target.json`/`pending.json`, `state.json` (with the ack),
//!   `chain.json` last: a crash before `chain.json` means the hub delivers
//!   the statement again. A reload that fails puts the old `current.json` and
//!   the engine's applied rules back and acks `compile_failed`. One
//!   `account_rules` audit record per statement. `rules_ack_ok`
//!   clears the ack; `rules_refused` is a warning and one record.
//!   Everything is ignored unless account rules are on (or a CLI request
//!   waits for that answer).
//!
//! The ack always names the head seq (never a seq only pending as a
//! recovery). Statements are classified against the LOCAL config
//! (`AccountSrc::Off`), and every candidate is compiled through the exact
//! loader path a reload takes (`start::check_candidate`).

use super::engine::{self, Input, Outcome, Step};
use super::store::{Ack, Store};
use crate::ops::{Ctx, Mode, VERSION};
use crate::personal::PersonalCfg;
use saiife_audit::Record;
use saiife_policy::account::Bundle;
use saiife_policy::effective::LOCK_PACK;
use saiife_policy::{AccountSrc, Loosen, PackInfo, SystemConfig, ACCOUNT_RULES_DIR};
use saiife_wire::b64;
use saiife_wire::rules::{ack_text, rules_ack_msg, want_text, HubRules, RulesItem};
use serde_json::{json, Value};
use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// A `rules_want` goes again this often while account rules are on: a
/// `rules` page the link dropped is fetched again.
pub const WANT_EVERY: Duration = Duration::from_secs(15 * 60);
/// An unanswered ack goes again (fresh id) this often.
pub const ACK_EVERY: Duration = Duration::from_secs(5 * 60);
/// How many connection nonces count as "seen": two links polling in turn
/// do not make each other's polls new connections.
const RECENT_NONCES: usize = 8;

/// How long a CLI request waits for the hub's answer.
pub const REQUEST_WAIT: Duration = Duration::from_secs(20);
/// How long a probe answer may serve an `enable`.
pub const PROBE_TTL: Duration = Duration::from_secs(15 * 60);
/// The most `rules` messages (pages and chunks) one probe takes.
pub const PROBE_MAX_PAGES: usize = 128;
/// The most `rules_want`s one probe sends, the first included (the hub
/// rate-limits them).
pub const PROBE_MAX_WANTS: usize = 16;
/// The most statements one probe takes.
pub const PROBE_MAX_STATEMENTS: usize = 4096;
/// The most statement and bundle bytes one probe takes (its answer fits the
/// control answer frame as b64u).
pub const PROBE_MAX_BYTES: usize = 8 << 20;
/// How long one probe may take in all.
pub const PROBE_DEADLINE: Duration = Duration::from_secs(120);
/// How long a probe waits for the next chunk of a page before it sends a
/// `rules_want` for the rest.
pub const PROBE_QUIET: Duration = Duration::from_secs(2);

/// A probe's caps (tests lower them).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeLimits {
    pub pages: usize,
    pub wants: usize,
    pub statements: usize,
    pub bytes: usize,
    pub deadline: Duration,
    pub quiet: Duration,
}

impl Default for ProbeLimits {
    fn default() -> ProbeLimits {
        ProbeLimits {
            pages: PROBE_MAX_PAGES,
            wants: PROBE_MAX_WANTS,
            statements: PROBE_MAX_STATEMENTS,
            bytes: PROBE_MAX_BYTES,
            deadline: PROBE_DEADLINE,
            quiet: PROBE_QUIET,
        }
    }
}

/// How a probe ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Probed {
    /// The hub's answer: the chain up to its head as one `rules` page, or
    /// its `rules_refused{op:"want"}`.
    Answer(HubRules),
    /// The hub did not answer in time.
    NoAnswer,
    /// The probe ran out of time (why); nothing of it counts.
    Late(String),
    /// The chain could not be read whole (why): a cap or a malformed
    /// chain. Nothing of it counts, and asking again soon does not help.
    Failed(String),
    /// A newer probe replaced this one; nothing of it counts.
    Replaced,
}

/// A probe's `rules` answer, kept for `enable`.
#[derive(Debug, Clone)]
pub struct Probe {
    pub org: String,
    pub chain: Option<String>,
    pub head: Option<u64>,
    pub items: Vec<RulesItem>,
    pub at: Instant,
}

/// What a CLI request waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// A `rules` page or `rules_refused{op:"want"}` (a probe).
    Want,
    /// The rest of a probed chain: a `rules` page of the request's chain
    /// whose first statement has seq `from`, or `rules_refused{op:"want"}`.
    Next {
        from: u64,
    },
    Drafts,
    Draft,
    Submit,
}

impl Wait {
    fn op(self) -> &'static str {
        match self {
            Wait::Want | Wait::Next { .. } => "want",
            Wait::Drafts => "drafts",
            Wait::Draft => "draft",
            Wait::Submit => "submit",
        }
    }

    /// Part of a probe.
    fn probe(self) -> bool {
        matches!(self, Wait::Want | Wait::Next { .. })
    }

    /// Whether `m` answers a request of this kind for `of` (its chain).
    fn answered_by(self, of: Option<&str>, m: &HubRules) -> bool {
        match (self, m) {
            (_, HubRules::Refused { op, .. }) => op == self.op(),
            // A probe asks from the genesis: the answer has no chain or
            // starts at seq 0 (not the answer to a held chain's want, nor
            // the second chunk of a long page).
            (Wait::Want, HubRules::Rules { chain, items, .. }) => {
                chain.is_none() || items.first().and_then(|i| peek_seq(&i.0)) == Some(0)
            }
            // Another chain's page, or one that does not start at `from`,
            // is not the continuation.
            (Wait::Next { from }, HubRules::Rules { chain, items, .. }) => {
                chain.is_some()
                    && chain.as_deref() == of
                    && items.first().and_then(|i| peek_seq(&i.0)) == Some(from)
            }
            (Wait::Drafts, HubRules::Drafts { .. })
            | (Wait::Draft, HubRules::Draft { .. })
            | (Wait::Submit, HubRules::Submitted { .. }) => true,
            _ => false,
        }
    }
}

/// How the service loads the policy: the daemon's own settings.
#[derive(Clone)]
pub struct Loader {
    pub mode: Mode,
    pub config: PathBuf,
    pub dir: Arc<dyn saiife_policy::Directory + Send + Sync>,
    pub catalog: Vec<PackInfo>,
    pub personal: Option<PersonalCfg>,
}

impl Loader {
    pub fn of(ctx: &Ctx) -> Loader {
        Loader {
            mode: ctx.mode,
            config: ctx.config_path.clone(),
            dir: Arc::clone(&ctx.directory),
            catalog: ctx.catalog.clone(),
            personal: crate::start::personal_of(ctx),
        }
    }

    /// `<config dir>/account-rules`.
    pub fn rules_dir(&self) -> PathBuf {
        self.config
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(ACCOUNT_RULES_DIR)
    }

    /// The local config, without the account layer.
    pub fn local(&self) -> Result<SystemConfig, String> {
        crate::start::load_policy_with(
            self.mode,
            &self.config,
            self.dir.as_ref(),
            &self.catalog,
            self.personal.as_ref(),
            AccountSrc::Off,
        )
        .map(|(l, _, _)| l.config)
    }

    /// The engine's compile check: `b` at `seq` as a reload would load it.
    pub fn compile(&self, b: &Bundle, seq: u64) -> Result<(), String> {
        crate::start::check_candidate(
            self.mode,
            &self.config,
            self.dir.as_ref(),
            &self.catalog,
            self.personal.as_ref(),
            seq,
            b,
        )
    }

    /// The built-in default-on packs, plus `core.lock` on a locked host.
    pub fn default_on(&self, local: &SystemConfig) -> BTreeSet<String> {
        let mut s: BTreeSet<String> = self
            .catalog
            .iter()
            .filter(|p| p.default_on)
            .map(|p| p.id.clone())
            .collect();
        if local.locked && self.catalog.iter().any(|p| p.id == LOCK_PACK) {
            s.insert(LOCK_PACK.to_string());
        }
        s
    }
}

/// The open account rules of a pinned chain.
pub struct Engine {
    pub(super) store: Store,
    /// The chain id (`[account_rules] chain`).
    pub(super) chain: String,
    pub(super) loader: Loader,
}

impl Engine {
    pub(super) fn head_seq(&self) -> u64 {
        self.store
            .chain
            .as_ref()
            .map_or(0, |c| c.head.statement.seq)
    }

    /// The engine input from the files, classified against `local`.
    pub(super) fn input(&self, local: SystemConfig, loosen: Loosen) -> Result<Input, String> {
        let applied = self.store.applied(&self.chain)?;
        self.input_with(applied, local, loosen)
    }

    /// [`Engine::input`] with the applied rules already read (`None`: no
    /// `current.json`, so none applied).
    fn input_with(
        &self,
        applied: Option<(u64, Bundle)>,
        local: SystemConfig,
        loosen: Loosen,
    ) -> Result<Input, String> {
        let chain = self
            .store
            .chain
            .clone()
            .ok_or("account rules: chain.json is missing")?;
        let (applied_seq, applied) = applied.unwrap_or((0, Bundle::empty()));
        Ok(Input {
            chain,
            applied,
            applied_seq,
            target: self.store.target.clone(),
            loosen,
            default_on: self.loader.default_on(&local),
            local,
            accepted: self
                .store
                .state
                .accepted
                .as_ref()
                .map(|a| (a.seq, a.hashes.clone())),
        })
    }

    /// The policy loaded the `current.json` [`prepare`] wrote: its backup
    /// goes.
    pub fn confirm_current(&self) {
        if self.store.dir().join(super::store::BACKUP_FILE).exists() {
            if let Err(e) = self.store.drop_backup() {
                eprintln!("saiife: warning: account rules: {e}");
            }
        }
    }

    /// The ack still owed to the hub.
    fn open_ack(&self) -> Option<Ack> {
        let s = &self.store.state;
        s.ack.clone().filter(|_| !s.ack_ok)
    }
}

/// Opens the account rules for `loader`'s config, before the policy loads
/// them (start; [`Rules::open`]): `Ok(None)` while `[account_rules]` is not
/// set (or the local config does not load: the policy error says why) or
/// the chain is not pinned yet. A `current.json` a crash left unconfirmed is
/// put back first; a target the applied rules do not match is applied again
/// (touch = false: loosening items wait for the next statement or a local
/// accept). The bool: `current.json` was written.
pub fn prepare(loader: Loader) -> Result<(Option<Engine>, bool), String> {
    prepare_keeping(loader).map(|(e, wrote, _)| (e, wrote))
}

/// `target.json`, `pending.json` and `state.json` as [`prepare`] found
/// them.
type Before = (
    Option<(u64, Bundle)>,
    Option<(u64, Vec<saiife_policy::account::Item>)>,
    super::store::State,
);

/// [`prepare`], also handing back what `target.json`, `pending.json` and
/// `state.json` held before it rewrote them (so a failed reload can put
/// them back).
fn prepare_keeping(loader: Loader) -> Result<(Option<Engine>, bool, Before), String> {
    let Ok(local) = loader.local() else {
        return Ok((None, false, (None, None, Default::default())));
    };
    let Some(cfg) = local.account_rules.clone() else {
        return Ok((None, false, (None, None, Default::default())));
    };
    let store = Store::open(loader.rules_dir(), loader.mode == Mode::Locked)?;
    let restored = store.restore_backup()?;
    if restored {
        eprintln!(
            "saiife: warning: account rules: an unconfirmed current.json was put back to the \
             rules before it"
        );
    }
    let before = (
        store.target.clone(),
        store.pending.clone(),
        store.state.clone(),
    );
    let Some(chain) = store.chain.as_ref() else {
        return Ok((None, restored, before));
    };
    if chain.head.org_id != cfg.chain {
        return Err(format!(
            "account rules: chain.json holds chain {}, [account_rules] chain is {}",
            chain.head.org_id, cfg.chain
        ));
    }
    let mut e = Engine {
        chain: cfg.chain.clone(),
        loader,
        store,
    };
    let applied = e.store.applied(&e.chain)?;
    // The applied rules lag the target: no `current.json` while the target
    // holds rules (a crash before the first write), or an older applied
    // seq. An applied seq newer than the target only comes from a crash
    // between a page's `current.json` and its `target.json`: the hub sends
    // that statement again (`chain.json` is still behind), so it is not
    // put back to the older target.
    let lag = match (&applied, &e.store.target) {
        (None, Some((_, t))) => *t != Bundle::empty(),
        (Some((a, _)), Some((t, _))) => a < t,
        _ => false,
    };
    if !lag {
        return Ok((Some(e), restored, before));
    }
    let mut inp = e.input_with(applied, local, cfg.loosen)?;
    let l = e.loader.clone();
    let step = engine::reapply(&mut inp, false, VERSION, &|b, s| l.compile(b, s));
    let Some((seq, b)) = &step.write else {
        return Ok((Some(e), restored, before));
    };
    let io = |r: std::io::Result<()>| r.map_err(|x| format!("account rules: {x}"));
    // Kept until the policy loaded it ([`Engine::confirm_current`]); a
    // start that dies first puts it back next time.
    e.store.backup_current()?;
    io(e.store.write_current(&e.chain, *seq, b))?;
    if let Some((tseq, t)) = &inp.target {
        io(e.store.save_target(*tseq, t))?;
        io(e.store.save_pending(*tseq, &step.pending))?;
    }
    // The ack owed says what is applied now: loosening items held back by
    // this reapply (no touch) make it `partial`.
    let ack = Ack {
        chain: e.chain.clone(),
        seq: e.head_seq(),
        outcome: step.outcome,
        pending_loosen: step.pending_loosen(),
        reason: step.reason.map(str::to_string),
    };
    if ack.valid() && e.store.state.ack.as_ref() != Some(&ack) {
        let mut st = e.store.state.clone();
        st.ack = Some(ack);
        st.ack_ok = false;
        io(e.store.save_state(&st))?;
    }
    Ok((Some(e), true, before))
}

/// The machine key signing an ack message (`None`: it cannot).
pub type Signer<'a> = &'a dyn Fn(&[u8]) -> Option<[u8; 64]>;

struct Request {
    id: u64,
    /// The chain a [`Wait::Next`] continues.
    chain: Option<String>,
    /// The link message (`None`: it only waits, nothing goes out).
    text: Option<String>,
    wait: Wait,
    tx: oneshot::Sender<HubRules>,
}

/// The most parked waits one probe holds: past it the probe fails.
const PARKED_MAX: usize = PROBE_MAX_PAGES;

/// The wait for the rest of a probe page short of the head, queued when
/// the page was delivered (so a chunk right behind it is not lost before
/// the probe asks for it). A chunk may answer a parked wait before the
/// probe takes it: its receiver then holds that page, and the wait for
/// the rest after it is parked too.
struct Parked {
    /// The request the page answered.
    after: u64,
    chain: String,
    from: u64,
    id: u64,
    rx: oneshot::Receiver<HubRules>,
}

/// What a probe's wait got.
enum Got {
    Page(HubRules),
    /// The request was dropped (a newer probe replaced it).
    Gone,
    Late,
}

async fn recv(rx: &mut oneshot::Receiver<HubRules>, d: Duration) -> Got {
    match tokio::time::timeout(d, rx).await {
        Ok(Ok(m)) => Got::Page(m),
        Ok(Err(_)) => Got::Gone,
        Err(_) => Got::Late,
    }
}

/// The statement and bundle bytes of `items`.
fn item_bytes(items: &[RulesItem]) -> usize {
    items
        .iter()
        .map(|(s, b, _)| s.len() + b.as_ref().map_or(0, Vec::len))
        .sum()
}

/// The (chain, next seq) a probe page short of the head continues at.
fn continuation(m: &HubRules) -> Option<(String, u64)> {
    let HubRules::Rules {
        chain: Some(chain),
        head: Some(head),
        items,
        ..
    } = m
    else {
        return None;
    };
    let last = items.last().and_then(|i| peek_seq(&i.0))?;
    (last < *head).then(|| (chain.clone(), last + 1))
}

#[derive(Default)]
struct Out {
    /// (chain id, head seq) while account rules are on.
    enabled: Option<(String, u64)>,
    /// The ack the hub has not confirmed.
    ack: Option<Ack>,
    recent: VecDeque<Vec<u8>>,
    want: Option<u64>,
    want_at: Option<Instant>,
    ack_id: Option<u64>,
    ack_at: Option<Instant>,
    /// `ack` went out in an outbox answer at least once: only then can a
    /// `rules_ack_ok` answer it.
    ack_given: bool,
    requests: Vec<Request>,
    parked: Vec<Parked>,
    /// More than [`PARKED_MAX`] waits were to be parked: the probe fails.
    parked_over: bool,
    /// Counts the probes: a probe whose generation is no longer current
    /// was replaced.
    gen: u64,
    /// The last `rules_refused` recorded: (op, reason).
    last_refused: Option<(String, String)>,
}

/// The account rules service in `Ctx`.
pub struct Rules {
    out: Mutex<Out>,
    pub(super) engine: tokio::sync::Mutex<Option<Engine>>,
    /// The last probe's `rules` answer (for `enable`).
    probe: Mutex<Option<Probe>>,
    /// How long a CLI request waits for the hub, in ms.
    wait_ms: AtomicU64,
    limits: Mutex<ProbeLimits>,
    next: AtomicU64,
    want_every: Duration,
    ack_every: Duration,
    /// Test seam: the next policy reload after a write counts as failed.
    reload_fault: std::sync::atomic::AtomicBool,
}

impl Default for Rules {
    fn default() -> Rules {
        Rules::with_intervals(WANT_EVERY, ACK_EVERY)
    }
}

/// The `seq` of a statement's bytes, read leniently (for records and the gap
/// check; the engine parses strictly).
fn peek_seq(stmt: &[u8]) -> Option<u64> {
    let v: Value = serde_json::from_slice(stmt).ok()?;
    v.get("statement")?.get("seq")?.as_u64()
}

pub(super) fn compile_failed(advanced: bool) -> Step {
    Step {
        advanced,
        outcome: Outcome::Rejected,
        reason: Some("compile_failed"),
        pending: Vec::new(),
        write: None,
        changes: (0, 0),
    }
}

/// The `account_rules` record of one processed statement. The
/// statement seq is `rules_seq` and the chain `rules_chain`: `seq` and
/// `chain` are the audit chain's own keys.
pub(super) fn step_record(ctx: &Ctx, chain: &str, seq: u64, step: &Step) -> Record {
    let action = match step.outcome {
        Outcome::Applied => "apply",
        Outcome::Partial => "partial",
        Outcome::Rejected => "reject",
        Outcome::TooOld => "too_old",
    };
    let mut r = ctx.record(
        "account_rules",
        &format!("account rules seq {seq}: {}", step.outcome.as_str()),
    );
    r.reason = step.reason.map(str::to_string);
    let x = &mut r.extra;
    x.insert("action".into(), action.into());
    x.insert("rules_chain".into(), chain.into());
    x.insert("rules_seq".into(), seq.into());
    x.insert("outcome".into(), step.outcome.as_str().into());
    x.insert("pending_loosen".into(), step.pending_loosen().into());
    x.insert("tighten".into(), step.changes.0.into());
    x.insert("loosen".into(), step.changes.1.into());
    r
}

/// Writes `b` at `seq` as `current.json` and reloads the policy with it; on
/// a failed reload the old `current.json` is back (and loaded again).
pub(super) async fn apply_write(
    ctx: &Arc<Ctx>,
    fault: bool,
    store: &Store,
    chain: &str,
    seq: u64,
    b: &Bundle,
) -> Result<(), String> {
    store.backup_current()?;
    let restore = |why: String| {
        if let Err(e) = store.restore_backup() {
            eprintln!("saiife: warning: account rules: cannot put current.json back: {e}");
        }
        why
    };
    store
        .write_current(chain, seq, b)
        .map_err(|e| restore(format!("cannot write current.json: {e}")))?;
    let reloaded = match crate::start::reload(ctx).await {
        Ok(_) if fault => Err("test fault: the reload counts as failed".to_string()),
        r => r.map(|_| ()),
    };
    match reloaded {
        Ok(()) => {
            if let Err(e) = store.drop_backup() {
                eprintln!("saiife: warning: account rules: {e}");
            }
            Ok(())
        }
        Err(why) => {
            let why = restore(why);
            let _ = crate::start::reload(ctx).await;
            Err(why)
        }
    }
}

impl Rules {
    /// A service with these resend intervals (tests shorten them).
    pub fn with_intervals(want_every: Duration, ack_every: Duration) -> Rules {
        Rules {
            out: Mutex::default(),
            engine: tokio::sync::Mutex::new(None),
            probe: Mutex::default(),
            wait_ms: AtomicU64::new(REQUEST_WAIT.as_millis() as u64),
            limits: Mutex::new(ProbeLimits::default()),
            next: AtomicU64::new(crate::activity::id_base()),
            want_every,
            ack_every,
            reload_fault: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Test seam: the policy reload after the next `current.json` write
    /// (a page's or [`Rules::open`]'s) counts as failed (the rollback path).
    #[doc(hidden)]
    pub fn fail_next_reload(&self) {
        self.reload_fault.store(true, Ordering::SeqCst);
    }

    fn next_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Out> {
        self.out.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether account rules are on (chain pinned, config set).
    pub fn enabled(&self) -> bool {
        self.lock().enabled.is_some()
    }

    /// Takes `e` as the open account rules (`None`: off) and queues what
    /// the hub is owed: a want, and the ack it did not confirm.
    pub async fn install(&self, e: Option<Engine>) {
        let mut eg = self.engine.lock().await;
        self.set(&mut eg, e);
    }

    /// [`Rules::install`] under the engine lock the caller holds.
    pub(super) fn set(&self, eg: &mut Option<Engine>, e: Option<Engine>) {
        let snap = e
            .as_ref()
            .map(|e| ((e.chain.clone(), e.head_seq()), e.open_ack()));
        *eg = e;
        let now = Instant::now();
        let mut g = self.lock();
        match snap {
            Some((enabled, ack)) => {
                g.enabled = Some(enabled);
                g.want = Some(self.next_id());
                g.want_at = Some(now);
                g.ack_id = ack.as_ref().map(|_| self.next_id());
                g.ack_at = Some(now);
                g.ack_given = false;
                g.ack = ack;
            }
            None => {
                g.enabled = None;
                g.want = None;
                g.ack = None;
                g.ack_id = None;
            }
        }
    }

    /// (Re)opens the account rules from `ctx`'s config dir as the start
    /// does ([`prepare`]), reloading the policy when that wrote
    /// `current.json`. A policy reload (`policy.reload`, SIGHUP) calls it.
    ///
    /// The engine lock is held from before `prepare` reads the files until
    /// the new engine is installed, so no page writes in between. (Lock
    /// order: engine, then `ctx.reloads`, as a page write takes them;
    /// `start::reload` never takes the engine lock.) A failed reload puts
    /// back `current.json`, `target.json` and `pending.json` as they were,
    /// on disk and in the engine installed.
    pub async fn open(&self, ctx: &Arc<Ctx>) -> Result<(), String> {
        let mut eg = self.engine.lock().await;
        self.open_locked(ctx, &mut eg).await
    }

    /// [`Rules::open`] under the engine lock the caller holds.
    pub(super) async fn open_locked(
        &self,
        ctx: &Arc<Ctx>,
        eg: &mut Option<Engine>,
    ) -> Result<(), String> {
        let loader = Loader::of(ctx);
        let prepared = tokio::task::spawn_blocking(move || prepare_keeping(loader))
            .await
            .map_err(|e| format!("account rules: {e}"))
            .and_then(|r| r);
        let (mut e, wrote, before) = match prepared {
            Ok(p) => p,
            Err(why) => {
                // Fail closed: no engine keeps serving a chain the files or
                // the config no longer back.
                self.set(eg, None);
                return Err(why);
            }
        };
        let mut failed = None;
        if wrote {
            let fault = self.reload_fault.swap(false, Ordering::SeqCst);
            let reloaded = match crate::start::reload(ctx).await {
                Ok(_) if fault => Err("test fault: the reload counts as failed".to_string()),
                r => r.map(|_| ()),
            };
            if let Err(why) = reloaded {
                // Back to the rules before, as a failed page write does.
                if let Some(e) = e.as_mut() {
                    if let Err(x) = e.store.restore_backup() {
                        eprintln!("saiife: warning: account rules: {x}");
                    }
                    if let Err(x) = e.store.put_back(before.0, before.1) {
                        eprintln!("saiife: warning: account rules: {x}");
                    }
                    if e.store.state != before.2 {
                        if let Err(x) = e.store.save_state(&before.2) {
                            eprintln!("saiife: warning: account rules: {x}");
                        }
                    }
                    let _ = crate::start::reload(ctx).await;
                }
                failed = Some(why);
            }
        }
        if failed.is_none() {
            if let Some(e) = &e {
                e.confirm_current();
            }
        }
        self.set(eg, e);
        failed.map_or(Ok(()), Err)
    }

    /// Test seam: how long a CLI request waits for the hub.
    #[doc(hidden)]
    pub fn set_request_wait(&self, d: Duration) {
        self.wait_ms.store(
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    /// Test seam: a probe's caps.
    #[doc(hidden)]
    pub fn set_probe_limits(&self, l: ProbeLimits) {
        *self.limits.lock().unwrap_or_else(|e| e.into_inner()) = l;
    }

    fn request_wait(&self) -> Duration {
        Duration::from_millis(self.wait_ms.load(Ordering::SeqCst))
    }

    /// Drops the requests whose callers gave up.
    fn drop_closed(&self) {
        self.lock().requests.retain(|r| !r.tx.is_closed());
    }

    /// Queues `text` and waits for its answer: `None` when the hub did not
    /// answer in time (the request is dropped from the outbox).
    pub async fn ask(&self, text: String, wait: Wait) -> Option<HubRules> {
        let rx = self.request(text, wait);
        let got = tokio::time::timeout(self.request_wait(), rx)
            .await
            .ok()
            .and_then(Result::ok);
        if got.is_none() {
            self.drop_closed();
        }
        got
    }

    /// Probes the account's chain with `text` (`rules_want{chain:null,
    /// have:null}`) through to its head. The first page as any request; while
    /// the pages end below the head, the next chunk is awaited
    /// [`PROBE_QUIET`], then a `rules_want{chain, have: last}` asks for the
    /// rest. Every further page must carry the first page's org, chain and
    /// head and seqs contiguous from `last + 1`; a page of the chain that
    /// does not start there is not the continuation (ignored). The caps
    /// ([`PROBE_MAX_PAGES`], [`PROBE_MAX_WANTS`], [`PROBE_MAX_STATEMENTS`],
    /// [`PROBE_MAX_BYTES`], [`PROBE_DEADLINE`]) and every mismatch fail the
    /// probe. A `rules_refused{op:"want"}` at any point is the answer.
    /// Also returns the probe's generation (see [`Rules::keep_probe`]).
    pub async fn probe(&self, text: String) -> (u64, Probed) {
        let (gen, cur, rx) = self.queue(None, Some(text), Wait::Want);
        let got = self.probe_from(gen, cur, rx).await;
        // The waits its pages parked end with it.
        self.unpark(gen);
        (gen, got)
    }

    async fn probe_from(
        &self,
        gen: u64,
        mut cur: u64,
        mut rx: oneshot::Receiver<HubRules>,
    ) -> Probed {
        let lim = *self.limits.lock().unwrap_or_else(|e| e.into_inner());
        let end = Instant::now() + lim.deadline;
        let left = || end.saturating_duration_since(Instant::now());
        let late = || Probed::Late(format!("it took longer than {} s", lim.deadline.as_secs()));
        let first = match recv(&mut rx, self.request_wait().min(left())).await {
            Got::Page(m) => m,
            Got::Gone => return Probed::Replaced,
            Got::Late => {
                drop(rx);
                self.drop_closed();
                return Probed::NoAnswer;
            }
        };
        let Some((chain, mut from)) = continuation(&first) else {
            return Probed::Answer(first);
        };
        let HubRules::Rules {
            org, head, items, ..
        } = first
        else {
            return Probed::Answer(first);
        };
        // A first page short of the head holds the chain from the genesis:
        // seqs 0.. in order, or nothing after it can be trusted to follow.
        if !items
            .iter()
            .enumerate()
            .all(|(k, i)| peek_seq(&i.0) == Some(k as u64))
        {
            return Probed::Failed("the hub sent statements whose seqs are not contiguous".into());
        }
        let mut all = items;
        let (mut pages, mut wants, mut bytes) = (1usize, 1usize, item_bytes(&all));
        while head.is_some_and(|h| from <= h) {
            let (id, mut rx) = match self.follow(gen, &chain, from, cur) {
                Ok(f) => f,
                Err(halt) => return halt,
            };
            cur = id;
            let mut got = recv(&mut rx, lim.quiet.min(left())).await;
            if matches!(got, Got::Late) {
                if left().is_zero() || wants >= lim.wants {
                    drop(rx);
                    self.drop_closed();
                    return if left().is_zero() {
                        late()
                    } else {
                        Probed::Failed(format!(
                            "the chain needs more than {} rules_want",
                            lim.wants
                        ))
                    };
                }
                let Ok(t) = want_text(Some(&chain), Some(from - 1)) else {
                    return Probed::Failed("cannot build rules_want".into());
                };
                // Under the state lock: a page delivered in between already
                // answered the request (its receiver holds it).
                match self.arm(gen, id, t) {
                    Ok(Some(fresh)) => {
                        cur = fresh;
                        wants += 1;
                    }
                    Ok(None) => {}
                    Err(halt) => return halt,
                }
                got = recv(&mut rx, self.request_wait().min(left())).await;
            }
            let m = match got {
                Got::Page(m) => m,
                Got::Gone => return Probed::Replaced,
                Got::Late => {
                    drop(rx);
                    self.drop_closed();
                    if left().is_zero() {
                        return late();
                    }
                    return Probed::NoAnswer;
                }
            };
            let HubRules::Rules {
                org: o,
                chain: c,
                head: h,
                items: page,
            } = m
            else {
                // A `rules_refused{op:"want"}`.
                return Probed::Answer(m);
            };
            if o != org || c.as_deref() != Some(chain.as_str()) || h != head {
                return Probed::Failed("it moved while it was read; try again".into());
            }
            pages += 1;
            if pages > lim.pages {
                return Probed::Failed(format!("the chain takes more than {} pages", lim.pages));
            }
            let contiguous = page
                .iter()
                .enumerate()
                .all(|(k, i)| peek_seq(&i.0) == Some(from + k as u64));
            let past = from.saturating_add(page.len() as u64);
            if page.is_empty() || !contiguous || head.is_some_and(|h| past > h.saturating_add(1)) {
                return Probed::Failed(
                    "the hub sent statements whose seqs are not contiguous".into(),
                );
            }
            if all.len() + page.len() > lim.statements {
                return Probed::Failed(format!(
                    "the chain holds more than {} statements",
                    lim.statements
                ));
            }
            bytes += item_bytes(&page);
            if bytes > lim.bytes {
                return Probed::Failed(format!("the chain is larger than {} bytes", lim.bytes));
            }
            all.extend(page);
            from = past;
        }
        Probed::Answer(HubRules::Rules {
            org,
            chain: Some(chain),
            head,
            items: all,
        })
    }

    /// The wait for `chain`'s page from seq `from`, after the page request
    /// `after` got: the one its delivery queued, else a new one. Wait-only:
    /// nothing goes out until [`Rules::arm`]. `Err` ends probe `gen`: it
    /// was replaced, or more chunks came than it may hold.
    fn follow(
        &self,
        gen: u64,
        chain: &str,
        from: u64,
        after: u64,
    ) -> Result<(u64, oneshot::Receiver<HubRules>), Probed> {
        let mut g = self.lock();
        if g.gen != gen {
            return Err(Probed::Replaced);
        }
        if g.parked_over {
            return Err(Probed::Failed(format!(
                "the chain takes more than {PARKED_MAX} pages"
            )));
        }
        if let Some(i) = g
            .parked
            .iter()
            .position(|p| p.after == after && p.chain == chain && p.from == from)
        {
            // The waits parked after it (chunks already behind) stay.
            let p = g.parked.remove(i);
            return Ok((p.id, p.rx));
        }
        // None continues `after`: the parked waits are stale.
        let stale: Vec<u64> = g.parked.drain(..).map(|p| p.id).collect();
        g.requests.retain(|r| !stale.contains(&r.id));
        let (tx, rx) = oneshot::channel();
        let id = self.next_id();
        g.requests.retain(|r| !r.tx.is_closed());
        g.requests.push(Request {
            id,
            chain: Some(chain.to_string()),
            text: None,
            wait: Wait::Next { from },
            tx,
        });
        Ok((id, rx))
    }

    /// Gives the waiting request `id` of probe `gen` its link message,
    /// under a fresh id (the link sends each id once per connection).
    /// `Ok(None)` when it no longer waits: it was answered (its receiver
    /// holds the answer) or dropped. `Err` when the probe was replaced.
    fn arm(&self, gen: u64, id: u64, text: String) -> Result<Option<u64>, Probed> {
        let fresh = self.next_id();
        let mut g = self.lock();
        if g.gen != gen {
            return Err(Probed::Replaced);
        }
        let Some(r) = g
            .requests
            .iter_mut()
            .find(|r| r.id == id && !r.tx.is_closed())
        else {
            return Ok(None);
        };
        r.text = Some(text);
        r.id = fresh;
        Ok(Some(fresh))
    }

    /// Drops the waits probe `gen` got parked (a probe that ends without
    /// them); a newer probe's stay.
    fn unpark(&self, gen: u64) {
        let mut g = self.lock();
        if g.gen != gen {
            return;
        }
        let stale: Vec<u64> = g.parked.drain(..).map(|p| p.id).collect();
        g.requests.retain(|r| !stale.contains(&r.id));
        g.parked_over = false;
    }

    /// Keeps probe `gen`'s `rules` answer for `enable`; `false` (nothing
    /// kept) when a newer probe replaced it.
    pub(super) fn keep_probe(&self, gen: u64, p: Probe) -> bool {
        let g = self.lock();
        if g.gen != gen {
            return false;
        }
        *self.probe.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
        drop(g);
        true
    }

    /// Drops the kept probe (probe `gen` failed or got no chain), unless a
    /// newer probe replaced `gen`: what is kept is then the newer one's.
    pub(super) fn drop_probe(&self, gen: u64) {
        let g = self.lock();
        if g.gen == gen {
            *self.probe.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        drop(g);
    }

    /// The kept probe of `chain`, if fresh.
    pub(super) fn probe_of(&self, chain: &str) -> Option<Probe> {
        self.probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|p| p.chain.as_deref() == Some(chain) && p.at.elapsed() <= PROBE_TTL)
    }

    /// Queues `a` as the ack owed to the hub, under a fresh id.
    pub(super) fn queue_ack(&self, a: Ack) {
        let mut g = self.lock();
        g.ack = Some(a);
        g.ack_id = Some(self.next_id());
        g.ack_at = Some(Instant::now());
        g.ack_given = false;
    }

    /// Queues a CLI request's text (a `rules_*` link message) and returns
    /// where its answer arrives: the hub's answer of `wait`'s kind, or its
    /// `rules_refused` for that op. One request per kind: a newer one
    /// replaces it. The text stays in the outbox until answered or until the
    /// receiver is dropped (the caller's timeout).
    pub fn request(&self, text: String, wait: Wait) -> oneshot::Receiver<HubRules> {
        self.queue(None, Some(text), wait).2
    }

    /// [`Rules::request`] for `chain`'s [`Wait::Next`], or wait-only (no
    /// `text`); also the probe generation and its id. A newer probe
    /// replaces every wait of an older one (and its generation).
    fn queue(
        &self,
        chain: Option<String>,
        text: Option<String>,
        wait: Wait,
    ) -> (u64, u64, oneshot::Receiver<HubRules>) {
        let (tx, rx) = oneshot::channel();
        let id = self.next_id();
        let mut g = self.lock();
        g.requests
            .retain(|r| r.wait != wait && !(r.wait.probe() && wait.probe()));
        if wait.probe() {
            g.parked.clear();
            g.parked_over = false;
            g.gen = g.gen.wrapping_add(1);
        }
        g.requests.push(Request {
            id,
            chain,
            text,
            wait,
            tx,
        });
        (g.gen, id, rx)
    }

    /// Hands `m` to the request waiting for it; `true` when one was. A
    /// probe page short of the head queues the wait for its rest at once.
    fn deliver(&self, m: &HubRules) -> bool {
        let mut g = self.lock();
        let Some(i) = g
            .requests
            .iter()
            .position(|r| r.wait.answered_by(r.chain.as_deref(), m) && !r.tx.is_closed())
        else {
            return false;
        };
        let r = g.requests.remove(i);
        let probe = r.wait.probe();
        if r.tx.send(m.clone()).is_err() {
            return false;
        }
        if let Some((chain, from)) = continuation(m).filter(|_| probe) {
            if g.parked.len() >= PARKED_MAX {
                // Fail closed: the probe ends at its next follow.
                g.parked_over = true;
                return true;
            }
            let (tx, rx) = oneshot::channel();
            let id = self.next_id();
            g.requests.push(Request {
                id,
                chain: Some(chain.clone()),
                text: None,
                wait: Wait::Next { from },
                tx,
            });
            g.parked.push(Parked {
                after: r.id,
                chain,
                from,
                id,
                rx,
            });
        }
        true
    }

    fn queue_want(&self) {
        let id = self.next_id();
        let mut g = self.lock();
        if g.enabled.is_some() {
            g.want = Some(id);
            g.want_at = Some(Instant::now());
        }
    }

    /// The outbox's `rules`: `[{id, msg}]` for the connection of `nonce`.
    /// `sign` is the machine key under `RULES_ACK_DOMAIN`; `None` when it
    /// cannot sign. The CLI's requests go only when `requests` (the link of
    /// an admin): another link never sees them, so it cannot answer them.
    pub fn outbox(
        &self,
        nonce: &[u8],
        machine_id: &str,
        sign: Signer,
        requests: bool,
    ) -> Option<Vec<Value>> {
        let now = Instant::now();
        let mut g = self.lock();
        let new_conn = !g.recent.iter().any(|n| n == nonce);
        if new_conn {
            g.recent.push_back(nonce.to_vec());
            if g.recent.len() > RECENT_NONCES {
                g.recent.pop_front();
            }
        }
        let mut v = Vec::new();
        if let Some((chain, have)) = g.enabled.clone() {
            let due = g
                .want_at
                .is_none_or(|t| now.duration_since(t) >= self.want_every);
            if new_conn || due {
                g.want = Some(self.next_id());
                g.want_at = Some(now);
            }
            if let (Some(id), Ok(t)) = (g.want, want_text(Some(&chain), Some(have))) {
                v.push(json!({"id": id, "msg": t}));
            }
        }
        if let Some(a) = g.ack.clone() {
            let due = g
                .ack_at
                .is_none_or(|t| now.duration_since(t) >= self.ack_every);
            if new_conn || due || g.ack_id.is_none() {
                g.ack_id = Some(self.next_id());
                g.ack_at = Some(now);
            }
            let (outcome, reason) = (a.outcome.as_str(), a.reason.as_deref());
            match rules_ack_msg(
                nonce,
                machine_id,
                &a.chain,
                a.seq,
                outcome,
                a.pending_loosen,
                reason,
            ) {
                Ok(msg) => {
                    let sig = b64::enc(&sign(&msg)?);
                    let text = ack_text(&a.chain, a.seq, outcome, a.pending_loosen, reason, &sig);
                    if let (Some(id), Ok(t)) = (g.ack_id, text) {
                        v.push(json!({"id": id, "msg": t}));
                        g.ack_given = true;
                    }
                }
                Err(e) => eprintln!("saiife: warning: account rules: ack not sent: {e}"),
            }
        }
        g.requests.retain(|r| !r.tx.is_closed());
        if requests {
            for r in &g.requests {
                if let Some(t) = &r.text {
                    v.push(json!({"id": r.id, "msg": t}));
                }
            }
        }
        Some(v)
    }

    /// A hub message of the account-rules family (`workspace.hub.rules`).
    /// It answers a waiting CLI request only when `admin` (the link of an
    /// admin, the only one that got the request): an answer over another
    /// link is never handed to the CLI.
    pub async fn hub(&self, ctx: &Arc<Ctx>, m: HubRules, admin: bool) {
        let delivered = admin && self.deliver(&m);
        match m {
            HubRules::Rules {
                org,
                chain,
                head,
                items,
            } => {
                if self.enabled() {
                    self.page(ctx, org, chain, head, items).await;
                }
            }
            HubRules::AckOk { chain, seq } => self.ack_ok(&chain, seq).await,
            HubRules::Refused { op, reason, .. } => {
                if delivered || self.enabled() {
                    self.refused(ctx, &op, &reason).await;
                }
            }
            // A CLI request's answer: delivered or dropped.
            HubRules::Drafts { .. } | HubRules::Draft { .. } | HubRules::Submitted { .. } => {}
        }
    }

    /// The hub confirmed the ack for (chain, seq): it clears the open ack
    /// only when that is the one pending and it already went out (an
    /// answer to an earlier ack at the same seq does not clear a newer one
    /// the hub has not seen).
    async fn ack_ok(&self, chain: &str, seq: u64) {
        {
            let mut g = self.lock();
            if !g.ack_given
                || !g
                    .ack
                    .as_ref()
                    .is_some_and(|a| a.chain == chain && a.seq == seq)
            {
                return;
            }
            g.ack = None;
            g.ack_id = None;
        }
        let mut eg = self.engine.lock().await;
        let Some(e) = eg.as_mut() else { return };
        let mut st = e.store.state.clone();
        if st
            .ack
            .as_ref()
            .is_some_and(|a| a.chain == chain && a.seq == seq)
        {
            st.ack_ok = true;
            if let Err(e) = e.store.save_state(&st) {
                eprintln!("saiife: warning: account rules: cannot save state.json: {e}");
            }
        }
    }

    async fn refused(&self, ctx: &Arc<Ctx>, op: &str, reason: &str) {
        eprintln!("saiife: warning: account rules: the hub refused {op}: {reason}");
        let key = (op.to_string(), reason.to_string());
        {
            let mut g = self.lock();
            if g.last_refused.as_ref() == Some(&key) {
                return;
            }
            g.last_refused = Some(key);
        }
        let mut r = ctx.record("account_rules", &format!("hub refused {op}: {reason}"));
        r.reason = Some(reason.to_string());
        r.extra.insert("action".into(), "hub_refused".into());
        r.extra.insert("op".into(), op.into());
        if let Err(e) = ctx.writer.append(r).await {
            eprintln!("saiife: warning: cannot write the account rules record: {e}");
        }
    }

    /// One `rules` page (or chunk) for the pinned chain. A page for another
    /// chain (or none) is dropped; statements at or below the held head are
    /// skipped (re-delivery after a want, a push racing one, a chunk sent
    /// again): nothing can be applied from them. Another statement at the
    /// head's seq (a fork) is warned about, still never acked.
    async fn page(
        &self,
        ctx: &Arc<Ctx>,
        org: String,
        chain: Option<String>,
        head: Option<u64>,
        mut items: Vec<RulesItem>,
    ) {
        let mut eg = self.engine.lock().await;
        let Some(e) = eg.as_mut() else { return };
        if chain.as_deref() != Some(e.chain.as_str()) {
            eprintln!("saiife: warning: account rules: a page for another chain was dropped");
            return;
        }
        let have = e.head_seq();
        let head_hash = e.store.chain.as_ref().map(|c| c.head.hash.clone());
        // Another statement at the held head's seq: a fork of the chain the
        // hub should never serve. Warned about, never applied or acked.
        if items.iter().any(|(s, _, _)| {
            peek_seq(s) == Some(have)
                && engine::parse_strict(s).map(|x| x.statement.hash()) != head_hash
        }) {
            eprintln!(
                "saiife: warning: account rules: the hub sent another statement at seq {have} \
                 (a fork); ignored"
            );
        }
        let sent = items.len();
        items.retain(|(s, _, _)| !peek_seq(s).is_some_and(|q| q <= have));
        if sent > 0 && items.is_empty() {
            return;
        }
        let l = e.loader.clone();
        let local = match tokio::task::spawn_blocking(move || l.local()).await {
            Ok(Ok(c)) => c,
            Ok(Err(why)) => {
                eprintln!("saiife: warning: account rules: the config does not load: {why}");
                return;
            }
            Err(_) => return,
        };
        let Some(cfg) = local.account_rules.clone() else {
            eprintln!("saiife: warning: account rules: [account_rules] is gone; page ignored");
            return;
        };
        if cfg.chain != e.chain {
            eprintln!("saiife: warning: account rules: the configured chain changed; page ignored");
            return;
        }
        let now = ctx.workspace.now();
        let mut state = e.store.state.clone();
        state.org = Some(org);
        state.last_rules_at = Some(now);
        // The hub answered (or pushed): the want is done.
        self.lock().want = None;
        let first = items.first().and_then(|(s, _, _)| peek_seq(s));
        let gap = first.is_some_and(|s| s > have.saturating_add(1));
        if items.is_empty() || gap {
            if gap {
                eprintln!(
                    "saiife: warning: account rules: the hub's page starts after seq {have}; \
                     asking again"
                );
            }
            if let Err(why) = e.store.save_state(&state) {
                eprintln!("saiife: warning: account rules: cannot save state.json: {why}");
            }
            if gap || head.is_some_and(|h| h > have) {
                self.queue_want();
            }
            return;
        }
        let mut inp = match e.input(local, cfg.loosen) {
            Ok(i) => i,
            Err(why) => {
                eprintln!("saiife: warning: account rules: {why}");
                return;
            }
        };
        let mut recs = Vec::new();
        let mut last_ack = None;
        let mut whole = true;
        for (stmt, bundle, refused) in items {
            let seq_hint = peek_seq(&stmt);
            if seq_hint.is_some_and(|q| q <= inp.chain.head.statement.seq) {
                continue;
            }
            let before = (inp.applied.clone(), inp.applied_seq);
            let l = e.loader.clone();
            let mut moved = inp.clone();
            let run = tokio::task::spawn_blocking(move || {
                let s = engine::step(
                    &mut moved,
                    &stmt,
                    bundle.as_deref(),
                    refused.as_deref(),
                    now,
                    VERSION,
                    &|b, seq| l.compile(b, seq),
                );
                (moved, s)
            })
            .await;
            let Ok((back, mut step)) = run else {
                whole = false;
                break;
            };
            inp = back;
            let head_now = inp.chain.head.statement.seq;
            if let Some((seq, b)) = step.write.clone() {
                let fault = self.reload_fault.swap(false, Ordering::SeqCst);
                if let Err(why) = apply_write(ctx, fault, &e.store, &e.chain, seq, &b).await {
                    eprintln!(
                        "saiife: warning: account rules: seq {head_now} not applied, the policy \
                         reload failed: {why}"
                    );
                    // As a compile failure: the applied rules stay and
                    // become the target (nothing of it pending).
                    inp.applied = before.0.clone();
                    inp.applied_seq = before.1;
                    inp.target = Some((head_now, before.0));
                    step = compile_failed(step.advanced);
                }
            }
            let ack = Ack {
                chain: e.chain.clone(),
                seq: head_now,
                outcome: step.outcome,
                pending_loosen: step.pending_loosen(),
                reason: step.reason.map(str::to_string),
            };
            if ack.valid() {
                state.ack = Some(ack.clone());
                state.ack_ok = false;
            }
            let saved = (|| {
                if let Some((tseq, t)) = &inp.target {
                    e.store.save_target(*tseq, t)?;
                    if step.advanced || step.write.is_some() {
                        e.store.save_pending(*tseq, &step.pending)?;
                    }
                }
                e.store.save_state(&state)?;
                e.store.save_chain(&inp.chain)
            })();
            recs.push(step_record(
                ctx,
                &e.chain,
                seq_hint.unwrap_or(head_now),
                &step,
            ));
            if let Err(why) = saved {
                eprintln!("saiife: warning: account rules: cannot save the account rules: {why}");
                whole = false;
                break;
            }
            if ack.valid() {
                last_ack = Some(ack);
            }
            if !step.advanced {
                whole = false;
                break;
            }
        }
        let have = e.head_seq();
        {
            let mut g = self.lock();
            g.enabled = Some((e.chain.clone(), have));
            if let Some(a) = last_ack {
                g.ack = Some(a);
                g.ack_id = Some(self.next_id());
                g.ack_at = Some(Instant::now());
                g.ack_given = false;
            }
        }
        if whole && head.is_some_and(|h| h > have) {
            self.queue_want();
        }
        drop(eg);
        for r in recs {
            if let Err(e) = ctx.writer.append(r).await {
                eprintln!("saiife: warning: cannot write the account rules record: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: &str = "sha256:abababababababababababababababababababababababababababababababab";

    fn on(r: &Rules, have: u64) {
        r.lock().enabled = Some((CHAIN.to_string(), have));
    }

    fn sig(_: &[u8]) -> Option<[u8; 64]> {
        Some([7u8; 64])
    }

    const MID: &str = "0123456789abcdef0123456789abcdef";

    fn ids(v: &[Value]) -> Vec<u64> {
        v.iter().map(|x| x["id"].as_u64().unwrap()).collect()
    }

    fn msgs(v: &[Value]) -> Vec<Value> {
        v.iter()
            .map(|x| serde_json::from_str(x["msg"].as_str().unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn nothing_while_off() {
        let r = Rules::default();
        assert!(r.outbox(&[1; 32], MID, &sig, true).unwrap().is_empty());
    }

    #[test]
    fn want_once_per_connection_and_again_when_due() {
        let r = Rules::default();
        on(&r, 4);
        let a = r.outbox(&[1; 32], MID, &sig, true).unwrap();
        assert_eq!(
            msgs(&a),
            [json!({"t": "rules_want", "chain": CHAIN, "have": 4})]
        );
        // The same connection: the same id (the link sends it once).
        assert_eq!(ids(&r.outbox(&[1; 32], MID, &sig, true).unwrap()), ids(&a));
        // A new connection: a fresh id.
        let b = r.outbox(&[2; 32], MID, &sig, true).unwrap();
        assert_ne!(ids(&b), ids(&a));
        // Back to a recent connection: not new.
        assert_eq!(ids(&r.outbox(&[1; 32], MID, &sig, true).unwrap()), ids(&b));
        // Answered: no want until due.
        r.lock().want = None;
        assert!(r.outbox(&[1; 32], MID, &sig, true).unwrap().is_empty());
        // Due at once: a fresh want every poll.
        let r = Rules::with_intervals(Duration::ZERO, ACK_EVERY);
        on(&r, 1);
        let a = r.outbox(&[1; 32], MID, &sig, true).unwrap();
        r.lock().want = None;
        let b = r.outbox(&[1; 32], MID, &sig, true).unwrap();
        assert_eq!(b.len(), 1);
        assert_ne!(ids(&a), ids(&b));
    }

    #[test]
    fn ack_resent_until_confirmed() {
        let r = Rules::with_intervals(WANT_EVERY, Duration::from_secs(3600));
        on(&r, 3);
        r.lock().want = Some(1);
        r.lock().want_at = Some(Instant::now());
        r.lock().ack = Some(Ack {
            chain: CHAIN.into(),
            seq: 3,
            outcome: Outcome::Partial,
            pending_loosen: 2,
            reason: None,
        });
        let a = r.outbox(&[1; 32], MID, &sig, true).unwrap();
        let m = msgs(&a);
        let ack = m.iter().position(|x| x["t"] == "rules_ack").unwrap();
        assert_eq!(
            m[ack],
            json!({"t": "rules_ack", "chain": CHAIN, "seq": 3, "outcome": "partial",
                "pending_loosen": 2, "reason": null, "sig": b64::enc(&[7u8; 64])})
        );
        let id = a[ack]["id"].as_u64().unwrap();
        // Same connection, not due: same id.
        let b = r.outbox(&[1; 32], MID, &sig, true).unwrap();
        assert!(ids(&b).contains(&id));
        // A new connection: a fresh id.
        let c = r.outbox(&[9; 32], MID, &sig, true).unwrap();
        assert!(!ids(&c).contains(&id));
        assert!(msgs(&c).iter().any(|x| x["t"] == "rules_ack"));
        // Due every poll with a zero interval.
        let r2 = Rules::with_intervals(WANT_EVERY, Duration::ZERO);
        r2.lock().ack = r.lock().ack.clone();
        let x = r2.outbox(&[1; 32], MID, &sig, true).unwrap();
        let y = r2.outbox(&[1; 32], MID, &sig, true).unwrap();
        assert_ne!(ids(&x), ids(&y));
        // A key that cannot sign: the outbox fails.
        assert!(r.outbox(&[1; 32], MID, &|_| None, true).is_none());
    }

    #[tokio::test]
    async fn requests_wait_for_their_answer_or_their_caller() {
        let r = Rules::default();
        let mut rx = r.request(r#"{"t":"rules_drafts"}"#.into(), Wait::Drafts);
        // Not the link of an admin: the request is not in its outbox.
        assert!(r.outbox(&[1; 32], MID, &sig, false).unwrap().is_empty());
        let o = r.outbox(&[1; 32], MID, &sig, true).unwrap();
        assert_eq!(msgs(&o), [json!({"t": "rules_drafts"})]);
        // Another kind's answer, or a refusal of another op, is not it.
        let other = HubRules::Refused {
            op: "draft".into(),
            reason: "no_draft".into(),
            head: None,
        };
        assert!(!r.deliver(&other));
        assert!(rx.try_recv().is_err());
        let ans = HubRules::Drafts {
            chain: None,
            drafts: Vec::new(),
        };
        assert!(r.deliver(&ans));
        assert_eq!(rx.try_recv().unwrap(), ans);
        assert!(r.outbox(&[1; 32], MID, &sig, true).unwrap().is_empty());
        // A dropped answer: the request stays until its caller gives up.
        let rx = r.request(
            r#"{"t":"rules_want","chain":null,"have":null}"#.into(),
            Wait::Want,
        );
        assert_eq!(r.outbox(&[2; 32], MID, &sig, true).unwrap().len(), 1);
        drop(rx);
        assert!(r.outbox(&[2; 32], MID, &sig, true).unwrap().is_empty());
        // A refusal of its op answers it.
        let mut rx = r.request("{\"t\":\"rules_submit\"}".into(), Wait::Submit);
        let refused = HubRules::Refused {
            op: "submit".into(),
            reason: "stale".into(),
            head: Some(3),
        };
        assert!(r.deliver(&refused));
        assert_eq!(rx.try_recv().unwrap(), refused);
    }

    /// A `rules` page of `CHAIN` holding seqs `from..from + n`.
    fn page_of(chain: &str, from: u64, n: u64, head: u64) -> HubRules {
        HubRules::Rules {
            org: "acct_x".into(),
            chain: Some(chain.into()),
            head: Some(head),
            items: (from..from + n)
                .map(|s| {
                    let st = format!(r#"{{"statement":{{"seq":{s}}},"sigs":[]}}"#);
                    (st.into_bytes(), None, None)
                })
                .collect(),
        }
    }

    /// A wait-only follow-up sends nothing; arming it adds its want under a
    /// fresh id. A page delivered before the arm is never lost: the arm
    /// finds the request gone and the receiver holds the page.
    #[tokio::test]
    async fn probe_follow_up_arms_without_losing_a_page() {
        let r = Rules::default();
        let want = want_text(Some(CHAIN), Some(4)).unwrap();
        let (id, mut rx) = r.follow(0, CHAIN, 5, 0).unwrap();
        assert!(r.outbox(&[1; 32], MID, &sig, true).unwrap().is_empty());
        // The page arrives before the arm.
        let p = page_of(CHAIN, 5, 2, 6);
        assert!(r.deliver(&p));
        assert_eq!(r.arm(0, id, want.clone()), Ok(None));
        assert_eq!(rx.try_recv().unwrap(), p);
        assert!(r.outbox(&[1; 32], MID, &sig, true).unwrap().is_empty());
        // Armed first: the want goes out under a fresh id, and only a page
        // of the chain starting at `from` answers it.
        let (id, mut rx) = r.follow(0, CHAIN, 7, 0).unwrap();
        let fresh = r.arm(0, id, want.clone()).unwrap().unwrap();
        assert_ne!(fresh, id);
        let o = r.outbox(&[1; 32], MID, &sig, true).unwrap();
        assert_eq!(ids(&o), [fresh]);
        assert_eq!(o[0]["msg"], want);
        let other = format!("sha256:{}", "cd".repeat(32));
        assert!(!r.deliver(&page_of(&other, 7, 1, 7)));
        assert!(!r.deliver(&page_of(CHAIN, 8, 1, 8)));
        let p = page_of(CHAIN, 7, 1, 7);
        assert!(r.deliver(&p));
        assert_eq!(rx.try_recv().unwrap(), p);
        assert!(r.outbox(&[1; 32], MID, &sig, true).unwrap().is_empty());
    }

    /// A probe page short of the head: the chunk right behind it is caught
    /// before the probe asks for it.
    #[tokio::test]
    async fn probe_page_waits_for_its_next_chunk() {
        let r = Rules::default();
        let (gen, id0, mut rx0) = r.queue(None, Some(want_text(None, None).unwrap()), Wait::Want);
        let a = page_of(CHAIN, 0, 10, 29);
        let b = page_of(CHAIN, 10, 10, 29);
        assert!(r.deliver(&a));
        assert!(r.deliver(&b));
        assert_eq!(rx0.try_recv().unwrap(), a);
        let (id1, mut rx) = r.follow(gen, CHAIN, 10, id0).unwrap();
        assert_eq!(rx.try_recv().unwrap(), b);
        // `b` ends below the head too: the wait for its rest is parked.
        assert_eq!(r.lock().requests.len(), 1);
        let (_, mut rx) = r.follow(gen, CHAIN, 20, id1).unwrap();
        let c = page_of(CHAIN, 20, 10, 29);
        assert!(r.deliver(&c));
        assert_eq!(rx.try_recv().unwrap(), c);
        assert!(r.lock().requests.is_empty());
        assert!(r.lock().parked.is_empty());
        // A failed probe drops the follow-ups its pages queued.
        let (gen, _, _rx0) = r.queue(None, Some(want_text(None, None).unwrap()), Wait::Want);
        assert!(r.deliver(&a));
        assert!(r.deliver(&b));
        assert_eq!(r.lock().parked.len(), 2);
        assert_eq!(r.lock().requests.len(), 1);
        r.unpark(gen);
        assert!(r.lock().requests.is_empty());
        assert!(r.lock().parked.is_empty());
    }

    /// More chunks than a probe may hold before it follows them: the
    /// probe fails at its next follow.
    #[tokio::test]
    async fn probe_fails_past_the_parked_cap() {
        let r = Rules::default();
        let head = PARKED_MAX as u64 + 5;
        let (gen, id0, _rx0) = r.queue(None, Some(want_text(None, None).unwrap()), Wait::Want);
        for s in 0..=PARKED_MAX as u64 {
            assert!(r.deliver(&page_of(CHAIN, s, 1, head)));
        }
        assert_eq!(r.lock().parked.len(), PARKED_MAX);
        match r.follow(gen, CHAIN, 1, id0) {
            Err(Probed::Failed(why)) => assert!(why.contains("pages"), "{why}"),
            _ => panic!("the probe goes on past the cap"),
        }
        r.unpark(gen);
        assert!(r.lock().requests.is_empty());
        assert!(r.lock().parked.is_empty());
    }

    /// A probe a newer one replaced can neither take nor drop the newer
    /// one's waits, nor keep or drop a probe answer.
    #[tokio::test]
    async fn probe_generation_guards_a_replaced_probe() {
        let r = Rules::default();
        let want = want_text(None, None).unwrap();
        let a = page_of(CHAIN, 0, 10, 19);
        let (g1, id1, _rx1) = r.queue(None, Some(want.clone()), Wait::Want);
        assert!(r.deliver(&a));
        let (g2, id2, mut rx2) = r.queue(None, Some(want.clone()), Wait::Want);
        assert_ne!(g1, g2);
        // The old probe's follow and arm say it was replaced; the newer
        // probe's request stays as it was.
        assert!(matches!(
            r.follow(g1, CHAIN, 10, id1),
            Err(Probed::Replaced)
        ));
        assert_eq!(r.arm(g1, id2, "x".into()), Err(Probed::Replaced));
        {
            let g = r.lock();
            assert_eq!(g.requests.len(), 1);
            assert_eq!(g.requests[0].id, id2);
            assert_eq!(g.requests[0].text.as_deref(), Some(want.as_str()));
        }
        // The newer probe's parked wait outlives the old probe's unpark.
        assert!(r.deliver(&a));
        assert_eq!(rx2.try_recv().unwrap(), a);
        r.unpark(g1);
        assert_eq!(r.lock().parked.len(), 1);
        assert!(r.follow(g2, CHAIN, 10, id2).is_ok());
        // Only the current probe keeps or drops the probe answer.
        let p = Probe {
            org: "acct_x".into(),
            chain: Some(CHAIN.into()),
            head: Some(19),
            items: Vec::new(),
            at: Instant::now(),
        };
        assert!(!r.keep_probe(g1, p.clone()));
        assert!(r.probe_of(CHAIN).is_none());
        assert!(r.keep_probe(g2, p));
        r.drop_probe(g1);
        assert!(r.probe_of(CHAIN).is_some());
        r.drop_probe(g2);
        assert!(r.probe_of(CHAIN).is_none());
    }

    #[test]
    fn seq_and_head_checks() {
        assert_eq!(peek_seq(br#"{"statement":{"seq":5},"sigs":[]}"#), Some(5));
        assert_eq!(peek_seq(b"junk"), None);
    }
}
