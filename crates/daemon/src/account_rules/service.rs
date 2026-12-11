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
//!   waiting CLI requests ([`Rules::request`]). The link sends each id once
//!   per connection.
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
    Drafts,
    Draft,
    Submit,
}

impl Wait {
    fn op(self) -> &'static str {
        match self {
            Wait::Want => "want",
            Wait::Drafts => "drafts",
            Wait::Draft => "draft",
            Wait::Submit => "submit",
        }
    }

    fn answered_by(self, m: &HubRules) -> bool {
        match (self, m) {
            (_, HubRules::Refused { op, .. }) => op == self.op(),
            // A probe asks from the genesis: the answer has no chain or
            // starts at seq 0 (not the answer to a held chain's want, nor
            // the second chunk of a long page).
            (Wait::Want, HubRules::Rules { chain, items, .. }) => {
                chain.is_none() || items.first().and_then(|i| peek_seq(&i.0)) == Some(0)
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
    text: String,
    wait: Wait,
    tx: oneshot::Sender<HubRules>,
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
        Ok(()) if fault => Err("test fault: the reload counts as failed".to_string()),
        r => r,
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
                Ok(()) if fault => Err("test fault: the reload counts as failed".to_string()),
                r => r,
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

    /// Queues `text` and waits for its answer: `None` when the hub did not
    /// answer in time (the request is dropped from the outbox).
    pub async fn ask(&self, text: String, wait: Wait) -> Option<HubRules> {
        let rx = self.request(text, wait);
        let d = Duration::from_millis(self.wait_ms.load(Ordering::SeqCst));
        let got = tokio::time::timeout(d, rx).await.ok().and_then(Result::ok);
        if got.is_none() {
            self.lock().requests.retain(|r| !r.tx.is_closed());
        }
        got
    }

    /// Keeps a probe's `rules` answer for `enable`.
    pub(super) fn keep_probe(&self, p: Probe) {
        *self.probe.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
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
        let (tx, rx) = oneshot::channel();
        let id = self.next_id();
        let mut g = self.lock();
        g.requests.retain(|r| r.wait != wait);
        g.requests.push(Request { id, text, wait, tx });
        rx
    }

    /// Hands `m` to the request waiting for it; `true` when one was.
    fn deliver(&self, m: &HubRules) -> bool {
        let mut g = self.lock();
        let Some(i) = g
            .requests
            .iter()
            .position(|r| r.wait.answered_by(m) && !r.tx.is_closed())
        else {
            return false;
        };
        let r = g.requests.remove(i);
        r.tx.send(m.clone()).is_ok()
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
                v.push(json!({"id": r.id, "msg": r.text}));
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

    #[test]
    fn seq_and_head_checks() {
        assert_eq!(peek_seq(br#"{"statement":{"seq":5},"sigs":[]}"#), Some(5));
        assert_eq!(peek_seq(b"junk"), None);
    }
}
