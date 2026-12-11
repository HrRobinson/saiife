//! The account rules control ops: what `saiife account-rules` asks the
//! daemon over the control socket. Every op is for root and `[admin] groups`
//! (the personal broker's own user), the check `policy.reload` makes; anyone
//! else gets `forbidden`.
//!
//! - `probe`, `drafts`, `draft`, `submit` queue a link message
//!   ([`Rules::ask`](super::Rules::ask)) and answer the hub's reply as JSON,
//!   or `unavailable` ("try again") when none came in time. Nothing is
//!   applied from them. A probe reads the chain through to the hub's head
//!   ([`Rules::probe`](super::Rules::probe)): only that whole answer is kept
//!   for `enable`; a probe that fails or gets no chain keeps none.
//! - `enable {chain, fingerprint}` pins the probed chain: every statement
//!   from the genesis must verify (signatures, thresholds and kinds checked
//!   at each statement's own `issued_at`: the acceptance window is for live
//!   statements), link to its predecessor and hash to `chain` at
//!   seq 0; the config's `[account_rules]` must name the same chain and
//!   head; and the verified head must pass `Head::pin` on the fingerprint
//!   the admin typed (read on a machine that already holds the head, never
//!   from a page the hub serves; the short code is UX only). A missing or
//!   wrong fingerprint is `forbidden`, rule `org_pin_mismatch`: a local
//!   refusal, nothing written, nothing acked. The head's rules are applied
//!   as a statement would be (from no applied rules), the policy
//!   reloads, the first ack is queued.
//! - `status` also answers `fingerprint`: `pin::fingerprint` of this
//!   machine's own verified head (seq `head`), what another machine's admin
//!   types to enable.
//! - `disable` removes the files (not the dir) and reloads the policy. On a
//!   locked host only once the config loads without `[account_rules]`
//!   (root removed it); else `forbidden`, nothing changed, root included.
//! - On a locked host `enable` and `accept.*` are root's (`forbidden` for
//!   other `[admin] groups` members): they pin or loosen what root's
//!   config allows.
//! - `accept.begin`/`accept.commit` take a local touch (class
//!   `rules_loosen`) bound to the version and the sorted item hashes, store
//!   the grant and apply again.

use super::engine::{self, Input, Outcome, Step};
use super::service::{
    apply_write, compile_failed, step_record, Engine, Loader, Probe, Probed, Wait,
};
use super::store::{clear_dir, Accepted, Ack, State, Store};
use crate::ops::{Ctx, Mode, VERSION};
use crate::touch::{unix_now, IssueKey};
use saiife_ipc::msg::{
    err, err_with, ok, ErrorCode, Request, OP_ACCOUNT_RULES_ACCEPT_BEGIN,
    OP_ACCOUNT_RULES_ACCEPT_COMMIT, OP_ACCOUNT_RULES_DISABLE, OP_ACCOUNT_RULES_DRAFT,
    OP_ACCOUNT_RULES_DRAFTS, OP_ACCOUNT_RULES_ENABLE, OP_ACCOUNT_RULES_PROBE,
    OP_ACCOUNT_RULES_STATUS, OP_ACCOUNT_RULES_SUBMIT,
};
use saiife_ipc::peer::PeerCred;
use saiife_org::verify::{verify_genesis, verify_next, verify_recovery, Head};
use saiife_org::{pin, OrgError};
use saiife_org::{Chain, OrgSig, SignedStatement};
use saiife_policy::account::{bundle_sha256, parse_canonical, Bundle, Item};
use saiife_policy::{Loosen, SystemConfig};
use saiife_touch::{
    challenge, short_code, ActionRecord, Assertion, TouchClass, TouchError, TouchRequest,
    LOCAL_RP_ID,
};
use saiife_wire::b64;
use saiife_wire::rules::{
    draft_text, drafts_text, is_chain_id, submit_text, want_text, HubRules, RulesItem,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// `status` says `stale` after this long without a `rules` answer.
pub const STALE_AFTER: u64 = 7 * 86_400;
/// The answer of every op off Unix.
pub const NOT_HERE: &str = "account rules run on Linux and macOS in this version";
/// The touch class of a local accept.
pub const ACCEPT_CLASS: TouchClass = TouchClass::RulesLoosen;

pub async fn handle(ctx: &Arc<Ctx>, peer: &PeerCred, req: Request) -> Value {
    // Off Unix the peer's uid never decides access and the dir checks are
    // minimal: the ops stay off there in this version.
    if cfg!(not(unix)) {
        return err(req.id, ErrorCode::Unavailable, NOT_HERE);
    }
    if !ctx.peer_is_admin(peer).await {
        return err(
            req.id,
            ErrorCode::Forbidden,
            &format!(
                "{} is for root and [admin] groups (the personal broker's own user)",
                req.op
            ),
        );
    }
    if ctx.mode == Mode::Locked && locked_root_only(&req.op) && !peer_is_root(peer) {
        return err(
            req.id,
            ErrorCode::Forbidden,
            &format!(
                "{} changes root's system config on a locked host: run it as root",
                req.op
            ),
        );
    }
    match req.op.as_str() {
        OP_ACCOUNT_RULES_PROBE => probe(ctx, req.id).await,
        OP_ACCOUNT_RULES_ENABLE => enable(ctx, &req).await,
        OP_ACCOUNT_RULES_DISABLE => disable(ctx, req.id).await,
        OP_ACCOUNT_RULES_STATUS => status(ctx, req.id).await,
        OP_ACCOUNT_RULES_ACCEPT_BEGIN => accept_begin(ctx, peer, req.id).await,
        OP_ACCOUNT_RULES_ACCEPT_COMMIT => accept_commit(ctx, peer, &req).await,
        OP_ACCOUNT_RULES_DRAFTS => ask(ctx, req.id, drafts_text(), Wait::Drafts).await,
        OP_ACCOUNT_RULES_DRAFT => match str_arg(&req, "id").map(|i| draft_text(&i)) {
            Some(Ok(t)) => ask(ctx, req.id, t, Wait::Draft).await,
            _ => bad(req.id, "id is a draft id (a lowercase uuid)"),
        },
        OP_ACCOUNT_RULES_SUBMIT => match submit_args(&req) {
            Ok(t) => ask(ctx, req.id, t, Wait::Submit).await,
            Err(m) => bad(req.id, &m),
        },
        other => err(
            req.id,
            ErrorCode::UnknownOp,
            &format!("unknown op {other:?}"),
        ),
    }
}

/// The ops a locked host keeps for root: they pin a chain or loosen the
/// rules in force, which only root's system config may do. Every other op
/// stays with `[admin] groups`.
pub fn locked_root_only(op: &str) -> bool {
    matches!(
        op,
        OP_ACCOUNT_RULES_ENABLE | OP_ACCOUNT_RULES_ACCEPT_BEGIN | OP_ACCOUNT_RULES_ACCEPT_COMMIT
    )
}

/// The peer is root: uid 0 on Unix. A Windows label is never root.
pub fn peer_is_root(peer: &PeerCred) -> bool {
    peer.sid.is_none() && peer.uid == 0
}

/// Whether a locked host's `disable` may drop the layer, given whether the
/// local config names `[account_rules]` (or why it does not load). Only a
/// config that loads without it: then the policy already ignores the
/// account rules dir, and `disable` only clears the files.
pub fn locked_disable_allowed(has_account_rules: Result<bool, String>) -> Result<(), String> {
    const HOW: &str = "on a locked host, remove [account_rules] from the config first \
         (sudo saiife account-rules disable does it)";
    match has_account_rules {
        Ok(false) => Ok(()),
        Ok(true) => Err(format!("the config still names [account_rules]: {HOW}")),
        Err(m) => Err(format!(
            "{m}: on a locked host, fix the config as root so that it loads without \
             [account_rules], then run saiife account-rules disable again"
        )),
    }
}

fn bad(id: u64, m: &str) -> Value {
    err(id, ErrorCode::BadRequest, m)
}

fn str_arg(req: &Request, k: &str) -> Option<String> {
    req.args.get(k).and_then(Value::as_str).map(str::to_string)
}

/// `{statement, bundle, hash, draft}` as a `rules_submit` text.
fn submit_args(req: &Request) -> Result<String, String> {
    let a = &req.args;
    let stmt = a
        .get("statement")
        .and_then(Value::as_str)
        .and_then(|s| b64::dec(s).ok())
        .ok_or("statement is b64u")?;
    let bundle = match a.get("bundle") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(b64::dec(s).map_err(|_| "bundle is b64u or null")?),
        Some(_) => return Err("bundle is b64u or null".into()),
    };
    let hash = str_arg(req, "hash").ok_or("hash is sha256:<64 hex>")?;
    let draft = match a.get("draft") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err("draft is a draft id or null".into()),
    };
    submit_text(&stmt, bundle.as_deref(), &hash, draft.as_deref()).map_err(|e| e.to_string())
}

/// The hub's answer as the op's answer fields (`t` names it).
pub fn hub_json(m: &HubRules) -> Map<String, Value> {
    let v = match m {
        HubRules::Rules {
            org,
            chain,
            head,
            items,
        } => json!({
            "t": "rules", "org": org, "chain": chain, "head": head,
            "statements": items.iter().map(|i| b64::enc(&i.0)).collect::<Vec<_>>(),
            "bundles": items.iter().map(|i| i.1.as_deref().map(b64::enc)).collect::<Vec<_>>(),
            "refused": items.iter().map(|i| i.2.clone()).collect::<Vec<_>>(),
        }),
        HubRules::AckOk { chain, seq } => json!({"t": "rules_ack_ok", "chain": chain, "seq": seq}),
        HubRules::Drafts { chain, drafts } => json!({
            "t": "rules_drafts", "chain": chain,
            "drafts": drafts.iter().map(|d| json!({
                "id": d.id, "base_seq": d.base_seq, "short_code": d.short_code,
                "created_at": d.created_at, "size": d.size,
            })).collect::<Vec<_>>(),
        }),
        HubRules::Draft {
            id,
            base_seq,
            short_code,
            bundle,
        } => json!({
            "t": "rules_draft", "id": id, "base_seq": base_seq,
            "short_code": short_code, "bundle": b64::enc(bundle),
        }),
        HubRules::Submitted {
            chain,
            seq,
            hash,
            refused,
        } => json!({
            "t": "rules_submitted", "chain": chain, "seq": seq, "hash": hash, "refused": refused,
        }),
        HubRules::Refused { op, reason, head } => json!({
            "t": "rules_refused", "op": op, "reason": reason, "head": head,
        }),
    };
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// A newer probe replaced this one.
fn replaced(id: u64) -> Value {
    err(
        id,
        ErrorCode::Unavailable,
        "the hub's rules chain could not be read whole: a newer probe replaced this one; try again",
    )
}

fn no_answer(id: u64) -> Value {
    err(
        id,
        ErrorCode::Unavailable,
        "the hub did not answer in time (the hub link runs with `saiife workspace serve`, \
         as the owner of a paired device); try again",
    )
}

async fn ask(ctx: &Arc<Ctx>, id: u64, text: String, wait: Wait) -> Value {
    match ctx.account_rules.ask(text, wait).await {
        Some(m) => ok(id, hub_json(&m)),
        None => no_answer(id),
    }
}

async fn probe(ctx: &Arc<Ctx>, id: u64) -> Value {
    let Ok(text) = want_text(None, None) else {
        return err(id, ErrorCode::Internal, "cannot build rules_want");
    };
    let (gen, got) = ctx.account_rules.probe(text).await;
    let unread = |code, why: &str| {
        err(
            id,
            code,
            &format!("the hub's rules chain could not be read whole: {why}"),
        )
    };
    let m = match got {
        Probed::Answer(m) => m,
        Probed::NoAnswer => {
            ctx.account_rules.drop_probe(gen);
            return no_answer(id);
        }
        // Fail closed: no part of a chain serves an `enable`. Only time
        // running out is worth a retry soon; a cap or a malformed chain
        // is not.
        Probed::Late(why) => {
            ctx.account_rules.drop_probe(gen);
            return unread(ErrorCode::Unavailable, &format!("{why}; try again"));
        }
        Probed::Failed(why) => {
            ctx.account_rules.drop_probe(gen);
            return unread(ErrorCode::BadRequest, &why);
        }
        // What is kept is the newer probe's.
        Probed::Replaced => return replaced(id),
    };
    if let HubRules::Rules {
        org,
        chain,
        head,
        items,
    } = &m
    {
        let kept = ctx.account_rules.keep_probe(
            gen,
            Probe {
                org: org.clone(),
                chain: chain.clone(),
                head: *head,
                items: items.clone(),
                at: std::time::Instant::now(),
            },
        );
        if !kept {
            return replaced(id);
        }
    } else {
        ctx.account_rules.drop_probe(gen);
    }
    let mut a = hub_json(&m);
    if let HubRules::Rules { items, .. } = &m {
        a.insert("recoveries".into(), json!(recovery_seqs(items)));
    }
    ok(id, a)
}

/// The local config (no account layer) and its `[account_rules]`.
async fn local_cfg(
    loader: &Loader,
) -> Result<(SystemConfig, saiife_policy::AccountRulesCfg), String> {
    let l = loader.clone();
    let local = tokio::task::spawn_blocking(move || l.local())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("the config does not load: {e}"))?;
    let cfg = local
        .account_rules
        .clone()
        .ok_or("[account_rules] is not set in the config")?;
    Ok((local, cfg))
}

fn loosen_name(l: Loosen) -> Value {
    serde_json::to_value(l).unwrap_or(Value::Null)
}

// ------------------------------------------------------------ enable

/// A probed chain, verified from its genesis.
#[derive(Debug)]
pub struct Verified {
    pub chain: Chain,
    /// The head carries a verified app or CLI touch (`signed`).
    pub touch: bool,
    /// The head's rules, or why there are none to apply (an ack reason).
    pub target: Result<Bundle, &'static str>,
    /// The seqs of the recovery statements in the chain (shown before the
    /// admin confirms: the roster was replaced there).
    pub recoveries: Vec<u64>,
}

/// The seqs of the statements in `items` that carry a recovery signature
/// (read only: unparsable statements are skipped; `enable` verifies).
pub fn recovery_seqs(items: &[RulesItem]) -> Vec<u64> {
    items
        .iter()
        .filter_map(|i| engine::parse_strict(&i.0))
        .filter(|s| s.sigs.iter().any(|x| matches!(x, OrgSig::Recovery { .. })))
        .map(|s| s.statement.seq)
        .collect()
}

/// Verifies `items` (a probe's statements from seq 0) as chain `chain`:
/// each parses strictly, has seq = its index, the first hashes to `chain`,
/// each links to its predecessor's hash, and each verifies against the
/// roster before it at its own `issued_at` (`verify_genesis`, `verify_next`,
/// `verify_recovery`): signatures, thresholds and kinds, never freshness. A
/// head that is a recovery still waiting out its delay at `now` is refused.
pub fn verify_probe(items: &[RulesItem], chain: &str, now: u64) -> Result<Verified, String> {
    if items.is_empty() {
        return Err("the hub holds no statement of this chain".into());
    }
    let mut head: Option<Head> = None;
    let mut touch = false;
    let mut recoveries = Vec::new();
    for (i, (bytes, _, _)) in items.iter().enumerate() {
        let s: SignedStatement = engine::parse_strict(bytes)
            .ok_or_else(|| format!("statement {i} is not a signed statement"))?;
        if s.statement.seq != i as u64 {
            return Err(format!(
                "statement {i} has seq {}, not {i}",
                s.statement.seq
            ));
        }
        let at = s.statement.issued_at;
        head = Some(match &head {
            None => {
                if s.statement.hash() != chain {
                    return Err(format!("the first statement is not the genesis of {chain}"));
                }
                let h = verify_genesis(&s, at)
                    .map_err(|e| format!("the genesis does not verify ({e})"))?;
                touch = engine::has_app_cli_touch(&s.statement.state, &s);
                h
            }
            Some(h) => {
                if s.statement.prev != h.hash {
                    return Err(format!(
                        "statement {i} does not link to statement {}",
                        i - 1
                    ));
                }
                let recovery = s.sigs.iter().any(|x| matches!(x, OrgSig::Recovery { .. }));
                let next = if recovery {
                    recoveries.push(i as u64);
                    if i + 1 == items.len() && s.statement.valid_from > now {
                        return Err(format!(
                            "statement {i} is a recovery still waiting out its delay"
                        ));
                    }
                    verify_recovery(h, &s, at)
                } else {
                    verify_next(h, &s, at)
                }
                .map_err(|e| format!("statement {i} does not verify ({e})"))?;
                touch = !recovery && engine::has_app_cli_touch(&h.statement.state, &s);
                next
            }
        });
    }
    let head = head.ok_or("no head")?;
    let (_, bundle, refused) = items.last().ok_or("no head")?;
    let target = match (&refused, head.statement.state.policy_sha256.as_deref()) {
        (Some(_), _) => Err("hub_refused"),
        (None, None) => Ok(Bundle::empty()),
        (None, Some(h)) => {
            // The head's own bundle, else one stored with an earlier
            // statement: hash-checked either way.
            let bytes = std::iter::once(bundle)
                .chain(items.iter().map(|i| &i.1))
                .flatten()
                .find(|b| bundle_sha256(b) == h);
            match bytes {
                None => Err("bundle_hash"),
                Some(b) => parse_canonical(b).map_err(|_| "bundle_invalid"),
            }
        }
    };
    Ok(Verified {
        chain: Chain::new(head),
        touch,
        target,
        recoveries,
    })
}

/// `forbidden` with rule `org_pin_mismatch`: the typed fingerprint is
/// missing or not the head's.
fn pin_refused(id: u64, m: &str) -> Value {
    let mut extra = Map::new();
    extra.insert("rule".into(), OrgError::PinMismatch.rule().into());
    err_with(id, ErrorCode::Forbidden, m, extra)
}

/// The verified `head`, pinned on the typed fingerprint (`Head::pin`):
/// the answer to send when it does not pin.
fn pin_check(id: u64, head: &Head, typed: &str, now: u64) -> Result<(), Value> {
    let seq = head.statement.seq;
    match Head::pin(head.statement.clone(), head.org_id.clone(), typed, now) {
        Ok(h) if h.hash == head.hash => Ok(()),
        Ok(_) => Err(err(id, ErrorCode::Internal, "the pinned head is another")),
        Err(OrgError::PinMismatch) => Err(pin_refused(
            id,
            &format!(
                "enable refused: the fingerprint is not this chain's at seq {seq}: re-read the fingerprint at seq {seq} (saiife account-rules status on a machine that already uses these rules, or the saiife app)"
            ),
        )),
        Err(e) => {
            let mut extra = Map::new();
            extra.insert("rule".into(), e.rule().into());
            Err(err_with(
                id,
                ErrorCode::BadRequest,
                &format!("enable refused: the head at seq {seq} cannot be pinned ({e})"),
                extra,
            ))
        }
    }
}

fn rejected(reason: &'static str) -> Step {
    Step {
        reason: Some(reason),
        ..compile_failed(false)
    }
}

fn ack_of(chain: &str, seq: u64, step: &Step) -> Ack {
    Ack {
        chain: chain.to_string(),
        seq,
        outcome: step.outcome,
        pending_loosen: step.pending_loosen(),
        reason: step.reason.map(str::to_string),
    }
}

async fn enable(ctx: &Arc<Ctx>, req: &Request) -> Value {
    let id = req.id;
    let Some(chain) = str_arg(req, "chain").filter(|c| is_chain_id(c)) else {
        return bad(id, "chain is sha256:<64 lowercase hex>");
    };
    // The typed fingerprint is the trust: without one, nothing else.
    let Some(typed) = str_arg(req, "fingerprint").filter(|f| pin::normalize(f).is_some()) else {
        return pin_refused(
            id,
            "enable needs the chain's fingerprint, typed by the admin (20 letters and digits 2-7)",
        );
    };
    let Some(probe) = ctx.account_rules.probe_of(&chain) else {
        return bad(
            id,
            "no recent probe of this chain: probe first (saiife account-rules enable does)",
        );
    };
    let rules = &ctx.account_rules;
    let mut eg = rules.engine.lock().await;
    if eg.is_some() {
        return bad(id, "account rules are already enabled: disable them first");
    }
    let loader = Loader::of(ctx);
    let (local, cfg) = match local_cfg(&loader).await {
        Ok(x) => x,
        Err(m) => return bad(id, &format!("{m}: write [account_rules] and reload first")),
    };
    if cfg.chain != chain {
        return bad(
            id,
            &format!("[account_rules] chain is {}, not {chain}", cfg.chain),
        );
    }
    let now = unix_now();
    let items = probe.items.clone();
    let c2 = chain.clone();
    let v = match tokio::task::spawn_blocking(move || verify_probe(&items, &c2, now)).await {
        Ok(Ok(v)) => v,
        Ok(Err(m)) => return bad(id, &format!("enable refused: {m}")),
        Err(e) => return err(id, ErrorCode::Internal, &e.to_string()),
    };
    let head = v.chain.head.clone();
    let v_recoveries = v.recoveries.clone();
    // Only a probe through to the hub's head pins (the probe keeps no
    // other; checked again here).
    if let Some(h) = probe.head.filter(|h| *h != head.statement.seq) {
        return bad(
            id,
            &format!(
                "enable refused: the probe holds the chain up to seq {} of {h}: probe again",
                head.statement.seq
            ),
        );
    }
    if cfg.head != head.hash {
        return bad(
            id,
            &format!(
                "[account_rules] head is {}, the hub's head (seq {}) is {}",
                cfg.head, head.statement.seq, head.hash
            ),
        );
    }
    if let Err(answer) = pin_check(id, &head, &typed, now) {
        return answer;
    }
    let seq = head.statement.seq;
    let dir = loader.rules_dir();
    let locked = loader.mode == Mode::Locked;
    // What a crashed enable left: a pinned chain stays until `disable`;
    // the daemon's other files go (the CLI's own files stay).
    let d2 = dir.clone();
    let cleared = tokio::task::spawn_blocking(move || {
        let s = Store::open(d2.clone(), locked)?;
        if s.chain.is_some() {
            return Err("a chain is pinned (chain.json): disable first".to_string());
        }
        let had_current = d2.join(saiife_policy::CURRENT_FILE).exists();
        clear_dir(&d2)?;
        Ok(had_current)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    let had_current = match cleared {
        Ok(h) => h,
        Err(m) => {
            return bad(
                id,
                &format!("enable refused: {m} (disable clears the account rules dir)"),
            )
        }
    };
    let mut store = match Store::open(dir, locked) {
        Ok(s) => s,
        Err(m) => return err(id, ErrorCode::Internal, &m),
    };
    let mut inp = Input {
        chain: v.chain,
        applied: Bundle::empty(),
        applied_seq: 0,
        target: Some((seq, Bundle::empty())),
        loosen: cfg.loosen,
        default_on: loader.default_on(&local),
        local,
        accepted: None,
    };
    let mut step = match v.target {
        Err(reason) => rejected(reason),
        Ok(target) => {
            inp.target = Some((seq, target));
            let l = loader.clone();
            let touch = v.touch;
            let run = tokio::task::spawn_blocking(move || {
                let s = engine::reapply(&mut inp, touch, VERSION, &|b, q| l.compile(b, q));
                (inp, s)
            })
            .await;
            let Ok((back, s)) = run else {
                return err(id, ErrorCode::Internal, "account rules: the apply failed");
            };
            inp = back;
            s
        }
    };
    if matches!(step.outcome, Outcome::Rejected | Outcome::TooOld) {
        // Refused content is never the target: nothing applied.
        inp.target = Some((seq, Bundle::empty()));
    }
    let mut state = State {
        org: Some(probe.org.clone()),
        last_rules_at: Some(ctx.workspace.now()),
        ack: None,
        ack_ok: false,
        accepted: None,
    };
    let ack = ack_of(&chain, seq, &step);
    state.ack = ack.valid().then_some(ack);
    // Everything but `current.json` first, `chain.json` last of them: a
    // crash before `current.json` leaves a pinned chain whose target the
    // applied rules lag, which the next start applies (`prepare`), never
    // account rules in force with no engine.
    let saved = (|| {
        if let Some((tseq, t)) = &inp.target {
            store.save_target(*tseq, t)?;
            store.save_pending(*tseq, &step.pending)?;
        }
        store.save_state(&state)?;
        store.save_chain(&inp.chain)
    })();
    if let Err(e) = saved {
        // Half an enable is no enable: the files go again.
        let _ = clear_dir(store.dir());
        if had_current {
            let _ = crate::start::reload(ctx).await;
        }
        return err(
            id,
            ErrorCode::Internal,
            &format!("cannot save the account rules: {e}"),
        );
    }
    // `current.json` last (kept backed up until the reload confirms it).
    let mut reloaded = false;
    if let Some((wseq, b)) = step.write.clone() {
        match apply_write(ctx, false, &store, &chain, wseq, &b).await {
            Ok(()) => reloaded = true,
            Err(why) => {
                eprintln!(
                    "saiife: warning: account rules: enable: the policy reload failed: {why}"
                );
                step = compile_failed(false);
                let ack = ack_of(&chain, seq, &step);
                state.ack = ack.valid().then_some(ack);
                let undone = (|| {
                    store.save_target(seq, &Bundle::empty())?;
                    store.save_pending(seq, &[])?;
                    store.save_state(&state)
                })();
                if let Err(e) = undone {
                    eprintln!("saiife: warning: account rules: cannot save the account rules: {e}");
                }
            }
        }
    }
    if !reloaded && had_current {
        if let Err(why) = crate::start::reload(ctx).await {
            eprintln!("saiife: warning: account rules: enable: the policy reload failed: {why}");
        }
    }
    let applied_seq = store.applied(&chain).ok().flatten().map(|(s, _)| s);
    rules.set(
        &mut eg,
        Some(Engine {
            store,
            chain: chain.clone(),
            loader,
        }),
    );
    drop(eg);
    let mut r = step_record(ctx, &chain, seq, &step);
    r.extra.insert("action".into(), "enable".into());
    r.extra.insert("recoveries".into(), json!(v_recoveries));
    if let Err(e) = ctx.writer.append(r).await {
        eprintln!("saiife: warning: cannot write the account rules record: {e}");
    }
    let mut m = Map::new();
    m.insert("chain".into(), chain.into());
    m.insert("head".into(), seq.into());
    m.insert("applied_seq".into(), json!(applied_seq));
    m.insert("outcome".into(), step.outcome.as_str().into());
    m.insert("reason".into(), json!(step.reason));
    m.insert("pending_loosen".into(), step.pending_loosen().into());
    m.insert("recoveries".into(), json!(v_recoveries));
    ok(id, m)
}

// ------------------------------------------------------------ disable

async fn disable(ctx: &Arc<Ctx>, id: u64) -> Value {
    let rules = &ctx.account_rules;
    let mut eg = rules.engine.lock().await;
    let loader = Loader::of(ctx);
    if loader.mode == Mode::Locked {
        // Root's config decides: the layer goes only once `[account_rules]`
        // is gone from it. Checked before anything changes.
        let l = loader.clone();
        let has = tokio::task::spawn_blocking(move || l.local())
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r)
            .map(|c| c.account_rules.is_some())
            .map_err(|e| format!("the config does not load: {e}"));
        if let Err(m) = locked_disable_allowed(has) {
            return err(id, ErrorCode::Forbidden, &m);
        }
    }
    let chain = eg.as_ref().map(|e| e.chain.clone());
    rules.set(&mut eg, None);
    let dir = loader.rules_dir();
    let removed = tokio::task::spawn_blocking(move || clear_dir(&dir))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    let removed = match removed {
        Ok(n) => n,
        Err(m) => {
            // Nothing recorded: the files are still there, so the engine
            // comes back from them (wants and tightenings go on).
            if let Err(why) = rules.open_locked(ctx, &mut eg).await {
                eprintln!("saiife: warning: account rules: {why}");
            }
            return err(
                id,
                ErrorCode::Internal,
                &format!("cannot remove the account rules files: {m}"),
            );
        }
    };
    let reload = crate::start::reload(ctx).await;
    drop(eg);
    let mut r = ctx.record("account_rules", "account rules disabled");
    r.extra.insert("action".into(), "disable".into());
    if let Some(c) = &chain {
        r.extra.insert("rules_chain".into(), c.clone().into());
    }
    if let Err(e) = ctx.writer.append(r).await {
        eprintln!("saiife: warning: cannot write the account rules record: {e}");
    }
    let mut m = Map::new();
    m.insert("removed".into(), removed.into());
    match reload {
        Ok(()) => {
            m.insert("reload".into(), "loaded".into());
        }
        Err(why) => {
            m.insert("reload".into(), "rejected".into());
            m.insert("reason".into(), why.into());
        }
    }
    ok(id, m)
}

// ------------------------------------------------------------ status

async fn status(ctx: &Arc<Ctx>, id: u64) -> Value {
    let eg = ctx.account_rules.engine.lock().await;
    let loader = Loader::of(ctx);
    let cfg = local_cfg(&loader).await.ok().map(|(_, c)| c);
    let mut m = Map::new();
    m.insert("enabled".into(), eg.is_some().into());
    m.insert(
        "chain".into(),
        json!(eg
            .as_ref()
            .map(|e| e.chain.clone())
            .or_else(|| cfg.as_ref().map(|c| c.chain.clone()))),
    );
    m.insert(
        "loosen".into(),
        cfg.map_or(Value::Null, |c| loosen_name(c.loosen)),
    );
    let (mut head, mut applied, mut outcome, mut reason) = (None, None, None, None);
    let (mut pending, mut last, mut fingerprint) = (Vec::new(), None, None);
    if let Some(e) = eg.as_ref() {
        let st = &e.store.state;
        head = Some(e.head_seq());
        fingerprint = e
            .store
            .chain
            .as_ref()
            .and_then(|c| pin::fingerprint(&c.head.org_id, &c.head.statement).ok());
        applied = e.store.applied(&e.chain).ok().flatten().map(|(s, _)| s);
        if let Some(a) = &st.ack {
            outcome = Some(a.outcome.as_str());
            reason = a.reason.clone();
        }
        let tseq = e.store.target.as_ref().map(|t| t.0);
        if let Some((pseq, items)) = &e.store.pending {
            if Some(*pseq) == tseq {
                pending = items
                    .iter()
                    .map(|i| json!({"kind": i.kind.name(), "key": i.key}))
                    .collect();
            }
        }
        last = st.last_rules_at;
    }
    let now = ctx.workspace.now();
    let stale = eg.is_some() && last.is_none_or(|t| now.saturating_sub(t) > STALE_AFTER);
    m.insert("head".into(), json!(head));
    m.insert("applied_seq".into(), json!(applied));
    m.insert("outcome".into(), json!(outcome));
    m.insert("reason".into(), json!(reason));
    m.insert("pending".into(), Value::Array(pending));
    m.insert("last_rules_at".into(), json!(last));
    m.insert("stale".into(), stale.into());
    m.insert("fingerprint".into(), json!(fingerprint));
    ok(id, m)
}

// ------------------------------------------------------------ accept

/// What an accept is bound to: the target seq and the sorted hashes of its
/// loosening items not applied, computed as the engine does.
struct Pending {
    inp: Input,
    seq: u64,
    hashes: Vec<String>,
}

impl Pending {
    fn fields(&self) -> BTreeMap<String, String> {
        let mut f = BTreeMap::new();
        f.insert("seq".into(), self.seq.to_string());
        f.insert("items".into(), self.hashes.join(","));
        f
    }

    fn summary(&self) -> String {
        format!(
            "accept {} loosening items of version {}",
            self.hashes.len(),
            self.seq
        )
    }
}

async fn pending_of(e: &Engine) -> Result<Pending, String> {
    let (local, cfg) = local_cfg(&e.loader).await?;
    if cfg.chain != e.chain {
        return Err("the configured chain changed: reload first".into());
    }
    if cfg.loosen == Loosen::Never {
        return Err("[account_rules] loosen = \"never\": loosening items stay pending".into());
    }
    let inp = e.input(local, cfg.loosen)?;
    let seq = inp.target.as_ref().map_or(inp.applied_seq, |(s, _)| *s);
    let items: Vec<Item> = engine::current(&inp, false).pending;
    if items.is_empty() {
        return Err("no loosening items are pending".into());
    }
    let mut hashes: Vec<String> = items.iter().map(Item::hash).collect();
    hashes.sort();
    Ok(Pending { inp, seq, hashes })
}

async fn accept_begin(ctx: &Arc<Ctx>, peer: &PeerCred, id: u64) -> Value {
    let eg = ctx.account_rules.engine.lock().await;
    let Some(e) = eg.as_ref() else {
        return bad(id, "account rules are not enabled");
    };
    let p = match pending_of(e).await {
        Ok(p) => p,
        Err(m) => return bad(id, &m),
    };
    drop(eg);
    let uid = peer.uid;
    let c = Arc::clone(ctx);
    let creds = tokio::task::spawn_blocking(move || c.touch.credentials_of(uid))
        .await
        .unwrap_or_default();
    if creds.is_empty() {
        return err(
            id,
            ErrorCode::Forbidden,
            "accepting loosening items needs a touch of your enrolled key (saiife touch enrol)",
        );
    }
    let (f, s, seq) = (p.fields(), p.summary(), p.seq);
    let c = Arc::clone(ctx);
    let issued = tokio::task::spawn_blocking(move || {
        let t = &c.touch;
        let i = t.issue(
            IssueKey::RulesLoosen(seq, uid),
            uid,
            ACCEPT_CLASS,
            s.clone(),
            f.clone(),
            unix_now(),
        )?;
        Ok::<_, String>(ActionRecord {
            instance_id: t.instance_id(),
            request_id: 0,
            class: ACCEPT_CLASS,
            summary: s,
            fields: f,
            nonce: i.nonce,
            expires_at: i.expires_at,
        })
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    let rec = match issued {
        Ok(r) => r,
        Err(e) => return err(id, ErrorCode::Busy, &e),
    };
    let ch = challenge(&rec);
    let tr = TouchRequest {
        rp_id: LOCAL_RP_ID.into(),
        challenge: ch,
        allow: creds.into_iter().map(|c| c.id).collect(),
        uv: ACCEPT_CLASS.needs_uv(),
        summary: rec.summary.clone(),
        short_code: short_code(&ch),
    };
    let mut m = Map::new();
    m.insert("touch".into(), json!(tr));
    m.insert("expires_at".into(), rec.expires_at.into());
    m.insert("class".into(), ACCEPT_CLASS.name().into());
    m.insert("seq".into(), seq.into());
    m.insert("count".into(), p.hashes.len().into());
    ok(id, m)
}

async fn accept_commit(ctx: &Arc<Ctx>, peer: &PeerCred, req: &Request) -> Value {
    let id = req.id;
    let asr: Assertion = match req
        .args
        .get("assertion")
        .map(|v| serde_json::from_value(v.clone()))
    {
        Some(Ok(a)) => a,
        _ => return bad(id, "assertion is a touch assertion (begin first)"),
    };
    let rules = &ctx.account_rules;
    let mut eg = rules.engine.lock().await;
    let Some(e) = eg.as_mut() else {
        return bad(id, "account rules are not enabled");
    };
    let p = match pending_of(e).await {
        Ok(p) => p,
        Err(m) => return bad(id, &m),
    };
    let uid = peer.uid;
    let want = p.fields();
    let seq = p.seq;
    let c = Arc::clone(ctx);
    let done = tokio::task::spawn_blocking(move || {
        let t = &c.touch;
        let instance = t.instance_id();
        let (_, rec) = t.consume(
            &IssueKey::RulesLoosen(seq, uid),
            uid,
            |i| ActionRecord {
                instance_id: instance,
                request_id: 0,
                class: i.class,
                summary: i.summary.clone(),
                fields: i.fields.clone(),
                nonce: i.nonce,
                expires_at: i.expires_at,
            },
            &asr,
            LOCAL_RP_ID,
            unix_now(),
        )?;
        // The touch accepted exactly the items pending now.
        if rec.fields != want || rec.class != ACCEPT_CLASS {
            return Err(TouchError::Mismatch);
        }
        Ok(())
    })
    .await
    .unwrap_or(Err(TouchError::Unavailable));
    if let Err(te) = done {
        let mut x = Map::new();
        x.insert("rule".into(), te.rule().into());
        return err_with(id, ErrorCode::Forbidden, &te.to_string(), x);
    }
    let Pending {
        mut inp, hashes, ..
    } = p;
    inp.accepted = Some((seq, hashes.clone()));
    let l = e.loader.clone();
    let run = tokio::task::spawn_blocking(move || {
        let s = engine::reapply(&mut inp, false, VERSION, &|b, q| l.compile(b, q));
        (inp, s)
    })
    .await;
    let Ok((inp, step)) = run else {
        return err(id, ErrorCode::Internal, "account rules: the apply failed");
    };
    if let Some((wseq, b)) = step.write.clone() {
        if let Err(why) = apply_write(ctx, false, &e.store, &e.chain, wseq, &b).await {
            return err(
                id,
                ErrorCode::Unavailable,
                &format!(
                    "the policy did not load with the accepted rules (nothing changed): {why}"
                ),
            );
        }
    } else if step.outcome == Outcome::Rejected {
        return err(
            id,
            ErrorCode::Unavailable,
            &format!(
                "the accepted rules do not apply (nothing changed): {}",
                step.reason.unwrap_or("internal")
            ),
        );
    }
    let head = e.head_seq();
    let ack = ack_of(&e.chain, head, &step);
    let mut state = e.store.state.clone();
    state.accepted = Some(Accepted { seq, hashes });
    if ack.valid() {
        state.ack = Some(ack.clone());
        state.ack_ok = false;
    }
    let saved = (|| {
        if let Some((tseq, t)) = &inp.target {
            e.store.save_target(*tseq, t)?;
            e.store.save_pending(*tseq, &step.pending)?;
        }
        e.store.save_state(&state)
    })();
    if let Err(x) = saved {
        eprintln!("saiife: warning: account rules: cannot save the account rules: {x}");
    }
    if ack.valid() {
        rules.queue_ack(ack);
    }
    let chain = e.chain.clone();
    drop(eg);
    let mut r = step_record(ctx, &chain, seq, &step);
    r.extra.insert("action".into(), "accept".into());
    if let Err(e) = ctx.writer.append(r).await {
        eprintln!("saiife: warning: cannot write the account rules record: {e}");
    }
    let mut m = Map::new();
    m.insert("seq".into(), seq.into());
    m.insert("outcome".into(), step.outcome.as_str().into());
    m.insert("pending_loosen".into(), step.pending_loosen().into());
    ok(id, m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(uid: u32, sid: Option<&str>) -> PeerCred {
        PeerCred {
            uid,
            gid: uid,
            pid: 1,
            sid: sid.map(str::to_string),
            group_sids: Vec::new(),
        }
    }

    #[test]
    fn locked_root_only_ops() {
        for op in [
            OP_ACCOUNT_RULES_ENABLE,
            OP_ACCOUNT_RULES_ACCEPT_BEGIN,
            OP_ACCOUNT_RULES_ACCEPT_COMMIT,
        ] {
            assert!(locked_root_only(op), "{op}");
        }
        for op in [
            OP_ACCOUNT_RULES_PROBE,
            OP_ACCOUNT_RULES_STATUS,
            OP_ACCOUNT_RULES_DRAFTS,
            OP_ACCOUNT_RULES_DRAFT,
            OP_ACCOUNT_RULES_SUBMIT,
            OP_ACCOUNT_RULES_DISABLE,
            "account_rules.other",
        ] {
            assert!(!locked_root_only(op), "{op}");
        }
        assert!(peer_is_root(&cred(0, None)));
        assert!(!peer_is_root(&cred(1000, None)));
        // A Windows label of 0 is not root.
        assert!(!peer_is_root(&cred(0, Some("S-1-5-18"))));
        assert!(!peer_is_root(&cred(1000, Some("S-1-5-21-1"))));
    }

    #[test]
    fn locked_disable_needs_the_config_without_account_rules() {
        assert_eq!(locked_disable_allowed(Ok(false)), Ok(()));
        let m = locked_disable_allowed(Ok(true)).unwrap_err();
        assert!(m.contains("[account_rules]") && m.contains("remove"), "{m}");
        let m = locked_disable_allowed(Err("the config does not load: bad".into())).unwrap_err();
        assert!(m.contains("does not load"), "{m}");
        // The way out: a config that loads without the section (the
        // disable command itself cannot get there from a broken config).
        assert!(
            m.contains("[account_rules]") && m.contains("loads without"),
            "{m}"
        );
        assert!(!m.contains("disable does it"), "{m}");
    }
}
