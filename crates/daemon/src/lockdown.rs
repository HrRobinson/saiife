//! Lockdown (spec §6.18, plan 11 decision 8): one persistent flag that
//! denies connector requests (`connectors`) or also every hook call
//! (`all`). `<state>/state/lockdown.json` (0600, written atomically) holds
//! it, so it survives a restart. An unreadable file fails closed: scope
//! `all`, reason `lockdown file unreadable`.

use crate::approvers::Refusal;
use crate::ops::{now_ts, Conn, Ctx};
use saiife_audit::DecisionKind;
use saiife_broker::pipeline::{LockScope, Lockdown};
use saiife_ipc::msg::{err, err_with, ok, ErrorCode, Request};
use saiife_ipc::peer::{comm, PeerCred};
use serde_json::{json, Map, Value};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const FILE_NAME: &str = "lockdown.json";
/// The reason of the fail-closed flag.
pub const UNREADABLE: &str = "lockdown file unreadable";
/// The reason when `<state>/state` is a symlink, not ours or not 0700.
pub const UNSAFE_DIR: &str = "lockdown dir unsafe";
/// The longest reason kept, in characters.
const MAX_REASON_CHARS: usize = 256;
const MAX_FILE_BYTES: u64 = 16 * 1024;

/// `<state_dir>/state/lockdown.json`.
pub fn path_in(state_dir: &Path) -> PathBuf {
    state_dir.join("state").join(FILE_NAME)
}

/// The flag in memory (what every request reads) and on disk.
pub struct Store {
    path: Option<PathBuf>,
    cur: Mutex<Option<Lockdown>>,
    /// One change at a time (file and memory move together).
    change: Mutex<()>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Store {
    /// No file: tests that never restart.
    pub fn memory() -> Store {
        Store {
            path: None,
            cur: Mutex::new(None),
            change: Mutex::new(()),
        }
    }

    /// Reads the file. Missing is off; anything else that is not a valid
    /// flag is `all` (fail closed), and the second value says why, for the
    /// start record.
    pub fn open(path: PathBuf) -> (Store, Option<String>) {
        let closed = |reason: &str, e: io::Error| {
            (
                Some(Lockdown {
                    scope: LockScope::All,
                    reason: reason.into(),
                    by_uid: 0,
                    since: now_ts(),
                }),
                Some(format!("{reason}: {e}")),
            )
        };
        let (cur, why) = match check_parent(&path) {
            Err(e) => closed(UNSAFE_DIR, e),
            Ok(()) => match read(&path) {
                Ok(l) => (l, None),
                Err(e) => closed(UNREADABLE, e),
            },
        };
        (
            Store {
                path: Some(path),
                cur: Mutex::new(cur),
                change: Mutex::new(()),
            },
            why,
        )
    }

    pub fn get(&self) -> Option<Lockdown> {
        lock(&self.cur).clone()
    }

    /// Turns the flag on or off. Turning on takes effect even when the
    /// file cannot be written (then `Err` says so); turning off happens
    /// only once the file is gone.
    pub fn set(&self, next: Option<Lockdown>) -> io::Result<()> {
        self.set_if(next, |_| true)
            .expect("an unconditional change always applies")
    }

    /// [`Store::set`] only if `ok` accepts the flag as it is at the moment
    /// of the change (checked under the change lock, so no other change
    /// slips in between); `None` when it refused and nothing changed.
    pub fn set_if(
        &self,
        next: Option<Lockdown>,
        ok: impl FnOnce(Option<&Lockdown>) -> bool,
    ) -> Option<io::Result<()>> {
        let _one = lock(&self.change);
        if !ok(lock(&self.cur).as_ref()) {
            return None;
        }
        let saved = match (&self.path, &next) {
            (None, _) => Ok(()),
            (Some(p), Some(l)) => write(p, l),
            (Some(p), None) => remove(p),
        };
        if saved.is_ok() || next.is_some() {
            *lock(&self.cur) = next;
        }
        Some(saved)
    }
}

/// The dir holding the flag file: a real directory, ours, not group- or world-writable. A
/// missing dir is fine (the flag is off). Nothing is created or fixed.
pub(crate) fn check_parent(file: &Path) -> io::Result<()> {
    let Some(dir) = file.parent() else {
        return Ok(());
    };
    let md = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !md.file_type().is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.uid() != rustix::process::geteuid().as_raw() {
            return Err(io::Error::other(format!(
                "{} is not owned by this user",
                dir.display()
            )));
        }
        // Not writable by group or others (the rule of `check_state_paths`).
        if md.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::other(format!(
                "{} is writable by group or others",
                dir.display()
            )));
        }
    }
    #[cfg(windows)]
    crate::fsx::check_private_dir(dir)?;
    Ok(())
}

/// What a denied hook, lease or token says.
pub fn message(l: &Lockdown) -> String {
    format!("saiife lockdown is on: {}", l.reason)
}

fn read(path: &Path) -> io::Result<Option<Lockdown>> {
    let f = match crate::vault::open_regular(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut b = Vec::new();
    f.take(MAX_FILE_BYTES + 1).read_to_end(&mut b)?;
    if b.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
    }
    serde_json::from_slice(&b)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("corrupt: {e}")))
}

fn write(file: &Path, l: &Lockdown) -> io::Result<()> {
    let dir = file
        .parent()
        .ok_or_else(|| io::Error::other("the lockdown file has no directory"))?;
    crate::vault::check_dir(dir, true)?;
    let bytes = serde_json::to_vec(l).map_err(io::Error::other)?;
    let tmp = dir.join(format!(".{FILE_NAME}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let staged = (|| {
        let mut f = crate::fsx::new_private_file(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, file)
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    crate::fsx::sync_dir(dir)
}

/// Removes the flag file. `Err` keeps the flag on. Syncing the dir goes through
/// [`crate::fsx::sync_dir`]: on Windows, opening a directory as a file fails with
/// "Access is denied" even for its owner, which kept a removed flag on (CI run
/// 42188746371).
fn remove(file: &Path) -> io::Result<()> {
    match std::fs::remove_file(file) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    match file.parent() {
        Some(d) => crate::fsx::sync_dir(d),
        None => Ok(()),
    }
}

/// The flag as the `status` answer shows it: an object, or `null`.
pub fn status_json(l: Option<&Lockdown>) -> Value {
    match l {
        Some(l) => json!({
            "scope": l.scope.as_str(),
            "reason": l.reason,
            "by_uid": l.by_uid,
            "since": l.since,
        }),
        None => Value::Null,
    }
}

/// A reason as stored: control characters become spaces, at most
/// [`MAX_REASON_CHARS`] characters.
fn clean_reason(s: &str) -> String {
    saiife_audit::mask::mask(s)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_REASON_CHARS)
        .collect()
}

/// The polkit `--detail request` of `lockdown off`.
pub const OFF_DETAIL: &str = "lockdown off";
/// The polkit `--detail request` of narrowing or replacing an active
/// lockdown.
pub const CHANGE_DETAIL: &str = "lockdown change";

/// What an approver who is not an admin may do without re-authentication:
/// turn lockdown on when it is off, or widen it (`connectors` to `all`).
/// Anything else (off, narrowing, replacing an active lockdown, even with
/// the same scope and a new reason) could weaken the kill switch, so it
/// is as strong as turning it off.
pub fn free_change(cur: Option<&Lockdown>, next: Option<LockScope>) -> bool {
    match (cur, next) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(c), Some(n)) => c.scope == LockScope::Connectors && n == LockScope::All,
    }
}

/// May the approver `conn` (not an admin) turn lockdown off? Lockdown has
/// no requester, so the approver is treated as deciding its own request:
/// under `same_user = "deny"` it is refused (`reauth_required`), under
/// `"reauth"` it must pass re-authentication (an unavailable one refuses;
/// `auth` is the CLI's authorization on macOS). Runs off the runtime thread
/// (the prompt can take 120 s).
pub(crate) async fn may_turn_off(
    ctx: &Arc<Ctx>,
    conn: &Conn,
    detail: &'static str,
    auth: Option<[u8; 32]>,
) -> Result<(), Refusal> {
    if ctx.mode == crate::ops::Mode::Personal {
        return match ctx.peer_is_own(&conn.peer) {
            true => Ok(()),
            false => Err(Refusal::NotApprover),
        };
    }
    let Some(cfg) = ctx.policy().system.map(|s| s.approval.clone()) else {
        return Err(Refusal::NotApprover);
    };
    let Some(name) = ctx.peer_name(&conn.peer).await else {
        return Err(Refusal::NotApprover);
    };
    let c = Arc::clone(ctx);
    let peer = conn.peer.clone();
    let start = conn.start_time;
    tokio::task::spawn_blocking(move || {
        // Without the caller's start time re-authentication cannot run
        // (fail closed); `same_user = "deny"` refuses before it matters.
        let no_start = crate::approval_ops::NoStartTime(c.reauth.as_ref());
        let reauth: &dyn crate::reauth::Reauth = match start {
            Some(_) => c.reauth.as_ref(),
            None => &no_start,
        };
        crate::approvers::may_decide(
            &cfg,
            c.directory.as_ref(),
            &name,
            (peer.uid, peer.sid.as_deref()),
            reauth,
            &peer,
            start.unwrap_or(0),
            c.proc.as_ref(),
            &c.reauth_cooldowns,
            detail,
            auth,
        )
    })
    .await
    .unwrap_or_else(|e| Err(Refusal::ReauthError(e.to_string())))
}

/// The rule and message of a refused `lockdown off` (or change of an
/// active lockdown) by an approver.
pub(crate) fn off_refusal(r: &Refusal, what: &str) -> (&'static str, String) {
    match r {
        Refusal::SameUserDenied => (
            "reauth_required",
            format!("{what} needs root, an [admin] group, or an approver who re-authenticates (same_user = \"reauth\")"),
        ),
        other => (other.rule(), other.to_string()),
    }
}

/// Drop every command grant: lockdown is on, and no approval given before
/// it may be used during it or after it is off again. A failure to save the
/// empty set is logged and returned (for [`record_grants_not_saved`]),
/// never a failed lockdown: the grants are gone from memory all the same.
/// File I/O: call it off the runtime thread.
pub(crate) fn drop_grants(ctx: &Ctx) -> Option<String> {
    // Which call used which approval goes with them.
    ctx.hook_calls.clear();
    let e = ctx.grants.clear().err()?;
    let m = format!(
        "lockdown is on and the command grants are dropped, but the empty set could not be saved ({e})"
    );
    eprintln!("saiifed: warning: {m}");
    Some(m)
}

/// The record of a [`drop_grants`] that could not be saved.
async fn record_grants_not_saved(ctx: &Ctx, m: String) {
    let mut rec = ctx.record("grants", "clear");
    rec.decision = DecisionKind::Deny;
    rec.rule = Some("grants_not_saved".into());
    rec.reason = Some(m);
    if let Err(e) = ctx.writer.append(rec).await {
        eprintln!("saiifed: warning: cannot write grants record: {e}");
    }
}

/// Why a remote `lockdown.on` failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RemoteOnError {
    /// The device owner has no uid in the directory: nothing changed.
    OwnerUnknown(String),
    /// The flag is on, but its file could not be written.
    NotSaved(String),
}

impl RemoteOnError {
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            RemoteOnError::OwnerUnknown(_) => "owner_unknown",
            RemoteOnError::NotSaved(_) => "lockdown_not_saved",
        }
    }
}

impl std::fmt::Display for RemoteOnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RemoteOnError::OwnerUnknown(m) | RemoteOnError::NotSaved(m) => f.write_str(m),
        }
    }
}

/// `lockdown.on` from a paired Workspace device (plan 29): scope `all`,
/// `by_uid` the device owner's uid, the reason naming the device. Applied
/// only when it widens lockdown ([`free_change`], checked at the moment of
/// the change); when lockdown is already `all` nothing changes, nothing is
/// notified and the answer is still `Ok`. A change sends the `lockdown`
/// notification, as [`set`] does. The caller records it.
pub(crate) async fn set_remote_on(
    ctx: &Arc<Ctx>,
    device: &saiife_wire::device::Device,
    reason: String,
) -> Result<(), RemoteOnError> {
    let dir = Arc::clone(&ctx.directory);
    let owner = device.owner_user.clone();
    let by_uid = tokio::task::spawn_blocking(move || dir.user(&owner).map(|u| u.uid))
        .await
        .ok()
        .flatten()
        .ok_or_else(|| {
            RemoteOnError::OwnerUnknown(format!(
                "cannot resolve the device owner {:?}",
                device.owner_user
            ))
        })?;
    let from = format!("Workspace device {} ({})", device.label, device.id);
    let reason = clean_reason(&if reason.trim().is_empty() {
        format!("from {from}")
    } else {
        format!("{reason} (from {from})")
    });
    let next = Lockdown {
        scope: LockScope::All,
        reason: reason.clone(),
        by_uid,
        since: now_ts(),
    };
    let c = Arc::clone(ctx);
    let joined = tokio::task::spawn_blocking(move || {
        let r = c
            .lockdown
            .set_if(Some(next), |cur| free_change(cur, Some(LockScope::All)));
        // Lockdown is `all` now, changed or not: no grant survives it.
        (r, drop_grants(&c))
    })
    .await
    .map_err(|e| (drop_grants(ctx), e));
    let (r, not_dropped) = match joined {
        Ok(x) => x,
        Err((not_dropped, e)) => {
            // The flag may or may not be on: the grants were dropped anyway.
            if let Some(m) = not_dropped {
                record_grants_not_saved(ctx, m).await;
            }
            return Err(RemoteOnError::NotSaved(e.to_string()));
        }
    };
    if let Some(m) = not_dropped {
        record_grants_not_saved(ctx, m).await;
    }
    let Some(saved) = r else {
        // Already `all`: nothing changed.
        return Ok(());
    };
    // The flag is on (in memory at least): say so.
    ctx.notify(
        saiife_policy::Event::Lockdown,
        None,
        None,
        None,
        Some(by_uid),
        &format!("lockdown on (all) by {from}: {reason}"),
    );
    saved.map_err(|e| {
        RemoteOnError::NotSaved(format!(
            "lockdown is ON but not saved; it will not survive a restart ({e})"
        ))
    })
}

/// `lockdown.set {on, scope?, reason?}`. Root and `[admin] groups` may do
/// anything. An approver may turn it on when it is off or widen it
/// (`connectors` to `all`); turning it off, narrowing it or replacing an
/// active lockdown needs re-authentication (`same_user = "reauth"`),
/// since weakening the kill switch is as strong as approving. Everyone else
/// gets `forbidden` and a `lockdown` record with decision `deny`.
pub async fn set(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    let peer: &PeerCred = &conn.peer;
    let Some(on) = req.args.get("on").and_then(Value::as_bool) else {
        return err(
            id,
            ErrorCode::BadRequest,
            "lockdown.set takes on: true|false",
        );
    };
    let scope = match req.args.get("scope") {
        None | Some(Value::Null) => LockScope::All,
        Some(Value::String(s)) if s == "all" => LockScope::All,
        Some(Value::String(s)) if s == "connectors" => LockScope::Connectors,
        Some(_) => {
            return err(
                id,
                ErrorCode::BadRequest,
                "scope is \"all\" or \"connectors\"",
            )
        }
    };
    let reason = match req.args.get("reason") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => clean_reason(s),
        Some(_) => return err(id, ErrorCode::BadRequest, "reason is a string"),
    };
    let auth = match crate::approval_ops::auth_arg(&req.args) {
        Ok(a) => a,
        Err(e) => return err(id, ErrorCode::BadRequest, &e),
    };
    let action = if on { "on" } else { "off" };

    let admin = ctx.peer_is_admin(peer).await;
    let allowed = admin || crate::approval_ops::is_approver(ctx, peer).await;
    let mut rec = ctx.record("lockdown", action);
    rec.uid = Some(peer.uid);
    rec.sid = peer.sid.clone();
    rec.user = ctx.peer_name(peer).await;
    rec.extra.insert("action".into(), action.into());
    rec.extra.insert(
        "peer".into(),
        json!({"pid": peer.pid, "comm": comm(peer.pid)}),
    );
    if on {
        rec.extra.insert("scope".into(), scope.as_str().into());
        rec.reason = Some(reason.clone());
    }
    if !allowed {
        rec.decision = DecisionKind::Deny;
        rec.rule = Some("forbidden".into());
        rec.reason = Some("not an admin or an approver".into());
        if let Err(e) = ctx.writer.append(rec).await {
            eprintln!("saiifed: warning: cannot write lockdown record: {e}");
        }
        return err(
            id,
            ErrorCode::Forbidden,
            "lockdown is for root, [admin] groups and [approval] approvers",
        );
    }
    let next = on.then(|| Lockdown {
        scope,
        reason,
        by_uid: peer.uid,
        since: now_ts(),
    });
    let next_scope = on.then_some(scope);
    // An approver's free change is checked against the flag at the moment
    // it is applied; if the flag moved meanwhile (or the change was never
    // free) it needs re-authentication like `off`.
    let mut reauthed = admin;
    let (saved, not_dropped) = loop {
        if !reauthed && !free_change(ctx.lockdown.get().as_ref(), next_scope) {
            let (detail, what) = if on {
                (CHANGE_DETAIL, "narrowing or replacing an active lockdown")
            } else {
                (OFF_DETAIL, "lockdown off")
            };
            if let Err(r) = may_turn_off(ctx, conn, detail, auth).await {
                let (rule, why) = off_refusal(&r, what);
                rec.decision = DecisionKind::Deny;
                rec.rule = Some(rule.into());
                rec.reason = Some(why.clone());
                if let Err(e) = ctx.writer.append(rec).await {
                    eprintln!("saiifed: warning: cannot write lockdown record: {e}");
                }
                let mut m = Map::new();
                m.insert("rule".into(), rule.into());
                return err_with(
                    id,
                    ErrorCode::Forbidden,
                    &format!("refused ({rule}): {why}"),
                    m,
                );
            }
            reauthed = true;
        }
        let c = Arc::clone(ctx);
        let n = next.clone();
        let free = reauthed;
        let r = tokio::task::spawn_blocking(move || {
            let r = c
                .lockdown
                .set_if(n, |cur| free || free_change(cur, next_scope));
            // On (in memory at least, also when only widened): no grant
            // survives it.
            let dropped = match (&r, on) {
                (Some(_), true) => drop_grants(&c),
                _ => None,
            };
            (r, dropped)
        })
        .await
        .unwrap_or_else(|e| {
            // The change may or may not have been made: drop the grants
            // anyway when turning on (fail closed).
            let dropped = on.then(|| drop_grants(ctx)).flatten();
            (Some(Err(io::Error::other(e.to_string()))), dropped)
        });
        if let (Some(r), d) = r {
            break (r, d);
        }
    };
    if let Some(m) = not_dropped {
        record_grants_not_saved(ctx, m).await;
    }
    // The flag is changed (or not) before the record, as for `secret.*`.
    let mut problem = None;
    if let Err(e) = &saved {
        rec.decision = DecisionKind::Deny;
        rec.rule = Some("lockdown_not_saved".into());
        rec.extra.insert("applied".into(), on.into());
        rec.extra.insert("saved".into(), false.into());
        problem = Some(if on {
            format!("lockdown is ON but not saved; it will not survive a restart ({e})")
        } else {
            format!("lockdown is still ON: the flag file could not be removed ({e})")
        });
    }
    let recorded = ctx.writer.append(rec).await;
    if let Some(m) = problem {
        return err(id, ErrorCode::Internal, &m);
    }
    if let Err(e) = recorded {
        return err(
            id,
            ErrorCode::Unrecorded,
            &format!("lockdown {action} is set, but its record could not be written: {e}"),
        );
    }
    let summary = if on {
        format!(
            "lockdown on ({}) by uid {}: {}",
            scope.as_str(),
            peer.uid,
            ctx.lockdown.get().map(|l| l.reason).unwrap_or_default()
        )
    } else {
        format!("lockdown off by uid {}", peer.uid)
    };
    ctx.notify(
        saiife_policy::Event::Lockdown,
        None,
        None,
        None,
        Some(peer.uid),
        &summary,
    );
    let mut m = Map::new();
    m.insert("lockdown".into(), status_json(ctx.lockdown.get().as_ref()));
    ok(id, m)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn flag(scope: LockScope) -> Lockdown {
        Lockdown {
            scope,
            reason: "r".into(),
            by_uid: 7,
            since: "t".into(),
        }
    }

    #[test]
    fn set_survives_reopen_and_off_removes() {
        let d = tmp();
        let p = path_in(d.path());
        let (s, why) = Store::open(p.clone());
        assert!(why.is_none() && s.get().is_none());
        s.set(Some(flag(LockScope::Connectors))).unwrap();
        let (s2, why) = Store::open(p.clone());
        assert!(why.is_none());
        assert_eq!(s2.get(), Some(flag(LockScope::Connectors)));
        s2.set(None).unwrap();
        assert!(!p.exists());
        assert!(Store::open(p).0.get().is_none());
    }

    #[test]
    fn corrupt_file_is_all() {
        let d = tmp();
        let p = path_in(d.path());
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"{not json").unwrap();
        let (s, why) = Store::open(p);
        let l = s.get().unwrap();
        assert_eq!((l.scope, l.reason.as_str()), (LockScope::All, UNREADABLE));
        assert!(why.unwrap().starts_with(UNREADABLE));
    }

    /// Off happens only once the file is gone: a removal the OS refuses keeps
    /// the flag on, in memory and on disk.
    #[test]
    fn failed_removal_keeps_the_flag_on() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp();
        let p = path_in(d.path());
        let (s, _) = Store::open(p.clone());
        s.set(Some(flag(LockScope::All))).unwrap();
        let dir = p.parent().unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let r = s.set(None);
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(r.is_err(), "removing from a read-only dir must fail");
        assert_eq!(s.get(), Some(flag(LockScope::All)));
        assert!(p.exists());
        // Once the dir is writable again, off works.
        s.set(None).unwrap();
        assert!(s.get().is_none() && !p.exists());
    }

    #[test]
    fn parent_dir_modes() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp();
        let p = path_in(d.path());
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        for (mode, ok) in [
            (0o700, true),
            (0o750, true),
            (0o755, true),
            (0o770, false),
            (0o757, false),
        ] {
            std::fs::set_permissions(p.parent().unwrap(), std::fs::Permissions::from_mode(mode))
                .unwrap();
            assert_eq!(check_parent(&p).is_ok(), ok, "{mode:o}");
            let (s, why) = Store::open(p.clone());
            assert_eq!(why.is_none(), ok, "{mode:o}");
            assert_eq!(s.get().is_none(), ok, "{mode:o}");
        }
        // A symlink is refused whatever it points at.
        let link = d.path().join("link");
        std::os::unix::fs::symlink(p.parent().unwrap(), &link).unwrap();
        assert!(check_parent(&link.join(FILE_NAME)).is_err());
    }

    #[test]
    fn free_change_is_on_from_off_or_widening_only() {
        use LockScope::{All, Connectors};
        let (all, con) = (flag(All), flag(Connectors));
        assert!(free_change(None, Some(All)));
        assert!(free_change(None, Some(Connectors)));
        assert!(free_change(Some(&con), Some(All)));
        assert!(!free_change(Some(&all), Some(Connectors)));
        assert!(!free_change(Some(&all), Some(All)));
        assert!(!free_change(Some(&con), Some(Connectors)));
        assert!(!free_change(None, None));
        assert!(!free_change(Some(&con), None));
    }

    #[test]
    fn set_if_checks_the_flag_under_the_change_lock() {
        let s = Store::memory();
        s.set(Some(flag(LockScope::All))).unwrap();
        let narrow = Some(flag(LockScope::Connectors));
        assert!(s
            .set_if(narrow, |cur| free_change(cur, Some(LockScope::Connectors)))
            .is_none());
        assert_eq!(s.get(), Some(flag(LockScope::All)));
    }

    #[test]
    fn reasons_lose_control_characters_and_are_cut() {
        assert_eq!(clean_reason("a\u{1b}[2Jb\nc"), "a [2Jb c");
        assert_eq!(clean_reason(&"x".repeat(1000)).chars().count(), 256);
    }

    /// `lockdown.on` from a Workspace device drops every command grant,
    /// as the control socket's `lockdown.set` does.
    #[tokio::test]
    async fn remote_lockdown_on_drops_grants() {
        let d = tmp();
        let (mut ctx, _join) = crate::ops::test_ctx(d.path(), crate::ops::Mode::Personal, 1000);
        Arc::get_mut(&mut ctx).unwrap().directory =
            Arc::new(saiife_policy::FixedDirectory::from_text(
                "alice:x:1000:1000::/home/alice:/bin/sh\n",
                "alice:x:1000:\n",
            ));
        let key = crate::grants::grant_key(1000, "claude", "/w", "Bash", "x", &[0; 32]);
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        ctx.grants.insert(key, 1, later).unwrap();
        let device = saiife_wire::device::Device {
            id: "dev-1".into(),
            label: "phone".into(),
            owner_user: "alice".into(),
            public_key: String::new(),
            state: saiife_wire::device::DeviceState::Active,
            added_at: 0,
            touch_credentials: Vec::new(),
            read_key: None,
            touch_key: None,
        };
        set_remote_on(&ctx, &device, String::new()).await.unwrap();
        assert_eq!(ctx.lockdown.get().unwrap().scope, LockScope::All);
        assert!(ctx.grants.is_empty());
        // Already `all`: the flag is unchanged, but grants are dropped all
        // the same (none should exist; none may survive a lockdown.on).
        ctx.grants.insert(key, 2, later).unwrap();
        set_remote_on(&ctx, &device, String::new()).await.unwrap();
        assert!(ctx.grants.is_empty());
    }
}
