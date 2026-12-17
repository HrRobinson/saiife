//! Who gets Claude Code's blocking entry (`saiife_agents::claude_blocking`),
//! and every place that adds or removes it: `init`, `setup`, a pairing, a
//! revoke, `touch rm` and `saiife workspace block-on-failure`.
//!
//! It is for a personal machine with a paired phone that can approve
//! commands. Nothing is written or printed for anyone else. A machine where
//! the phone or the version of Claude Code cannot be told now keeps what it
//! has.

use std::cell::OnceCell;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use saiife_agents::claude_blocking::{self as entry, EntryState, Skip, Version, LOCAL_REL};
use saiife_agents::integrity::{self, BlockingRecord, Integrity};
use saiife_agents::{claude_wait, detect, Agent, Change};
use serde_json::{Map, Value};

use crate::broker::{self, Target};
use crate::text::sanitize;

/// How long the broker may take to say whether a phone is paired.
const PHONE_LIMIT: Duration = Duration::from_secs(2);

/// The file that remembers `block-on-failure off`, in saiife's data folder.
const OFF_FILE: &str = "claude-block-on-failure-off";

/// Whether this user has a paired phone that can approve commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phone {
    Yes,
    No,
    Unknown,
}

/// What the personal broker says now. A broker that does not answer, or an
/// older one that does not say, is `Unknown`.
pub(crate) fn phone_state() -> Phone {
    devices().map_or(Phone::Unknown, |a| phone_of(&a))
}

/// The broker's `workspace.devices` answer.
fn devices() -> Option<Map<String, Value>> {
    let t = broker::resolve_here(None).ok().filter(|t| !t.is_locked())?;
    let end = Instant::now() + crate::deadline_scale::scaled(PHONE_LIMIT);
    broker::connect(&t, end)
        .ok()?
        .call(saiife_ipc::msg::OP_WORKSPACE_DEVICES, Map::new(), end)
        .ok()
}

fn phone_of(answer: &Map<String, Value>) -> Phone {
    match answer.get("can_approve_commands").and_then(Value::as_bool) {
        Some(true) => Phone::Yes,
        Some(false) => Phone::No,
        None => Phone::Unknown,
    }
}

/// The Claude Code that `PATH` finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaudeVersion {
    Known(Version),
    NotFound,
    Unknown,
}

pub(crate) fn claude_on_path() -> ClaudeVersion {
    let Some(p) = detect::which("claude") else {
        return ClaudeVersion::NotFound;
    };
    crate::status_cmd::version_line(&p)
        .and_then(|l| entry::parse_version_output(&l))
        .map_or(ClaudeVersion::Unknown, ClaudeVersion::Known)
}

/// Whether the `saiife` that `PATH` finds is this program: the entry runs
/// whatever is there, and every guarded call is blocked when nothing is.
pub(crate) fn saiife_on_path() -> bool {
    let real = |p: PathBuf| std::fs::canonicalize(p).ok();
    let me = std::env::current_exe().ok().and_then(real);
    me.is_some() && detect::which("saiife").and_then(real) == me
}

/// Everything [`decide`] looks at.
#[derive(Debug, Clone)]
pub(crate) struct Facts {
    /// Not a locked host.
    pub personal: bool,
    /// Linux (not WSL) or macOS.
    pub platform: bool,
    /// This project has saiife's shared Claude Code hook, and the record of it.
    pub base_hook: bool,
    /// An organisation manages Claude Code here.
    pub managed: bool,
    /// [`saiife_on_path`].
    pub on_path: bool,
    /// `block-on-failure off`.
    pub switched_off: bool,
    pub phone: Phone,
    pub claude: ClaudeVersion,
    pub place: Result<(), Skip>,
}

/// What to do about the entry, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Want {
    Add,
    /// It does not belong here any more: take it out.
    Remove(String),
    /// Do not add one; one that is there stays.
    No(String),
}

/// The guarded agent may try to have the entry taken out, so only what it
/// cannot write does that: a locked system, and the broker's word that no
/// phone can approve commands. Everything else only stops an entry from being
/// added. `block-on-failure off` and `init --off` are the user's own ways out.
pub(crate) fn decide(f: &Facts) -> Want {
    let no = |why: &str| Want::No(why.to_string());
    if !f.personal {
        return Want::Remove("this machine is in locked mode, which has its own hook.".into());
    }
    if f.phone == Phone::No {
        return Want::Remove("no paired phone can approve commands.".into());
    }
    if !f.platform {
        return no("Claude Code's blocking entry is for Linux and macOS.");
    }
    if f.switched_off {
        return no("block-on-failure is off.");
    }
    if !f.base_hook {
        return no("saiife's Claude Code hook is not set up in this project.");
    }
    if f.managed {
        return no("an organisation manages Claude Code on this machine.");
    }
    if !f.on_path {
        return no(
            "the saiife on your PATH is missing or is another one, so every tool call would be \
             blocked.",
        );
    }
    if let ClaudeVersion::Known(v) = f.claude {
        if v < entry::MIN_VERSION {
            return Want::No(format!(
                "Claude Code {v} does not support blocking when a hook fails (needs {}).",
                entry::MIN_VERSION
            ));
        }
    }
    if let Err(skip) = &f.place {
        return Want::No(skip.text());
    }
    if f.phone == Phone::Unknown {
        return no("cannot check the paired phone now.");
    }
    match f.claude {
        ClaudeVersion::Known(_) => Want::Add,
        ClaudeVersion::NotFound => no("claude is not on your PATH."),
        ClaudeVersion::Unknown => no("cannot read the version of Claude Code."),
    }
}

/// What is the same for every project; the slow questions are asked once, and
/// only when something depends on them.
pub(crate) struct Host {
    personal: bool,
    /// Whether the broker can be named at all.
    reachable: bool,
    platform: bool,
    managed: bool,
    on_path: bool,
    switched_off: bool,
    phone: OnceCell<Phone>,
    claude: OnceCell<ClaudeVersion>,
}

impl Host {
    /// This machine. Whether it is locked is read from its own system files,
    /// never from a tree the caller names.
    pub(crate) fn here() -> Host {
        let platform = claude_wait::blocking_platform();
        let target = broker::resolve_here(None);
        let config = crate::audit_locked::locked_audit_dir(&broker::system_config());
        let locked = matches!(config, Ok(Some(_))) || crate::init_cmd::is_locked(None);
        Host {
            personal: !locked,
            reachable: target.is_ok(),
            platform,
            managed: claude_wait::managed_machine(crate::check::own_name().as_deref()),
            on_path: saiife_on_path(),
            switched_off: switched_off(),
            phone: OnceCell::new(),
            claude: OnceCell::new(),
        }
    }

    pub(crate) fn phone(&self) -> Phone {
        *self.phone.get_or_init(|| match self.reachable {
            true => phone_state(),
            false => Phone::Unknown,
        })
    }

    pub(crate) fn claude(&self) -> ClaudeVersion {
        *self.claude.get_or_init(claude_on_path)
    }

    /// The facts about `project`. What cannot change the outcome is not
    /// asked: `there` says whether the project may hold an entry now.
    pub(crate) fn facts(&self, project: &Path, rec: Option<&Integrity>, there: bool) -> Facts {
        let recorded = rec
            .and_then(|r| r.hooks.get(Agent::Claude.name()))
            .is_some_and(|h| h.error.is_none());
        let base_hook = recorded
            && Agent::Claude
                .entries(project)
                .is_ok_and(|found| !found.is_empty());
        let mut f = Facts {
            personal: self.personal,
            platform: self.platform,
            base_hook,
            managed: self.managed,
            on_path: self.on_path,
            switched_off: self.switched_off,
            phone: Phone::Unknown,
            claude: ClaudeVersion::Unknown,
            place: Ok(()),
        };
        let possible = f.platform && f.base_hook && !f.switched_off;
        if !f.personal || !(possible || there) {
            return f;
        }
        f.phone = self.phone();
        if f.phone == Phone::Yes || (there && f.phone == Phone::Unknown) {
            f.claude = self.claude();
            let home = saiife_win::profile::home_dir();
            f.place = entry::place(project, home.as_deref()).map(|_| ());
        }
        f
    }
}

/// What [`sync`] did with one project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Synced {
    /// Nothing to do and nothing to say.
    Quiet,
    Added,
    Repaired,
    Removed(String),
    /// The entry stays, for now, with the reason.
    Kept(String),
    /// A phone is paired, but this project does not get the entry.
    NotAdded(String),
    Failed(String),
}

impl Synced {
    /// The line for the user, if any.
    pub(crate) fn line(&self) -> Option<String> {
        let (file, what) = match self {
            Synced::Quiet => return None,
            Synced::Added => (
                true,
                "(added: Claude Code blocks tool calls when saiife cannot start, crashes or \
                 times out. Undo: saiife workspace block-on-failure off)"
                    .to_string(),
            ),
            Synced::Repaired => (true, "(blocking entry repaired)".to_string()),
            Synced::Removed(why) => (true, format!("(blocking entry removed: {why})")),
            Synced::Kept(why) => (
                true,
                format!(
                    "(blocking entry kept: {why} To remove it: saiife workspace block-on-failure \
                     off)"
                ),
            ),
            Synced::NotAdded(why) => (false, format!("no blocking entry: {why}")),
            Synced::Failed(why) => (false, format!("FAILED: {why}")),
        };
        let file = if file {
            format!("{LOCAL_REL} ")
        } else {
            String::new()
        };
        Some(sanitize(&format!("  {:<7} {file}{what}", "claude")))
    }

    pub(crate) fn failed(&self) -> bool {
        matches!(self, Synced::Failed(_))
    }

    /// Whether a file was changed.
    pub(crate) fn changed(&self) -> bool {
        matches!(self, Synced::Added | Synced::Repaired | Synced::Removed(_))
    }
}

/// Adds, repairs or removes the entry of `project`.
pub(crate) fn sync(project: &Path, host: &Host) -> Synced {
    let path = match integrity::record_path(project) {
        Ok(Some(p)) => p,
        _ => return Synced::Quiet,
    };
    // An unreadable record is `init`'s to report; without one there is no
    // shared hook on record, so nothing is added.
    let rec = Integrity::load(&path).ok().flatten();
    let there = may_hold(project, rec.as_ref());
    let facts = host.facts(project, rec.as_ref(), there);
    let paired = facts.phone == Phone::Yes;
    match decide(&facts) {
        Want::Add => match add(project, &path, rec) {
            Ok(s) => s,
            Err(e) => Synced::Failed(e),
        },
        Want::Remove(why) if there => remove(project, &path, rec, why),
        Want::No(why) if there => Synced::Kept(why),
        Want::Remove(why) | Want::No(why) if paired => Synced::NotAdded(why),
        Want::Remove(_) | Want::No(_) => Synced::Quiet,
    }
}

/// Takes the entry out of the files and then off the record.
fn remove(project: &Path, path: &Path, rec: Option<Integrity>, why: String) -> Synced {
    match take_out(project, rec.as_ref()).and_then(|_| forget(path, rec)) {
        Ok(()) => Synced::Removed(why),
        Err(e) => Synced::Failed(e),
    }
}

/// The user's own command: out, whatever else is true.
fn switch_off(project: &Path) -> Synced {
    let Ok(Some(path)) = integrity::record_path(project) else {
        return Synced::Quiet;
    };
    let rec = Integrity::load(&path).ok().flatten();
    if !may_hold(project, rec.as_ref()) {
        // Perhaps taken out by hand before: no longer expected there.
        return forget(&path, rec).map_or_else(Synced::Failed, |()| Synced::Quiet);
    }
    remove(project, &path, rec, "block-on-failure is off.".into())
}

/// The folders whose personal file can hold the project's entry: the project
/// itself and the one on record. Never through `place`: an entry must come
/// out also where none would be written any more.
fn folders(project: &Path, rec: Option<&Integrity>) -> Vec<PathBuf> {
    let mut dirs = vec![project.to_path_buf()];
    if let Some(b) = rec.and_then(|r| r.claude_blocking.as_ref()) {
        let dir = PathBuf::from(&b.dir);
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Whether `project` may hold an entry.
pub(crate) fn may_hold(project: &Path, rec: Option<&Integrity>) -> bool {
    folders(project, rec).iter().any(|d| entry::maybe_there(d))
}

/// Order: git ignores the file, the place is (still) right, the entry, the
/// record.
fn add(project: &Path, path: &Path, rec: Option<Integrity>) -> Result<Synced, String> {
    let home = saiife_win::profile::home_dir();
    let place = || entry::place(project, home.as_deref());
    let dir = match place()
        .and_then(|d| entry::make_ignored(&d))
        .and_then(|()| place())
    {
        Ok(d) => d,
        Err(skip) => return Ok(Synced::NotAdded(skip.text())),
    };
    let before = entry::state(&dir).map_err(|e| by_hand(&dir, &e.to_string()))?;
    let change = entry::install(&dir).map_err(|e| by_hand(&dir, &e.to_string()))?;
    let Some(mut rec) = rec else {
        return Err("this project has no saiife record; run saiife init".into());
    };
    let was_ours = rec.claude_blocking.as_ref().is_some_and(|b| b.created_file);
    let now = Some(BlockingRecord {
        dir: dir.display().to_string(),
        created_file: was_ours || matches!(change, Change::Created { .. }),
    });
    if rec.claude_blocking != now {
        rec.claude_blocking = now;
        rec.save(path).map_err(|e| e.to_string())?;
    }
    Ok(match (change, before) {
        (Change::Unchanged, _) => Synced::Quiet,
        (_, EntryState::Changed) => Synced::Repaired,
        _ => Synced::Added,
    })
}

/// Takes the entry out of every folder that can hold it; whether there was
/// one.
pub(crate) fn take_out(project: &Path, rec: Option<&Integrity>) -> Result<bool, String> {
    let mut gone = false;
    for dir in folders(project, rec) {
        if !entry::maybe_there(&dir) {
            continue;
        }
        let ours = rec
            .and_then(|r| r.claude_blocking.as_ref())
            .is_some_and(|b| b.created_file && Path::new(&b.dir) == dir);
        let change = entry::remove(&dir, ours).map_err(|e| by_hand(&dir, &e.to_string()))?;
        gone |= change != Change::Unchanged;
    }
    Ok(gone)
}

fn by_hand(dir: &Path, why: &str) -> String {
    format!(
        "{why}. To finish, check the saiife entry with {} in {} by hand.",
        entry::FLAG,
        dir.join(LOCAL_REL).display()
    )
}

/// Takes the entry off the record, after it is out of the file.
fn forget(path: &Path, rec: Option<Integrity>) -> Result<(), String> {
    match rec {
        Some(mut r) if r.claude_blocking.is_some() => {
            r.claude_blocking = None;
            r.save(path).map_err(|e| e.to_string())
        }
        _ => Ok(()),
    }
}

/// `f` for every project `init` recorded, in a fixed order. A record
/// that cannot be read and a project folder that is gone are skipped, with a
/// line when `loud` (a phone is or was paired).
fn every_project(loud: bool, f: impl Fn(&Path) -> Synced) -> Vec<(PathBuf, Synced)> {
    let Some(dir) = integrity::data_dir().map(|d| d.join("projects")) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for file in files {
        let rec = match Integrity::load(&file) {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(e) => {
                let why = format!("skipped, the record is unreadable: {e}");
                out.extend(loud.then_some((file, Synced::Failed(why))));
                continue;
            }
        };
        let project = PathBuf::from(&rec.project);
        if !project.is_dir() {
            let why = "the project folder is gone; skipped.".to_string();
            out.extend(loud.then_some((project, Synced::NotAdded(why))));
            continue;
        }
        let done = f(&project);
        out.push((project, done));
    }
    out
}

fn sync_all(host: &Host, loud: bool) -> Vec<(PathBuf, Synced)> {
    every_project(loud, |p| sync(p, host))
}

/// Prints what was done; whether something failed.
fn report(all: &[(PathBuf, Synced)]) -> bool {
    for (project, s) in all {
        if let Some(l) = s.line() {
            outln!("{}", sanitize(&project.display().to_string()));
            outln!("{l}");
        }
    }
    all.iter().any(|(_, s)| s.failed())
}

/// After a pairing: the entry where it belongs now. Never fails the pairing.
pub(crate) fn after_pairing(t: &Target) {
    if t.is_locked() {
        return;
    }
    let host = Host::here();
    if host.phone() == Phone::Yes {
        report(&sync_all(&host, true));
    }
}

/// Runs `f`, which may take away the last phone that can approve commands,
/// and then removes what no longer belongs, whatever `f` answered: a revoke
/// can be in effect although it answers with an error.
pub(crate) fn around<T>(t: &Target, f: impl FnOnce() -> T) -> T {
    if t.is_locked() {
        return f();
    }
    let had = phone_state() == Phone::Yes;
    let r = f();
    report(&sync_all(&Host::here(), had));
    r
}

/// What `saiife status` says about the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StatusLine {
    /// As it should be.
    Blocks,
    Note(String),
    /// What is wrong, and the fix.
    Problem(String, String),
}

/// The entry of `project`. Changes nothing, and says nothing to anyone
/// without a paired phone and without an entry.
pub(crate) fn status(project: &Path, rec: &Integrity) -> Option<StatusLine> {
    let there = may_hold(project, Some(rec));
    let host = Host::here();
    let facts = host.facts(project, Some(rec), there);
    let state = folders(project, Some(rec))
        .iter()
        .map(|d| entry::state(d))
        .find(|s| !matches!(s, Ok(EntryState::Absent)))
        .unwrap_or(Ok(EntryState::Absent))
        .map_err(|e| e.to_string());
    status_of(&facts, there, rec.claude_blocking.is_some(), state)
}

fn status_of(
    f: &Facts,
    there: bool,
    recorded: bool,
    state: Result<EntryState, String>,
) -> Option<StatusLine> {
    let problem = |what: String, fix: &str| Some(StatusLine::Problem(what, fix.to_string()));
    let want = decide(f);
    if !there {
        return match want {
            Want::Remove(_) => None,
            _ if recorded => problem(
                format!("The blocking saiife entry was removed from {LOCAL_REL}."),
                "run `saiife init` to restore it, or `saiife workspace block-on-failure off` if \
                 you do not want it",
            ),
            Want::Add => Some(StatusLine::Note(
                "Claude Code does not block yet when saiife cannot run, so it cannot wait for \
                 your phone with plugins or on macOS. Run saiife init."
                    .into(),
            )),
            Want::No(why) if f.phone == Phone::Yes => Some(StatusLine::Note(format!(
                "Claude Code has no blocking saiife entry here: {why}"
            ))),
            Want::No(_) => None,
        };
    }
    if f.personal && f.phone == Phone::No {
        return problem(
            "No phone is paired any more, but Claude Code still blocks when saiife cannot run."
                .into(),
            "run `saiife init` to remove the entry",
        );
    }
    if let Want::Remove(why) = want {
        return problem(
            format!("There is a blocking saiife entry in {LOCAL_REL}, but {why}"),
            "run `saiife init` to remove the entry",
        );
    }
    match state {
        Ok(EntryState::Exact) => {}
        Ok(_) => {
            return problem(
                format!("The blocking saiife entry in {LOCAL_REL} was changed."),
                "run `saiife init`",
            )
        }
        Err(e) => {
            return problem(
                format!("The blocking saiife entry cannot be checked: {e}"),
                "repair the file, then run `saiife init`",
            )
        }
    }
    if !f.on_path {
        return problem(
            "The saiife on your PATH is missing or is another one, so Claude Code may block every \
             guarded tool call."
                .into(),
            "put this saiife on your PATH, or run `saiife workspace block-on-failure off`",
        );
    }
    match f.claude {
        ClaudeVersion::Known(v) if v < entry::MIN_VERSION => {
            return problem(
                format!(
                    "Claude Code {v} does not support blocking when a hook fails (needs {}).",
                    entry::MIN_VERSION
                ),
                "update Claude Code, or run `saiife workspace block-on-failure off`",
            )
        }
        _ => {}
    }
    Some(match want {
        Want::Add => StatusLine::Blocks,
        Want::No(_) if f.phone == Phone::Unknown => {
            StatusLine::Note("Cannot check the paired phone now; the blocking entry stays.".into())
        }
        Want::No(why) | Want::Remove(why) => StatusLine::Note(format!(
            "The blocking saiife entry stays in {LOCAL_REL}, but saiife would not add it now: \
             {why} To remove it: saiife workspace block-on-failure off."
        )),
    })
}

fn off_file() -> Option<PathBuf> {
    integrity::data_dir().map(|d| d.join(OFF_FILE))
}

/// Whether the user ran `block-on-failure off`. A choice that cannot be read
/// counts as off.
pub(crate) fn switched_off() -> bool {
    off_file().is_some_and(|f| {
        !std::fs::symlink_metadata(f).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    })
}

fn set_switched_off(off: bool) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    let f = off_file().ok_or("there is no data folder; set SAIIFE_DATA_DIR")?;
    let done = if off {
        f.parent()
            .map_or(Ok(()), |d| {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(d)
            })
            .and_then(|()| std::fs::write(&f, ""))
    } else {
        match std::fs::remove_file(&f) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    };
    done.map_err(|e| format!("cannot save the choice ({}): {e}", f.display()))
}

/// Whether the choice was saved; an error is printed.
fn saved(r: Result<(), String>) -> bool {
    if let Err(e) = &r {
        eprintln!("saiife: {}", sanitize(e));
    }
    r.is_ok()
}

/// `saiife workspace block-on-failure on|off|status`. `off` needs no broker:
/// it is the step before saiife is uninstalled.
pub(crate) fn run(action: crate::workspace_cmd::BlockOnFailure) -> ExitCode {
    use crate::workspace_cmd::BlockOnFailure as A;
    let failed = match action {
        A::Status => {
            let host = Host::here();
            outln!(
                "block-on-failure: {}",
                if host.switched_off { "off" } else { "on" }
            );
            if !host.switched_off && host.personal && host.platform {
                match host.phone() {
                    Phone::Yes => outln!("a paired phone can approve commands"),
                    Phone::No => outln!("no paired phone can approve commands, so nothing blocks"),
                    Phone::Unknown => outln!("no paired phone is known that can approve commands"),
                }
            }
            false
        }
        A::On => {
            let saved = saved(set_switched_off(false));
            let host = Host::here();
            let failed = report(&sync_all(&host, true));
            outln!(
                "{}",
                match host.phone.get() {
                    Some(Phone::Yes) => "block-on-failure is on",
                    _ =>
                        "block-on-failure is on: it takes effect once a phone that can approve \
                          commands is paired",
                }
            );
            failed || !saved
        }
        A::Off { yes } => {
            let ask = "Claude Code will then run tool calls also when saiife cannot check them, \
                       in every project. Turn blocking off?";
            match crate::dev_cmd::confirm(ask, yes) {
                Ok(true) => {}
                Ok(false) => {
                    outln!("nothing was changed");
                    return ExitCode::FAILURE;
                }
                Err(e) => {
                    let e = match e == crate::dev_cmd::NEED_YES {
                        true => "this needs a yes. Run it in a terminal, or add --yes.",
                        false => e.as_str(),
                    };
                    eprintln!("saiife: {}", sanitize(e));
                    return ExitCode::FAILURE;
                }
            }
            // Removed now also when the choice cannot be saved.
            let saved = saved(set_switched_off(true));
            let all = every_project(true, switch_off);
            let failed = report(&all);
            if all.iter().any(|(p, _)| !p.is_dir()) {
                outln!(
                    "A moved project may still have the entry. Run saiife init --off in its new \
                     folder."
                );
            }
            outln!(
                "block-on-failure is off: Claude Code goes on when saiife cannot run (turn it on \
                 again: saiife workspace block-on-failure on)"
            );
            failed || !saved
        }
    };
    ExitCode::from(u8::from(failed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Facts {
        Facts {
            personal: true,
            platform: true,
            base_hook: true,
            managed: false,
            on_path: true,
            switched_off: false,
            phone: Phone::Yes,
            claude: ClaudeVersion::Known(Version(2, 1, 295)),
            place: Ok(()),
        }
    }

    #[test]
    fn decide_table() {
        assert_eq!(decide(&good()), Want::Add);
        let only = |want: fn(&Want) -> bool, changes: &[fn(&mut Facts)]| {
            for c in changes {
                let mut f = good();
                c(&mut f);
                assert!(want(&decide(&f)), "{f:?}");
            }
        };
        // What the agent can have a hand in never takes an entry out.
        let no: [fn(&mut Facts); 17] = [
            |f| f.platform = false,
            |f| f.base_hook = false,
            |f| f.on_path = false,
            |f| f.managed = true,
            |f| f.switched_off = true,
            |f| f.claude = ClaudeVersion::Known(Version(2, 1, 294)),
            |f| f.claude = ClaudeVersion::Unknown,
            |f| f.claude = ClaudeVersion::NotFound,
            |f| f.phone = Phone::Unknown,
            |f| f.place = Err(Skip::Nested("/w".into())),
            |f| f.place = Err(Skip::LinkedWorktree),
            |f| f.place = Err(Skip::GitFile),
            |f| f.place = Err(Skip::Home),
            |f| f.place = Err(Skip::NotOwned("/w".into())),
            |f| f.place = Err(Skip::Tracked),
            |f| f.place = Err(Skip::NoGit),
            |f| f.place = Err(Skip::NotIgnored),
        ];
        only(|w| matches!(w, Want::No(_)), &no);
        let gone: [fn(&mut Facts); 2] = [|f| f.personal = false, |f| f.phone = Phone::No];
        only(|w| matches!(w, Want::Remove(_)), &gone);
    }

    #[test]
    fn status_rows() {
        use EntryState::{Absent, Changed, Exact};
        let with = |c: fn(&mut Facts)| {
            let mut f = good();
            c(&mut f);
            f
        };
        let problem = |f: &Facts, there, rec, s, text: &str| match status_of(f, there, rec, Ok(s)) {
            Some(StatusLine::Problem(what, fix)) => {
                assert!(what.contains(text) && !fix.is_empty(), "{what}")
            }
            other => panic!("{other:?}"),
        };
        let note = |f: &Facts, there, rec, s, text: &str| match status_of(f, there, rec, Ok(s)) {
            Some(StatusLine::Note(n)) => assert!(n.contains(text), "{n}"),
            other => panic!("{other:?}"),
        };
        let no_phone = with(|f| f.phone = Phone::No);
        let old = with(|f| f.claude = ClaudeVersion::Known(Version(2, 1, 294)));
        let unsure = with(|f| f.phone = Phone::Unknown);
        assert_eq!(
            status_of(&good(), true, true, Ok(Exact)),
            Some(StatusLine::Blocks)
        );
        note(&good(), false, false, Absent, "does not block yet");
        problem(&good(), true, true, Changed, "was changed");
        problem(&good(), false, true, Absent, "was removed");
        problem(&unsure, false, true, Absent, "was removed");
        problem(&no_phone, true, true, Exact, "No phone is paired any more");
        problem(
            &old,
            true,
            true,
            Exact,
            "Claude Code 2.1.294 does not support",
        );
        problem(
            &with(|f| f.on_path = false),
            true,
            true,
            Exact,
            "on your PATH",
        );
        problem(
            &with(|f| f.personal = false),
            true,
            true,
            Exact,
            "locked mode",
        );
        note(&old, false, false, Absent, "2.1.294");
        note(
            &unsure,
            true,
            true,
            Exact,
            "Cannot check the paired phone now",
        );
        note(
            &with(|f| f.managed = true),
            true,
            true,
            Exact,
            "entry stays",
        );
        // Nobody to tell.
        for f in [&no_phone, &unsure] {
            assert_eq!(status_of(f, false, false, Ok(Absent)), None);
        }
        let bad = status_of(&good(), true, true, Err("no JSON".into()));
        assert!(matches!(bad, Some(StatusLine::Problem(w, _)) if w.contains("no JSON")));
    }

    /// An older broker does not say: unknown, never "no".
    #[test]
    fn the_phone_is_what_the_broker_says() {
        let of = |v: Value| phone_of(v.as_object().unwrap());
        assert_eq!(
            of(serde_json::json!({"can_approve_commands": true})),
            Phone::Yes
        );
        assert_eq!(
            of(serde_json::json!({"can_approve_commands": false})),
            Phone::No
        );
        assert_eq!(of(serde_json::json!({"devices": []})), Phone::Unknown);
        assert_eq!(
            of(serde_json::json!({"can_approve_commands": 1})),
            Phone::Unknown
        );
    }
}
