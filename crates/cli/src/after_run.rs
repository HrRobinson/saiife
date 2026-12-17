//! Did the command run that saiife checked? (`saiife check --agent claude
//! --after-run`, Claude Code's `PostToolUse` hook.)
//!
//! Claude Code runs all `PreToolUse` hooks at the same time, and another one
//! may change the command after saiife has judged it; saiife then saw only
//! the original. So the hook notes what it let through ([`Judged`]), and
//! after the run this compares: on a difference the person is told
//! (`systemMessage`) and an audit record is written.
//!
//! It only detects, after the fact. It blocks nothing, says nothing to
//! Claude and always exits 0: its own failures go to the audit log.
//!
//! A note holds hashes only, no command text: of what was judged, and of the
//! text in its audit record (masked), by which the warning finds that text
//! again. Compared is what the guard judges: the command, or the paths and
//! the search filter of a file tool; not what is written into a file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use saiife_audit::chain::{append_chained, sha256_hex};
use saiife_audit::{store, DecisionKind, NewRecord, Record};
use saiifeguard::payload::{context_from_hook_json_bounded, HookContext};
use saiifeguard::profile::Profile;

use crate::dev_park::{call_hex, call_id};
use crate::eval::{self, Plan, PARSE_MAX_BYTES};
use crate::text::sanitize;
use crate::warn;

/// Where the notes are, in saiife's data dir (`core.self` keeps agents out).
const DIR: &str = "judged";
/// A note is kept this long when its call never reports back (it was denied
/// elsewhere, or it failed).
const MAX_AGE: Duration = Duration::from_secs(7 * 86_400);
/// The most files kept; the oldest go first.
const MAX_FILES: usize = 1000;
/// The most of one note that is read; a longer one starts again.
const MAX_NOTE: u64 = 4096;
/// How much of the end of the audit log is searched for the judged text.
const LOG_TAIL: u64 = 1 << 20;
/// The longest command or path in a warning, in characters.
const MAX_SHOWN: usize = 300;

/// What a judged (or run) call comes to.
pub struct Judged {
    /// The hash of session and tool call id: the note's file name.
    call: [u8; 32],
    /// What is compared.
    exact: String,
    /// The text its audit record shows, not yet masked.
    input: String,
}

impl Judged {
    /// The call of a hook run, when the check after the run can know it:
    /// Claude Code's, on the host, with an id, and something to judge.
    pub fn of(agent: &str, profile: Profile, ctx: &HookContext, plan: &Plan) -> Option<Judged> {
        if agent != "claude" || profile != Profile::Host {
            return None;
        }
        let call = call_id(ctx.session.as_deref(), ctx.tool_use_id.as_deref())?;
        let (exact, input) = compared(ctx, plan)?;
        Some(Judged { call, exact, input })
    }

    /// Notes that this call was let through. Best effort: without the note
    /// the check after the run says "not judged".
    pub fn remember(&self) {
        let done = dir().and_then(|dir| {
            private_dir(&dir)?;
            if self.call[0] < 16 {
                clean_up(&dir);
            }
            let shown = shown_hash(&self.call, &self.input);
            let exact = exact_hash(&self.call, &self.exact);
            // One write: the two runs of one call may come at the same time.
            append(
                &dir.join(call_hex(&self.call)),
                &format!("{exact} {shown}\n"),
            )
        });
        if let Err(e) = done {
            warn(&format!(
                "could not note this call for the check after the run ({e}); decision unaffected"
            ));
        }
    }
}

/// What is compared, and the text a record shows for it. `None`: the guard
/// judges nothing here.
fn compared(ctx: &HookContext, plan: &Plan) -> Option<(String, String)> {
    let tool = ctx.tool.as_deref().unwrap_or("");
    match plan {
        // The size limit counts the whole hook input, after the run with the
        // tool's output: the same command may be on both sides of it.
        Plan::Shell { command, .. } | Plan::TooLarge { command } => {
            Some((format!("shell\0{tool}\0{command}"), command.clone()))
        }
        Plan::Files(f) => {
            // A search without a path is in the current folder, which another
            // call may have changed since.
            let cwd = ctx.cwd.as_deref();
            let paths: Vec<&str> = f
                .paths
                .iter()
                .map(|p| if Some(p.as_str()) == cwd { "." } else { p })
                .collect();
            let (paths, filters) = (paths.join("\0"), f.filters.join("\0"));
            Some((format!("files\0{tool}\0{paths}\0\0{filters}"), f.input()))
        }
        Plan::NoPath | Plan::Other | Plan::Unusable(_) => None,
    }
}

/// The hash of what was judged. The call is in it: the same command has
/// another hash in every call.
fn exact_hash(call: &[u8; 32], exact: &str) -> String {
    sha256_hex(format!("saiife.judged.v1\0{}\0{exact}", call_hex(call)).as_bytes())
}

/// The hash of `input` as its audit record shows it.
fn shown_hash(call: &[u8; 32], input: &str) -> String {
    recorded_hash(
        call,
        &record(&HookContext::default(), "", input, None).input,
    )
}

fn recorded_hash(call: &[u8; 32], recorded: &str) -> String {
    sha256_hex(format!("saiife.shown.v1\0{}\0{recorded}", call_hex(call)).as_bytes())
}

fn record(ctx: &HookContext, project: &str, input: &str, reason: Option<&str>) -> Record {
    Record::new(
        NewRecord {
            agent: "claude",
            project,
            session: ctx.session.as_deref(),
            tool: ctx.tool.as_deref().unwrap_or("unknown"),
            input,
            // "Allowed without being judged".
            decision: DecisionKind::ErrorAllowed,
            pack: None,
            rule: None,
            reason,
            mode: "developer",
            policy: None,
            permission_mode: ctx.permission_mode.as_deref(),
        },
        env!("CARGO_PKG_VERSION"),
    )
}

// --- the check after the run -------------------------------------------------

/// How the check ended, when there is something to say.
enum Found {
    /// Something else ran. The hash finds the judged text in the log.
    Changed(Option<String>),
    NotJudged(&'static str),
    Failed(&'static str),
}

/// `saiife check --after-run`: always exit 0, whatever happens.
pub fn run(agent: &str, system_config: Option<&Path>) -> ExitCode {
    let done = std::panic::catch_unwind(|| after_run(agent, system_config));
    if done.is_err() {
        report(
            &HookContext::default(),
            "",
            None,
            &Found::Failed("it crashed"),
        );
    }
    ExitCode::SUCCESS
}

/// Arguments this version does not know (a newer saiife wrote the entry).
pub fn arg_error() -> ExitCode {
    let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
    let why = Found::Failed("the hook arguments are not usable");
    report(&HookContext::default(), "", None, &why);
    ExitCode::SUCCESS
}

fn after_run(agent: &str, system_config: Option<&Path>) {
    if agent != "claude" || crate::check::is_managed(agent, system_config) {
        // Locked mode has its own hooks, and no notes.
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        return;
    }
    let eval::Stdin::Whole(buf) = eval::read_payload(&mut io::stdin().lock()) else {
        let why = Found::Failed("the hook input is too large or cannot be read");
        return report(&HookContext::default(), "", None, &why);
    };
    let ctx = context_from_hook_json_bounded(&buf, PARSE_MAX_BYTES);
    let plan = eval::plan(&buf, Some(agent));
    let now = compared(&ctx, &plan);
    let input = now.as_ref().map_or("", |(_, input)| input);
    let Some(call) = call_id(ctx.session.as_deref(), ctx.tool_use_id.as_deref()) else {
        let found = match (&plan, &now) {
            (Plan::Unusable(_), _) => Found::Failed("the hook input is not usable"),
            (_, None) => return,
            _ => Found::NotJudged("the hook input has no id for this call"),
        };
        return report(&ctx, input, None, &found);
    };
    let found = match take_note(&call) {
        Err(_) => Found::Failed("saiife's note of this call cannot be read"),
        Ok(Some(note)) => {
            let now = now.as_ref().map(|(exact, _)| exact_hash(&call, exact));
            if now.is_some_and(|n| note.iter().any(|(exact, _)| *exact == n)) {
                return;
            }
            Found::Changed(note.into_iter().next_back().map(|(_, shown)| shown))
        }
        // Nothing the guard judges, then as now.
        Ok(None) if now.is_none() => return,
        Ok(None) => Found::NotJudged("saiife has no note of checking this call"),
    };
    report(&ctx, input, Some(&call), &found);
}

/// Writes the record, and tells the person when it is time to.
fn report(ctx: &HookContext, input: &str, call: Option<&[u8; 32]>, found: &Found) {
    let checked = match (found, call) {
        (Found::Changed(Some(hash)), Some(call)) => judged_text(call, hash),
        _ => None,
    };
    let project = ctx.cwd.clone().unwrap_or_else(|| {
        std::env::current_dir()
            .map(|d| d.display().to_string())
            .unwrap_or_default()
    });
    let (kind, reason) = match found {
        Found::Changed(_) => (
            "changed",
            format!(
                "changed after the check, not judged; saiife checked: {}",
                checked.as_deref().map_or(NOT_FOUND.into(), short)
            ),
        ),
        Found::NotJudged(why) => ("not_judged", format!("not judged: {why}")),
        Found::Failed(why) => (
            "failed",
            format!("not compared: the check after the run failed: {why}"),
        ),
    };
    let mut rec = record(ctx, &project, input, Some(&reason));
    rec.extra.insert("after_run".into(), kind.into());
    if let Some(call) = call {
        rec.extra.insert("call".into(), call_hex(call).into());
    }
    let ran = rec.input.clone();
    match store::default_dir() {
        Some(dir) => {
            if let Err(e) = append_chained(&dir, rec) {
                warn(&format!("audit write failed ({e})"));
            }
        }
        None => warn("could not determine the audit directory; this check is not audited"),
    }
    let said = match found {
        Found::Changed(_) => {
            // Not counted: say it.
            let n = count(ctx, "changed").unwrap_or(1);
            (n <= 3 || n.is_multiple_of(10)).then(|| changed_text(ctx, checked.as_deref(), &ran, n))
        }
        Found::NotJudged(_) => (count(ctx, "unjudged").ok() == Some(3)).then(|| UNJUDGED.into()),
        Found::Failed(_) => None,
    };
    if let Some(text) = said {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{}", serde_json::json!({ "systemMessage": text }));
        let _ = out.flush();
    }
}

/// In place of the judged text when the log no longer has it.
const NOT_FOUND: &str = "(not found in the log)";

const UNJUDGED: &str = "saiife: 3 tool calls ran in this session that saiife has no note of \
     checking. Right after an update that is normal. If you see this again in a new session, \
     run in your own terminal: saiife status";

/// The warning for the `n`th changed call of a session. `checked` and `ran`
/// are as the audit log shows them (masked).
fn changed_text(ctx: &HookContext, checked: Option<&str>, ran: &str, n: u64) -> String {
    let shell = ctx
        .tool
        .as_deref()
        .is_none_or(saiifeguard::payload::is_shell_tool);
    let head = if shell {
        "the command that ran is not the command saiife checked."
    } else {
        "the file tool did not use the path saiife checked."
    };
    let (was, is) = (checked.map_or(NOT_FOUND.into(), short), short(ran));
    let mut text = format!("saiife: {head}\nChecked: {was}\nRan: {is}\n");
    if was == is {
        text.push_str("The difference is in a part that is not shown here.\n");
    }
    text.push_str(
        "It was changed after the check, most likely by a hook of a Claude Code plugin. \
         saiife did not check what ran, and it cannot undo it.\n\
         What to do now: look at what ran. If you did not expect it, stop Claude and look \
         through /hooks and /plugin. This is also in the log: saiife audit",
    );
    if n == 3 {
        text.push_str("\nsaiife now shows only every 10th of these in this session.");
    } else if n > 3 {
        text.push_str(&format!("\n{n} calls were changed in this session so far."));
    }
    text
}

/// `text` (masked already) on one line, without control characters, cut.
fn short(text: &str) -> String {
    // Cut first: the rest can be long, and one character can become ten.
    let head: String = text.chars().take(MAX_SHOWN + 1).collect();
    let clean = sanitize(&head);
    if clean.chars().count() <= MAX_SHOWN {
        return clean;
    }
    clean.chars().take(MAX_SHOWN).chain(['…']).collect()
}

/// The text of the judged call in the audit log, by its hash: the end of
/// this month's file. `None` when it is not there.
fn judged_text(call: &[u8; 32], hash: &str) -> Option<String> {
    let month = record(&HookContext::default(), "", "", None)
        .month()
        .to_string();
    let mut f = store::open_regular(&store::default_dir()?.join(format!("{month}.jsonl")))?;
    let len = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(LOG_TAIL))).ok()?;
    let mut tail = Vec::new();
    f.take(LOG_TAIL).read_to_end(&mut tail).ok()?;
    String::from_utf8_lossy(&tail)
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Record>(l).ok())
        .map(|r| r.input)
        .find(|input| recorded_hash(call, input) == hash)
}

// --- the notes ---------------------------------------------------------------

fn dir() -> io::Result<PathBuf> {
    saiife_agents::integrity::data_dir()
        .map(|d| d.join(DIR))
        .ok_or_else(|| io::Error::other("no data directory"))
}

/// `dir`, owner-only, created when missing. A link or a file is refused.
fn private_dir(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)?;
    let md = fs::symlink_metadata(dir)?;
    if !md.is_dir() {
        return Err(io::Error::other("the folder for it is not a folder"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if md.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// `path` opened, never through a link, never waiting, regular files only.
fn open(path: &Path, opts: &mut OpenOptions) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let f = opts.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

fn append(path: &Path, line: &str) -> io::Result<()> {
    let mut f = open(path, OpenOptions::new().create(true).append(true))?;
    if f.metadata()?.len() + line.len() as u64 > MAX_NOTE {
        f.set_len(0)?;
    }
    f.write_all(line.as_bytes())
}

/// The note of `call`: `(exact hash, shown hash)` of each run that let it
/// through. It is taken away: a call reports back once.
fn take_note(call: &[u8; 32]) -> io::Result<Option<Vec<(String, String)>>> {
    let path = dir()?.join(call_hex(call));
    let f = match open(&path, OpenOptions::new().read(true)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        f => f?,
    };
    let mut text = String::new();
    f.take(MAX_NOTE).read_to_string(&mut text)?;
    let _ = fs::remove_file(&path);
    Ok(Some(
        text.lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
    ))
}

/// Counts one more `what` in this session and returns the number so far: the
/// length of a file that grows by one byte each time.
fn count(ctx: &HookContext, what: &str) -> io::Result<u64> {
    let session = ctx
        .session
        .as_deref()
        .ok_or_else(|| io::Error::other("no session"))?;
    let dir = dir()?;
    private_dir(&dir)?;
    let name = sha256_hex(format!("saiife.session.v1\0{session}").as_bytes());
    let path = dir.join(format!("{name}.{what}"));
    let mut f = open(&path, OpenOptions::new().create(true).append(true))?;
    f.write_all(b".")?;
    Ok(f.metadata()?.len())
}

/// Whether a file in the folder is one of these: 64 hex digits, and for a
/// count its kind.
fn is_ours(name: &str) -> bool {
    let stem = name
        .strip_suffix(".changed")
        .or_else(|| name.strip_suffix(".unjudged"))
        .unwrap_or(name);
    stem.len() == 64 && stem.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Removes what is older than [`MAX_AGE`], then the oldest over
/// [`MAX_FILES`]. Best effort.
fn clean_up(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    let mut kept: Vec<(SystemTime, PathBuf)> = Vec::new();
    for e in entries.flatten() {
        if !e.file_name().to_str().is_some_and(is_ours) {
            continue;
        }
        let Ok(at) = e.metadata().and_then(|m| m.modified()) else {
            continue;
        };
        if now.duration_since(at).is_ok_and(|age| age > MAX_AGE) {
            let _ = fs::remove_file(e.path());
        } else {
            kept.push((at, e.path()));
        }
    }
    if kept.len() > MAX_FILES {
        kept.sort();
        for (_, p) in &kept[..kept.len() - MAX_FILES] {
            let _ = fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_text_is_one_bounded_line() {
        assert_eq!(short("ls\n-la"), "ls⏎-la");
        assert_eq!(short(&"é".repeat(300)), "é".repeat(300));
        assert_eq!(short(&"é".repeat(301)), format!("{}…", "é".repeat(300)));
        assert_eq!(short(&"\u{202e}".repeat(5000)).chars().count(), 301);
    }

    #[test]
    fn only_our_files_are_cleaned_up() {
        let h = "ab".repeat(32);
        assert!(is_ours(&h) && is_ours(&format!("{h}.changed")));
        for no in ["", "x", &h[1..], &format!("{h}.txt"), &"zz".repeat(32)] {
            assert!(!is_ours(no), "{no}");
        }
    }

    /// The same command has another hash in another call.
    #[test]
    fn hashes_are_salted_with_the_call() {
        let (a, b) = ([1; 32], [2; 32]);
        assert_ne!(exact_hash(&a, "ls"), exact_hash(&b, "ls"));
        assert_ne!(shown_hash(&a, "ls"), shown_hash(&b, "ls"));
        assert_ne!(exact_hash(&a, "ls"), shown_hash(&a, "ls"));
    }
}
