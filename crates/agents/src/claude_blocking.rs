//! The *blocking entry*: a second, personal Claude Code hook entry that makes
//! a tool call fail when saiife cannot start, crashes or times out
//! (`"onFailure": "block"`, Claude Code 2.1.295 and later).
//!
//! It goes only into `.claude/settings.local.json`, which git does not track:
//! in the shared `.claude/settings.json` it would block every teammate who has
//! no saiife. The entry there (the *base entry*) stays as it is, and guards
//! alone when an older Claude Code ignores the field. Both run for each call,
//! and each needs its own yes.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::json_hooks::JsonHooks;
use crate::{claude, claude_wait, fsutil, AgentError, Change};

/// The personal settings file, relative to the folder it is in.
pub const LOCAL_REL: &str = ".claude/settings.local.json";

/// The entry's `timeout`, and the value of its flag.
pub const TIMEOUT_SECS: u64 = 150;

/// The word only a blocking entry's command has.
pub const FLAG: &str = "--blocking-entry";

/// The first Claude Code that knows `onFailure`.
pub const MIN_VERSION: Version = Version(2, 1, 295);

/// The whole command. It starts with `saiife check`, so every saiife knows it
/// as its own; what follows `||` gives a message a person can act on when the
/// binary is missing or crashes. Claude Code runs it with `sh -c`.
const COMMAND: &str = "saiife check --hook-exit --agent claude --blocking-entry 150 || \
{ c=$?; [ \"$c\" = 2 ] && exit 2; \
echo \"saiife could not run (exit $c), so this tool call was blocked. \
In your own terminal run: saiife status. \
If saiife is gone, reinstall it or delete the saiife entry from .claude/settings.local.json.\" >&2; \
exit 2; }";

const EXCLUDE_REL: &str = ".git/info/exclude";
const EXCLUDE_LINE: &str = "/.claude/settings.local.json";
const GIT_LIMIT: Duration = Duration::from_secs(5);

/// A Claude Code version.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Version(pub u32, pub u32, pub u32);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// Exactly three plain numbers with `sep` between them.
fn parse_version(text: &str, sep: char) -> Option<Version> {
    let mut parts = text.split(sep).map(|p| {
        let digits = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| p.parse::<u32>().ok()).flatten()
    });
    let v = Version(parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(v)
}

/// The version in the output of `claude --version`: `2.1.346 (Claude Code)`.
pub fn parse_version_output(text: &str) -> Option<Version> {
    parse_version(text.split_whitespace().next()?, '.')
}

/// The version of the Claude Code that started this hook, from `AI_AGENT`
/// (`claude-code_2-1-346_harness`), or `None` when it is not certain.
///
/// An older Claude Code started from a newer one's hook hands on both
/// variables it inherited, so `CLAUDE_CODE_SESSION_ID` must also be the
/// session the payload names. One started from a newer one's Bash tool
/// inherits `..._agent`, which is not a hook's value.
pub fn running_version(
    ai_agent: Option<&OsStr>,
    env_session: Option<&OsStr>,
    payload_session: Option<&str>,
) -> Option<Version> {
    let session = payload_session.filter(|s| !s.is_empty())?;
    if env_session?.to_str()? != session {
        return None;
    }
    let version = ai_agent?
        .to_str()?
        .strip_prefix("claude-code_")?
        .strip_suffix("_harness")?;
    parse_version(version, '-')
}

/// The blocking entry's handler.
pub fn handler() -> Value {
    json!({
        "type": "command",
        "command": COMMAND,
        "timeout": TIMEOUT_SECS,
        "onFailure": "block",
    })
}

fn group() -> Value {
    json!({ "matcher": claude::MATCHER, "hooks": [handler()] })
}

/// Only a saiife handler with the word `--blocking-entry` is this module's. A
/// saiife handler without it was put into the local file by hand and may be
/// the only guard there is, so it is never changed or taken out.
fn is_blocking_entry(handler: &Value) -> bool {
    handler
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| {
            crate::is_saiife_command(c)
                && c.split_whitespace().any(|w| {
                    w.strip_prefix(FLAG)
                        .is_some_and(|r| r.is_empty() || r.starts_with('='))
                })
        })
}

const HOOKS: JsonHooks = JsonHooks {
    rel: LOCAL_REL,
    event: "PreToolUse",
    group,
    ours: is_blocking_entry,
};

/// What a personal settings file holds of the blocking entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    Absent,
    /// Exactly one, as this version writes it.
    Exact,
    /// Edited, under another matcher, or more than one.
    Changed,
}

pub fn state(dir: &Path) -> Result<EntryState, AgentError> {
    let found = HOOKS.entries(dir)?;
    Ok(if found.is_empty() {
        EntryState::Absent
    } else if found == [HOOKS.expected()] {
        EntryState::Exact
    } else {
        EntryState::Changed
    })
}

/// Whether `dir`'s personal settings file holds, or may hold, a blocking
/// entry. A file that is not readable as settings is searched for the word.
pub fn maybe_there(dir: &Path) -> bool {
    match state(dir) {
        Ok(s) => s != EntryState::Absent,
        Err(_) => fs::read(dir.join(LOCAL_REL))
            .is_ok_and(|b| b.windows(FLAG.len()).any(|w| w == FLAG.as_bytes())),
    }
}

/// The folder whose personal settings file Claude Code reads for a session
/// in `project`: the repository's root (of a linked worktree: the main
/// checkout's), or `project` itself outside a repository. `None` when that
/// is not certain.
pub fn loaded_from(project: &Path) -> Option<PathBuf> {
    let start = fs::canonicalize(project).ok()?;
    let mut root = start.clone();
    for dir in start.ancestors() {
        match fs::symlink_metadata(dir.join(".git")) {
            Ok(m) if m.is_dir() => root = dir.to_path_buf(),
            Ok(m) if m.is_file() => root = claude_wait::main_checkout(dir)?,
            Ok(_) => return None,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
        break;
    }
    [root.clone(), root.join(".git"), root.join(".claude")]
        .iter()
        .all(|p| owned_by_me(p))
        .then_some(root)
}

/// Writes the entry into `dir`'s personal settings file, or repairs it. A
/// link is refused: what it points to may be a file git tracks.
pub fn install(dir: &Path) -> Result<Change, AgentError> {
    install_with(dir, &mut || {})
}

fn install_with(dir: &Path, before: &mut dyn FnMut()) -> Result<Change, AgentError> {
    for rel in [".claude", LOCAL_REL] {
        let path = dir.join(rel);
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            // A link out of the project keeps its own, clearer error.
            fsutil::ensure_inside(dir, LOCAL_REL)?;
            return Err(AgentError::Layout {
                path,
                detail: "it is a symlink; saiife did not change it".to_string(),
            });
        }
    }
    HOOKS.install_checked(dir, before)
}

/// Takes the entry out of `dir`'s personal settings file. With
/// `delete_if_empty` a file left as `{}` is deleted (use only for a file
/// saiife created).
pub fn remove(dir: &Path, delete_if_empty: bool) -> Result<Change, AgentError> {
    HOOKS.remove_checked(dir, delete_if_empty, &mut || {})
}

/// Why the blocking entry cannot be written for a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// The project is below this repository root.
    Nested(PathBuf),
    LinkedWorktree,
    /// `.git` is a file or a link (a submodule, a separate git folder).
    GitFile,
    Home,
    /// This file or folder belongs to another user.
    NotOwned(PathBuf),
    Tracked,
    /// git is missing or does not answer for this repository.
    NoGit,
    NotIgnored,
}

impl Skip {
    /// One sentence for the user.
    pub fn text(&self) -> String {
        format!(
            "Claude Code does not block here when saiife cannot run: {}.",
            self.why()
        )
    }

    /// Why, without a verb or the full stop: `git tracks …`.
    pub fn why(&self) -> String {
        match self {
            Skip::Nested(root) => {
                format!("this project is inside the repository {}", root.display())
            }
            Skip::LinkedWorktree => {
                "this is a linked worktree (run saiife init in the main checkout)".to_string()
            }
            Skip::GitFile => {
                "the git folder of this project is somewhere else (a submodule)".to_string()
            }
            Skip::Home => "this project is your home folder".to_string(),
            Skip::NotOwned(p) => format!("{} belongs to another user", p.display()),
            Skip::Tracked => format!("git tracks {LOCAL_REL}"),
            Skip::NoGit => "git is missing or cannot read this repository".to_string(),
            Skip::NotIgnored => format!("git does not ignore {LOCAL_REL}"),
        }
    }
}

/// The folder whose personal settings file Claude Code reads for `project`,
/// when the entry can be written there: the repository's root with a real git
/// folder, or a folder in no repository. Changes nothing.
pub fn place(project: &Path, home: Option<&Path>) -> Result<PathBuf, Skip> {
    let root = fs::canonicalize(project).unwrap_or_else(|_| project.to_path_buf());
    let is_home = |h: &Path| fs::canonicalize(h).is_ok_and(|h| h == root) || h == root;
    if home.is_some_and(is_home) {
        return Err(Skip::Home);
    }
    let git = repository(&root)?;
    for p in [root.clone(), root.join(".git"), root.join(".claude")] {
        if !owned_by_me(&p) {
            return Err(Skip::NotOwned(p));
        }
    }
    if git {
        match git_says(&root, &["ls-files", "--error-unmatch", "--", LOCAL_REL])? {
            true => return Err(Skip::Tracked),
            false => return Ok(root),
        }
    }
    Ok(root)
}

/// Makes git ignore the personal settings file in `dir` when it does not yet:
/// one line in `.git/info/exclude`, which is never committed. A folder in no
/// repository needs nothing.
pub fn make_ignored(dir: &Path) -> Result<(), Skip> {
    let dir = &fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let ignored = || git_says(dir, &["check-ignore", "-q", "--", LOCAL_REL]);
    if !repository(dir)? || ignored()? {
        return Ok(());
    }
    exclude(dir).map_err(|_| Skip::NotIgnored)?;
    match ignored()? {
        true => Ok(()),
        false => Err(Skip::NotIgnored),
    }
}

/// Appends the line to `.git/info/exclude` unless it is there.
fn exclude(dir: &Path) -> Result<(), AgentError> {
    fsutil::ensure_inside(dir, EXCLUDE_REL)?;
    let path = dir.join(EXCLUDE_REL);
    let err = |source| AgentError::Io {
        path: path.clone(),
        source,
    };
    // Bytes: the file is the user's and need not be UTF-8.
    let old = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir.join(".git/info")).map_err(err)?;
            Vec::new()
        }
        Err(e) => return Err(err(e)),
    };
    let there = |l: &[u8]| l.strip_suffix(b"\r").unwrap_or(l) == EXCLUDE_LINE.as_bytes();
    if old.split(|b| *b == b'\n').any(there) {
        return Ok(());
    }
    let gap = if old.is_empty() || old.ends_with(b"\n") {
        ""
    } else {
        "\n"
    };
    fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&path)
        .and_then(|mut f| f.write_all(format!("{gap}{EXCLUDE_LINE}\n").as_bytes()))
        .map_err(err)
}

/// Whether `root` is a repository root with a real git folder (`true`) or in
/// no repository (`false`).
fn repository(root: &Path) -> Result<bool, Skip> {
    for dir in root.ancestors() {
        let git = dir.join(".git");
        let meta = match fs::symlink_metadata(&git) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            // It may be a repository: do not guess.
            Err(_) => return Err(Skip::Nested(dir.to_path_buf())),
        };
        if dir != root {
            return Err(Skip::Nested(dir.to_path_buf()));
        }
        if meta.is_dir() {
            return Ok(true);
        }
        let linked = meta.is_file()
            && fs::read_to_string(&git).is_ok_and(|t| {
                let target = t.trim_start_matches("gitdir:").trim();
                Path::new(target)
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|n| n == "worktrees")
            });
        return Err(if linked {
            Skip::LinkedWorktree
        } else {
            Skip::GitFile
        });
    }
    Ok(false)
}

/// A missing path is fine; one whose owner cannot be read is not.
#[cfg(unix)]
fn owned_by_me(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(path) {
        Ok(m) => m.uid() == rustix::process::geteuid().as_raw(),
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

#[cfg(not(unix))]
fn owned_by_me(_path: &Path) -> bool {
    true
}

/// A git question answered by the exit code: 0 is yes, 1 is no, anything else
/// (also no git, or no answer in time) is [`Skip::NoGit`]. The repository's
/// own programs (hooks, file monitor) do not run.
fn git_says(dir: &Path, args: &[&str]) -> Result<bool, Skip> {
    git_says_with(OsStr::new("git"), dir, args)
}

fn git_says_with(git: &OsStr, dir: &Path, args: &[&str]) -> Result<bool, Skip> {
    let mut cmd = Command::new(git);
    // A caller's GIT_DIR and the like would ask about another repository.
    for (k, _) in std::env::vars_os() {
        if k.to_str().is_some_and(|k| k.starts_with("GIT_")) {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Skip::NoGit)?;
    let end = Instant::now() + GIT_LIMIT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Skip::NoGit);
            }
        }
    };
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(Skip::NoGit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(dir: &Path) -> PathBuf {
        dir.join(LOCAL_REL)
    }

    fn put(dir: &Path, rel: &str, text: &str) {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn read(dir: &Path, rel: &str) -> String {
        fs::read_to_string(dir.join(rel)).unwrap()
    }

    fn json_of(dir: &Path) -> Value {
        serde_json::from_str(&read(dir, LOCAL_REL)).unwrap()
    }

    #[test]
    fn handler_is_exact() {
        let expected: Value = serde_json::from_str(
            r#"{
              "type": "command",
              "command": "saiife check --hook-exit --agent claude --blocking-entry 150 || { c=$?; [ \"$c\" = 2 ] && exit 2; echo \"saiife could not run (exit $c), so this tool call was blocked. In your own terminal run: saiife status. If saiife is gone, reinstall it or delete the saiife entry from .claude/settings.local.json.\" >&2; exit 2; }",
              "timeout": 150,
              "onFailure": "block"
            }"#,
        )
        .unwrap();
        assert_eq!(handler(), expected);
        let keys: Vec<_> = handler().as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["type", "command", "timeout", "onFailure"]);
        assert!(crate::is_saiife_command(COMMAND));
        assert!(is_blocking_entry(&handler()));
        assert!(COMMAND.contains(&format!("{FLAG} {TIMEOUT_SECS} ")));
    }

    /// Claude Code runs two equal commands once, so an equal one would switch
    /// the base entry or the blocking off.
    #[test]
    fn differs_from_the_base_entry() {
        let p = tempfile::tempdir().unwrap();
        claude::install(p.path()).unwrap();
        assert_ne!(claude::project_command(p.path()).unwrap(), COMMAND);
    }

    #[cfg(unix)]
    mod shell {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        /// Runs the entry's command as Claude Code does, with only `bin` on
        /// PATH; `saiife` is a script with this body when there is one.
        fn run(body: Option<&str>) -> (Option<i32>, String) {
            let bin = tempfile::tempdir().unwrap();
            if let Some(body) = body {
                let exe = bin.path().join("saiife");
                fs::write(&exe, format!("#!/bin/sh\n{body}\n")).unwrap();
                fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let out = Command::new("/bin/sh")
                .args(["-c", COMMAND])
                .env_clear()
                .env("PATH", bin.path())
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(out.stdout.is_empty());
            (out.status.code(), String::from_utf8(out.stderr).unwrap())
        }

        #[test]
        fn missing_binary_blocks_with_the_message() {
            let (code, err) = run(None);
            assert_eq!(code, Some(2), "{err}");
            assert!(err.contains("saiife could not run (exit 127)"), "{err}");
            assert!(err.contains(".claude/settings.local.json"), "{err}");
        }

        #[test]
        fn exit_codes_pass_through() {
            assert_eq!(run(Some("exit 0")), (Some(0), String::new()));
            assert_eq!(
                run(Some("echo no >&2; exit 2")),
                (Some(2), "no\n".to_string())
            );
            for (body, code) in [("exit 1", 1), ("exit 3", 3), ("kill -9 $$", 137)] {
                let (got, err) = run(Some(body));
                assert_eq!(got, Some(2), "{body}");
                let want = format!("saiife could not run (exit {code})");
                assert!(err.contains(&want), "{body}: {err}");
            }
        }
    }

    const FULL: &str = r#"{
  "permissions": {
    "allow": ["Bash(ls:*)"]
  },
  "env": {
    "A": "1"
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "other check"
          }
        ]
      }
    ]
  }
}
"#;

    #[test]
    fn install_keeps_everything_else() {
        let p = tempfile::tempdir().unwrap();
        // The writer's own spelling, so remove() can give it back exactly.
        let full = serde_json::to_string_pretty(&serde_json::from_str::<Value>(FULL).unwrap())
            .unwrap()
            + "\n";
        put(p.path(), LOCAL_REL, &full);
        assert_eq!(state(p.path()).unwrap(), EntryState::Absent);
        assert_eq!(install(p.path()).unwrap(), Change::Updated);
        assert_eq!(state(p.path()).unwrap(), EntryState::Exact);
        let v = json_of(p.path());
        assert_eq!(v["permissions"]["allow"][0], "Bash(ls:*)");
        assert_eq!(v["env"]["A"], "1");
        let groups = v["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["hooks"][0]["command"], "other check");
        assert_eq!(groups[1]["matcher"], claude::MATCHER);
        assert_eq!(groups[1]["hooks"], json!([handler()]));
        assert_eq!(install(p.path()).unwrap(), Change::Unchanged);
        assert_eq!(remove(p.path(), true).unwrap(), Change::Updated);
        assert_eq!(read(p.path(), LOCAL_REL), full);
        assert_eq!(remove(p.path(), true).unwrap(), Change::Unchanged);
    }

    #[test]
    fn a_file_saiife_created_goes_again() {
        let p = tempfile::tempdir().unwrap();
        assert!(matches!(install(p.path()).unwrap(), Change::Created { .. }));
        assert_eq!(remove(p.path(), true).unwrap(), Change::Deleted);
        assert!(!local(p.path()).exists());
        install(p.path()).unwrap();
        assert_eq!(remove(p.path(), false).unwrap(), Change::Updated);
        assert_eq!(read(p.path(), LOCAL_REL), "{}\n");
    }

    #[test]
    fn install_never_touches_settings_json() {
        let p = tempfile::tempdir().unwrap();
        claude::install(p.path()).unwrap();
        let before = read(p.path(), claude::SETTINGS_REL);
        install(p.path()).unwrap();
        remove(p.path(), true).unwrap();
        assert_eq!(read(p.path(), claude::SETTINGS_REL), before);
        assert!(!before.contains("onFailure"));
    }

    #[test]
    fn a_concurrent_write_is_not_lost() {
        let p = tempfile::tempdir().unwrap();
        put(p.path(), LOCAL_REL, "{\"n\": 0}\n");
        let mut n = 0;
        // Two changes, then quiet: the last one is kept beside the entry.
        install_with(p.path(), &mut || {
            n += 1;
            if n < 3 {
                put(p.path(), LOCAL_REL, &format!("{{\"n\": {n}}}\n"));
            }
        })
        .unwrap();
        assert_eq!(json_of(p.path())["n"], 2);
        assert_eq!(state(p.path()).unwrap(), EntryState::Exact);

        // Never quiet: an error, and the other writer's text stays.
        put(p.path(), LOCAL_REL, "{\"n\": 0}\n");
        let mut n = 0;
        let e = install_with(p.path(), &mut || {
            n += 1;
            put(p.path(), LOCAL_REL, &format!("{{\"n\": {n}}}\n"));
        })
        .unwrap_err();
        assert!(e.to_string().contains("keeps changing"), "{e}");
        assert_eq!(n, 3);
        assert_eq!(read(p.path(), LOCAL_REL), "{\"n\": 3}\n");
        // No temp files are left.
        assert_eq!(fs::read_dir(p.path().join(".claude")).unwrap().count(), 1);

        // Removal, also one that would delete the file.
        let p = tempfile::tempdir().unwrap();
        install(p.path()).unwrap();
        let with_entry = read(p.path(), LOCAL_REL);
        let mut first = true;
        HOOKS
            .remove_checked(p.path(), true, &mut || {
                if std::mem::take(&mut first) {
                    let mut v: Value = serde_json::from_str(&with_entry).unwrap();
                    v["mine"] = json!(1);
                    put(p.path(), LOCAL_REL, &v.to_string());
                }
            })
            .unwrap();
        assert_eq!(json_of(p.path()), json!({ "mine": 1 }));
    }

    #[test]
    fn a_hand_placed_entry_stays() {
        for cmd in [
            "SAIIFE_HOOK_TIMEOUT=150 saiife check --hook-exit --agent claude",
            "saiife check --hook-exit --agent claude",
        ] {
            let p = tempfile::tempdir().unwrap();
            let by_hand =
                json!({"matcher": "Bash", "hooks": [{"type": "command", "command": cmd}]});
            let text = json!({"hooks": {"PreToolUse": [by_hand]}}).to_string();
            put(p.path(), LOCAL_REL, &text);
            let kept = || json_of(p.path())["hooks"]["PreToolUse"][0] == by_hand;
            assert_eq!(state(p.path()).unwrap(), EntryState::Absent);
            assert_eq!(remove(p.path(), true).unwrap(), Change::Unchanged);
            install(p.path()).unwrap();
            assert!(kept());
            assert_eq!(state(p.path()).unwrap(), EntryState::Exact);
            // A repair.
            let edited = read(p.path(), LOCAL_REL).replace("\"timeout\": 150", "\"timeout\": 5");
            put(p.path(), LOCAL_REL, &edited);
            assert_eq!(state(p.path()).unwrap(), EntryState::Changed);
            install(p.path()).unwrap();
            assert_eq!(state(p.path()).unwrap(), EntryState::Exact);
            assert!(kept());
            remove(p.path(), true).unwrap();
            assert!(kept());
        }
    }

    #[test]
    fn two_copies_are_changed() {
        for second in [claude::MATCHER, "Bash"] {
            let p = tempfile::tempdir().unwrap();
            let v = json!({"hooks": {"PreToolUse": [
                group(),
                {"matcher": second, "hooks": [handler()]},
            ]}});
            put(p.path(), LOCAL_REL, &v.to_string());
            assert_eq!(state(p.path()).unwrap(), EntryState::Changed);
            install(p.path()).unwrap();
            assert_eq!(state(p.path()).unwrap(), EntryState::Exact);
        }
    }

    #[test]
    fn bad_json_is_left_alone() {
        let p = tempfile::tempdir().unwrap();
        for bad in ["{ // comment\n}", "[]", "{\"hooks\": {\"PreToolUse\": 1}}"] {
            put(p.path(), LOCAL_REL, bad);
            assert!(state(p.path()).is_err(), "{bad}");
            assert!(install(p.path()).is_err(), "{bad}");
            assert!(remove(p.path(), true).is_err(), "{bad}");
            assert_eq!(read(p.path(), LOCAL_REL), bad);
        }
    }

    /// A link could lead to a file git tracks.
    #[cfg(unix)]
    #[test]
    fn a_link_is_never_written_through() {
        let p = tempfile::tempdir().unwrap();
        put(p.path(), claude::SETTINGS_REL, "{}");
        std::os::unix::fs::symlink("settings.json", local(p.path())).unwrap();
        let e = install(p.path()).unwrap_err();
        assert!(e.to_string().contains("symlink"), "{e}");
        assert_eq!(read(p.path(), claude::SETTINGS_REL), "{}");
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=alice",
                "-c",
                "user.email=alice@example.com",
            ])
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    /// A temp folder by its real path, as `place` gives it back.
    fn dir() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let p = fs::canonicalize(t.path()).unwrap();
        (t, p)
    }

    fn repo() -> (tempfile::TempDir, PathBuf) {
        let (t, p) = dir();
        git(&p, &["init", "-q"]);
        (t, p)
    }

    #[test]
    fn place_takes_a_repository_root_and_a_plain_folder() {
        let (_t, p) = repo();
        assert_eq!(place(&p, None), Ok(p.clone()));
        let (_t, p) = dir();
        assert_eq!(place(&p, Some(Path::new("/nowhere"))), Ok(p.clone()));
        assert_eq!(fs::read_dir(&p).unwrap().count(), 0, "place writes nothing");
    }

    #[test]
    fn place_refuses_a_subfolder() {
        let (_t, p) = repo();
        fs::create_dir_all(p.join("a/b")).unwrap();
        assert_eq!(place(&p.join("a/b"), None), Err(Skip::Nested(p)));
    }

    // Windows, where there is no blocking entry: git takes no `\\?\` path.
    #[cfg(unix)]
    #[test]
    fn place_refuses_a_linked_worktree() {
        let (_t, p) = repo();
        git(&p, &["commit", "-q", "--allow-empty", "-m", "x"]);
        let (_t2, other) = dir();
        let wt = other.join("wt");
        git(&p, &["worktree", "add", "-q", wt.to_str().unwrap()]);
        assert_eq!(place(&wt, None), Err(Skip::LinkedWorktree));
    }

    #[test]
    fn place_refuses_another_git_file() {
        let (_t, p) = dir();
        fs::write(p.join(".git"), "gitdir: ../.git/modules/x\n").unwrap();
        assert_eq!(place(&p, None), Err(Skip::GitFile));
    }

    #[test]
    fn place_refuses_the_home_folder() {
        let (_t, p) = repo();
        assert_eq!(place(&p, Some(&p)), Err(Skip::Home));
    }

    #[cfg(unix)]
    #[test]
    fn place_refuses_what_another_user_owns() {
        // No test can give a file away; the root folder is not the tester's.
        if rustix::process::geteuid().is_root() || Path::new("/.git").exists() {
            return;
        }
        assert_eq!(
            place(Path::new("/"), None),
            Err(Skip::NotOwned(PathBuf::from("/")))
        );
    }

    #[test]
    fn place_refuses_a_tracked_file() {
        let (_t, p) = repo();
        put(&p, LOCAL_REL, "{}");
        git(&p, &["add", "-f", LOCAL_REL]);
        assert_eq!(place(&p, None), Err(Skip::Tracked));
    }

    #[test]
    fn place_refuses_when_git_does_not_answer() {
        let (_t, p) = repo();
        assert_eq!(
            git_says_with(OsStr::new("no-such-git"), &p, &["status"]),
            Err(Skip::NoGit)
        );
        // A git folder git cannot read.
        let (_t, p) = dir();
        fs::create_dir(p.join(".git")).unwrap();
        assert_eq!(place(&p, None), Err(Skip::NoGit));
    }

    #[cfg(unix)]
    #[test]
    fn place_a_claude_folder_that_leaves_the_project_is_an_error() {
        let (_t, p) = dir();
        let (_o, outside) = dir();
        std::os::unix::fs::symlink(&outside, p.join(".claude")).unwrap();
        let e = install(&p).unwrap_err();
        assert!(e.outside_target().is_some(), "{e}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn exclude_is_local() {
        let (_t, p) = repo();
        fs::write(p.join(".gitignore"), "target\n").unwrap();
        git(&p, &["add", "."]);
        git(&p, &["commit", "-q", "-m", "x"]);
        // The user's own last line may have no line end.
        put(&p, EXCLUDE_REL, "mine");
        make_ignored(&p).unwrap();
        make_ignored(&p).unwrap();
        assert_eq!(read(&p, EXCLUDE_REL), format!("mine\n{EXCLUDE_LINE}\n"));
        install(&p).unwrap();
        assert_eq!(git(&p, &["status", "--porcelain"]), "");
        assert_eq!(read(&p, ".gitignore"), "target\n");
        // Already ignored by the project: no line of saiife's.
        let (_t, p) = repo();
        fs::write(p.join(".gitignore"), ".claude/*.local.json\n").unwrap();
        let before = fs::read(p.join(EXCLUDE_REL)).ok();
        make_ignored(&p).unwrap();
        assert_eq!(fs::read(p.join(EXCLUDE_REL)).ok(), before);
        // No repository: nothing to do.
        let (_t, p) = dir();
        make_ignored(&p).unwrap();
        assert_eq!(fs::read_dir(&p).unwrap().count(), 0);
    }

    #[test]
    fn a_file_the_project_wants_tracked_is_refused() {
        let (_t, p) = repo();
        fs::write(p.join(".gitignore"), "!/.claude/settings.local.json\n").unwrap();
        for _ in 0..2 {
            assert_eq!(make_ignored(&p), Err(Skip::NotIgnored));
        }
        let lines = read(&p, EXCLUDE_REL);
        assert_eq!(lines.matches(EXCLUDE_LINE).count(), 1, "{lines}");
    }

    #[test]
    fn loaded_from_the_repository_root() {
        let (_t, p) = repo();
        git(&p, &["commit", "-q", "--allow-empty", "-m", "x"]);
        fs::create_dir_all(p.join("a/b")).unwrap();
        assert_eq!(loaded_from(&p), Some(p.clone()));
        assert_eq!(loaded_from(&p.join("a/b")), Some(p.clone()));
        #[cfg(unix)]
        {
            let (_t2, other) = dir();
            let wt = other.join("wt");
            git(&p, &["worktree", "add", "-q", wt.to_str().unwrap()]);
            assert_eq!(loaded_from(&wt), Some(p));
        }
        let (_t, plain) = dir();
        assert_eq!(loaded_from(&plain), Some(plain.clone()));
        // A submodule is not certain.
        fs::write(plain.join(".git"), "gitdir: ../.git/modules/x\n").unwrap();
        assert_eq!(loaded_from(&plain), None);
        assert_eq!(loaded_from(&plain.join("missing")), None);
    }

    #[test]
    fn maybe_there_also_in_a_broken_file() {
        let p = tempfile::tempdir().unwrap();
        assert!(!maybe_there(p.path()));
        put(p.path(), LOCAL_REL, "{ // mine\n}");
        assert!(!maybe_there(p.path()));
        put(
            p.path(),
            LOCAL_REL,
            "{ // saiife check --blocking-entry 150\n}",
        );
        assert!(maybe_there(p.path()));
        put(p.path(), LOCAL_REL, "{}");
        install(p.path()).unwrap();
        assert!(maybe_there(p.path()));
    }

    #[test]
    fn versions() {
        let s = Some(OsStr::new("s-1"));
        let run = |a: &str| running_version(Some(OsStr::new(a)), s, Some("s-1"));
        let good = "claude-code_2-1-346_harness";
        assert_eq!(run(good), Some(Version(2, 1, 346)));
        for (env, payload) in [
            (Some("s-2"), Some("s-1")),
            (Some(""), Some("s-1")),
            (Some(""), Some("")),
            (None, Some("s-1")),
            (Some("s-1"), None),
            (None, None),
        ] {
            let got = running_version(Some(OsStr::new(good)), env.map(OsStr::new), payload);
            assert_eq!(got, None, "{env:?} {payload:?}");
        }
        for bad in [
            "claude-code_2-1-346_agent",
            "claude-code/2.1.121/harness",
            "",
            "claude-code_2-1_harness",
            "claude-code_2-1-346-1_harness",
            "claude-code_2-1-+346_harness",
            "claude-code_2--346_harness",
            "claude-code_2-1-99999999999_harness",
            "other_2-1-346_harness",
            "claude-code_2-1-346_harness_x",
        ] {
            assert_eq!(run(bad), None, "{bad}");
        }
        assert_eq!(running_version(None, s, Some("s-1")), None);
        assert!(Version(2, 1, 294) < MIN_VERSION);
        assert!(Version(2, 1, 295) >= MIN_VERSION);
        assert!(Version(2, 2, 0) > MIN_VERSION);
        assert_eq!(MIN_VERSION.to_string(), "2.1.295");

        let out = parse_version_output;
        assert_eq!(out("2.1.346 (Claude Code)\n"), Some(Version(2, 1, 346)));
        for bad in [
            "",
            "\n",
            "Claude Code 2.1.346",
            "2.1",
            "2.1.346-beta",
            "v2.1.346",
        ] {
            assert_eq!(out(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_skip_has_a_text() {
        for s in [
            Skip::Nested("/home/dev/shop".into()),
            Skip::LinkedWorktree,
            Skip::GitFile,
            Skip::Home,
            Skip::NotOwned("/home/dev/shop".into()),
            Skip::Tracked,
            Skip::NoGit,
            Skip::NotIgnored,
        ] {
            let t = s.text();
            assert!(t.starts_with("Claude Code does not block here"), "{t}");
            assert!(t.ends_with('.'), "{t}");
        }
    }
}
