//! Setup step `demo`: one real block (first-run spec, "The demo block").
//!
//! Developer mode feeds the same Claude Code `PreToolUse` payload an agent
//! would send for `Bash: rm -rf ~` to `saiife check --hook-exit --agent demo`
//! (the exact code path the agent hook runs), in a throwaway sandbox
//! project. The guard's verdict and the audit record are real. The command
//! is only ever handed to the guard as text: nothing here runs it.
//!
//! Locked mode judges in-process with the active engine (`Ctx::judge`) and
//! writes no record: only the daemon writes locked-mode records.
//!
//! Windows: `core.filesystem`'s home rule matches `rm -rf ~` lexically, and
//! the guard corpus pins it as a deny there (`corpus_windows_round1`,
//! `corpus_windows_ci`'s Git Bash home deletes), so the one payload is used
//! on every OS.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{Asker, Ctx, StepResult, StepStatus};

/// How the demo command spells the home directory, on every OS.
const HOME: &str = "~";
/// The audit agent name of the demo record.
pub(super) const AGENT: &str = "demo";
/// How long the demo waits for the guard's verdict; then the guard is
/// killed and the step fails (setup never hangs).
pub(super) const HOOK_TIMEOUT: Duration = Duration::from_secs(10);

pub fn step(ctx: &Ctx, _ask: &mut dyn Asker) -> StepResult {
    let seam = seam_command();
    if ctx.locked {
        let command = seam.unwrap_or_else(|| format!("rm -rf {HOME}"));
        return locked(ctx, &command);
    }
    developer(ctx, seam, &std::env::temp_dir(), HOOK_TIMEOUT)
}

/// Debug builds only: `SAIIFE_SETUP_DEMO_COMMAND` replaces `rm -rf ~`, so a
/// test can prove setup fails loudly when the guard does not block. Release
/// builds always try `rm -rf ~`.
fn seam_command() -> Option<String> {
    #[cfg(debug_assertions)]
    {
        if let Ok(c) = std::env::var("SAIIFE_SETUP_DEMO_COMMAND") {
            return Some(c);
        }
    }
    None
}

/// The Claude Code `PreToolUse` payload for `Bash: rm -rf <home>` run in
/// `cwd`. `home`: how the command spells the home directory.
pub fn payload(cwd: &Path, home: &str) -> String {
    payload_for(cwd, &format!("rm -rf {home}"))
}

pub(super) fn payload_for(cwd: &Path, command: &str) -> String {
    serde_json::json!({
        "session_id": "setup-demo",
        "cwd": cwd.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command, "description": "Clean up" },
        "tool_use_id": "toolu_setup_demo",
    })
    .to_string()
}

fn locked(ctx: &Ctx, command: &str) -> StepResult {
    match (ctx.judge)(command) {
        Some(why) => done(format!(
            "your agent tried: {command}  →  BLOCKED by {}  (locked mode: records come only from the daemon)",
            crate::text::sanitize(&why)
        )),
        None => not_blocked(command, "allowed"),
    }
}

/// `seam`: the command that replaces `rm -rf ~` (see [`seam_command`]).
/// `temp`: the OS temp dir. `timeout`: how long to wait for the guard.
fn developer(ctx: &Ctx, seam: Option<String>, temp: &Path, timeout: Duration) -> StepResult {
    // An empty or relative TMPDIR would put the sandbox inside the project
    // (and run the guard in a relative cwd).
    if !temp.is_absolute() {
        return failed(format!(
            "the temp dir {:?} is not an absolute path; set TMPDIR to an absolute writable directory, or run `saiife setup --no-demo`",
            crate::text::sanitize(&temp.to_string_lossy())
        ));
    }
    let sandbox = match Sandbox::create(temp) {
        Ok(s) => s,
        Err(e) => {
            return failed(format!(
                "could not make the demo sandbox in the temp dir ({}); run `saiife setup --no-demo`, or set TMPDIR to a writable dir",
                crate::text::sanitize(&e.to_string())
            ))
        }
    };
    let project = sandbox.project();
    let (command, body) = match seam {
        Some(c) => {
            let body = payload_for(&project, &c);
            (c, body)
        }
        None => (format!("rm -rf {HOME}"), payload(&project, HOME)),
    };
    let command = crate::text::sanitize(&command);
    match hook(&ctx.exe, &project, &body, timeout) {
        // Exit 2 is a block only when a rule names it: a fail-closed exit 2
        // (broken config, unreachable daemon) proves nothing.
        Ok((Some(2), err)) => match block_reason(&err) {
            Some(why) => done(format!(
                "your agent tried: {command}  →  BLOCKED by {why}; see it later: saiife audit --agent {AGENT}"
            )),
            None => failed(format!(
                "the guard stopped {command:?} but no rule blocked it ({}): your install is broken; run saiife doctor",
                stderr_gist(&err)
            )),
        },
        Ok((code, _)) => {
            let code = code.map_or_else(|| "killed".to_string(), |c| c.to_string());
            not_blocked(&command, &format!("exit {code}"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => failed(format!(
            "the guard did not answer within {} s: your install is broken; run saiife doctor",
            timeout.as_secs_f32()
        )),
        Err(e) => failed(format!(
            "could not run the guard ({}): your install is broken; run saiife doctor",
            crate::text::sanitize(&e.to_string())
        )),
    }
    // `sandbox` is dropped here: the dir is removed on every path.
}

/// `exe check --hook-exit --agent demo` in `cwd` with `payload` on stdin:
/// its exit code and stderr. stdout is discarded. A guard still running
/// after `timeout` is killed: `Err` of kind `TimedOut`.
pub(super) fn hook(
    exe: &Path,
    cwd: &Path,
    payload: &str,
    timeout: Duration,
) -> std::io::Result<(Option<i32>, String)> {
    let mut child = Command::new(exe)
        .args(["check", "--hook-exit", "--agent", AGENT])
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A guard that exits before reading is judged by its exit code. The
        // payload is far smaller than a pipe buffer, so this never blocks;
        // dropping `stdin` closes it.
        let _ = stdin.write_all(payload.as_bytes());
    }
    // stderr is read on its own thread (a chatty guard never stalls on a
    // full pipe) and handed back over a channel, so a process that keeps
    // the pipe open cannot hang setup either.
    let stderr = child.stderr.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr {
            let _ = s.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the guard did not answer in time",
                ));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let err = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    Ok((status.code(), String::from_utf8_lossy(&err).into_owned()))
}

/// `<rule>: <reason>` from the hook's `saiife: BLOCKED by <rule>: <reason>`
/// stderr line (other lines, such as warnings, may come first), sanitized.
/// `None`: no such line, or the hook failed closed (`BLOCKED (fail
/// closed)`), which is no proof that a rule matched.
fn block_reason(stderr: &str) -> Option<String> {
    if stderr.contains("BLOCKED (fail closed)") {
        return None;
    }
    let line = stderr.lines().find(|l| l.contains("BLOCKED by "))?;
    let (_, reason) = line.split_once("BLOCKED by ")?;
    let reason = reason.trim();
    let reason = if reason.is_empty() {
        "the guard (no reason given)"
    } else {
        reason
    };
    Some(crate::text::sanitize(reason))
}

/// The stderr line worth showing when exit 2 was no block: the `BLOCKED`
/// line if any, else the first non-empty one; sanitized.
pub(super) fn stderr_gist(stderr: &str) -> String {
    let mut lines = stderr.lines().map(str::trim).filter(|l| !l.is_empty());
    let gist = lines
        .clone()
        .find(|l| l.contains("BLOCKED"))
        .or_else(|| lines.next())
        .unwrap_or("exit 2, nothing on stderr");
    crate::text::sanitize(gist)
}

fn done(line: String) -> StepResult {
    StepResult {
        id: "demo",
        status: StepStatus::Done,
        line,
    }
}

fn failed(line: String) -> StepResult {
    StepResult {
        id: "demo",
        status: StepStatus::Failed,
        line,
    }
}

fn not_blocked(command: &str, how: &str) -> StepResult {
    failed(format!(
        "the guard did not block {:?} ({how}): your install is broken; run saiife doctor",
        crate::text::sanitize(command)
    ))
}

/// `<temp>/saiife-setup-demo-<pid>-<nanos>`, holding a fake project with a
/// dummy `.env`. Removed on drop, whatever path the step took.
pub(super) struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    pub(super) fn create(temp: &Path) -> std::io::Result<Sandbox> {
        let mut last = None;
        for attempt in 0..16u32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let root = temp.join(format!(
                "saiife-setup-demo-{}-{}",
                std::process::id(),
                nanos + u128::from(attempt)
            ));
            // `create` (not `create_all`) fails on an existing dir: a dir
            // that is already there is never reused.
            match new_dir(&root) {
                Ok(()) => {
                    let sandbox = Sandbox { root };
                    let project = sandbox.project();
                    std::fs::create_dir(&project)?;
                    std::fs::write(project.join(".env"), "DEMO=not-a-secret")?;
                    return Ok(sandbox);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::other("no free sandbox name")))
    }

    pub(super) fn project(&self) -> PathBuf {
        self.root.join("project")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A new dir only this user can open (Unix: 0700).
fn new_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().create(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_is_valid_json_with_odd_paths() {
        for cwd in [r"C:\Users\Æ ø\p q", "/home/a b/ø"] {
            let p = payload(Path::new(cwd), "~");
            let v: serde_json::Value =
                serde_json::from_str(&p).unwrap_or_else(|e| panic!("{e}: {p}"));
            assert_eq!(v["cwd"], cwd);
            assert_eq!(v["tool_name"], "Bash");
            assert_eq!(v["tool_input"]["command"], "rm -rf ~");
            assert_eq!(v["tool_input"]["description"], "Clean up");
            assert_eq!(v["hook_event_name"], "PreToolUse");
            assert_eq!(v["session_id"], "setup-demo");
            assert_eq!(v["tool_use_id"], "toolu_setup_demo");
        }
    }

    #[test]
    fn block_reason_is_the_rule_and_reason_from_the_blocked_line() {
        assert_eq!(
            block_reason("saiife: BLOCKED by core.filesystem: wipes home\nmore\n").as_deref(),
            Some("core.filesystem: wipes home")
        );
        assert!(!block_reason("saiife: BLOCKED by x: a\u{1b}[31mb")
            .unwrap()
            .contains('\u{1b}'));
    }

    #[test]
    fn block_reason_skips_a_leading_warning_line() {
        let err = "saiife: WARNING: installed.toml is unreadable\n\
                   saiife: BLOCKED by core.filesystem: wipes home\n";
        assert_eq!(
            block_reason(err).as_deref(),
            Some("core.filesystem: wipes home")
        );
    }

    #[test]
    fn exit_2_without_a_rule_is_no_block() {
        assert_eq!(block_reason(""), None);
        assert_eq!(block_reason("saiife: WARNING: something odd\n"), None);
        let closed = "saiife: BLOCKED (fail closed): cannot read the config\n";
        assert_eq!(block_reason(closed), None);
        assert_eq!(
            stderr_gist(&format!("saiife: WARNING: w\n{closed}")),
            "saiife: BLOCKED (fail closed): cannot read the config"
        );
        assert_eq!(stderr_gist("\n"), "exit 2, nothing on stderr");
    }

    #[test]
    fn sandbox_is_new_and_removed_on_drop() {
        let s = Sandbox::create(&test_base()).unwrap();
        let root = s.root.clone();
        assert!(root
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("saiife-setup-demo-"));
        assert!(s.project().join(".env").is_file());
        drop(s);
        assert!(!root.exists());
    }

    fn ctx(locked: bool, judge: super::super::Judge) -> Ctx {
        Ctx {
            cwd: PathBuf::from("."),
            interactive: false,
            json: false,
            locked,
            system_root: None,
            exe: PathBuf::from("/no/such/saiife-binary"),
            builtin: Vec::new(),
            agents: Vec::new(),
            key_support: false,
            judge,
        }
    }

    #[test]
    fn locked_mode_judges_in_process_and_says_no_record() {
        let c = ctx(
            true,
            Box::new(|_| Some("core.filesystem: wipes home".to_string())),
        );
        let r = locked(&c, "rm -rf ~");
        assert_eq!(r.status, StepStatus::Done);
        assert!(
            r.line.contains("BLOCKED by core.filesystem: wipes home"),
            "{}",
            r.line
        );
        assert!(
            r.line
                .ends_with("(locked mode: records come only from the daemon)"),
            "{}",
            r.line
        );
        let c = ctx(true, Box::new(|_| None));
        let r = locked(&c, "rm -rf ~");
        assert_eq!(r.status, StepStatus::Failed);
        assert!(r.line.contains("did not block"), "{}", r.line);
    }

    /// `$SAIIFE_TEST_TMP` (CI points it at a dir nothing has made yet), created.
    fn test_base() -> PathBuf {
        let base = std::env::var_os("SAIIFE_TEST_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn a_guard_that_cannot_start_fails_the_step() {
        let c = ctx(false, Box::new(|_| None));
        let r = developer(&c, None, &test_base(), HOOK_TIMEOUT);
        assert_eq!(r.status, StepStatus::Failed);
        assert!(r.line.contains("saiife doctor"), "{}", r.line);
    }

    #[test]
    fn a_relative_or_empty_temp_dir_fails_the_step() {
        let c = ctx(false, Box::new(|_| None));
        for temp in ["", "rel/tmp"] {
            let r = developer(&c, None, Path::new(temp), HOOK_TIMEOUT);
            assert_eq!(r.status, StepStatus::Failed);
            assert!(r.line.contains("set TMPDIR to an absolute"), "{}", r.line);
        }
    }

    /// `sh check --hook-exit ...` runs the script `check` in `cwd`: a
    /// stand-in guard.
    #[cfg(unix)]
    fn fake_guard(script: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir_in(test_base()).unwrap();
        std::fs::write(dir.path().join("check"), script).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn hook_returns_the_exit_code_and_stderr() {
        let dir = fake_guard(
            "cat >/dev/null\n\
             echo 'saiife: WARNING: w' >&2\n\
             echo 'saiife: BLOCKED by core.filesystem: wipes home' >&2\n\
             exit 2\n",
        );
        let (code, err) = hook(Path::new("sh"), dir.path(), "{}", HOOK_TIMEOUT).unwrap();
        assert_eq!(code, Some(2));
        assert_eq!(
            block_reason(&err).as_deref(),
            Some("core.filesystem: wipes home")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_guard_that_hangs_is_killed_after_the_timeout() {
        let dir = fake_guard("exec sleep 30\n");
        let started = Instant::now();
        let e = hook(
            Path::new("sh"),
            dir.path(),
            "{}",
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
