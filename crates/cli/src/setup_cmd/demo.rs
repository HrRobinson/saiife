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

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{Asker, Ctx, StepResult, StepStatus};

/// How the demo command spells the home directory, on every OS.
const HOME: &str = "~";
/// The audit agent name of the demo record.
const AGENT: &str = "demo";

pub fn step(ctx: &Ctx, _ask: &mut dyn Asker) -> StepResult {
    let seam = seam_command();
    if ctx.locked {
        let command = seam.unwrap_or_else(|| format!("rm -rf {HOME}"));
        return locked(ctx, &command);
    }
    developer(ctx, seam)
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

fn payload_for(cwd: &Path, command: &str) -> String {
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
fn developer(ctx: &Ctx, seam: Option<String>) -> StepResult {
    let sandbox = match Sandbox::create(&std::env::temp_dir()) {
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
    match hook(&ctx.exe, &project, &body) {
        Ok((Some(2), err)) => done(format!(
            "your agent tried: {command}  →  BLOCKED by {}; see it later: saiife audit --agent {AGENT}",
            block_reason(&err)
        )),
        Ok((code, _)) => {
            let code = code.map_or_else(|| "killed".to_string(), |c| c.to_string());
            not_blocked(&command, &format!("exit {code}"))
        }
        Err(e) => failed(format!(
            "could not run the guard ({}): your install is broken; run saiife doctor",
            crate::text::sanitize(&e.to_string())
        )),
    }
    // `sandbox` is dropped here: the dir is removed on every path.
}

/// `exe check --hook-exit --agent demo` in `cwd` with `payload` on stdin:
/// its exit code and stderr. stdout is discarded.
fn hook(exe: &Path, cwd: &Path, payload: &str) -> std::io::Result<(Option<i32>, String)> {
    let mut child = Command::new(exe)
        .args(["check", "--hook-exit", "--agent", AGENT])
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A guard that exits before reading is judged by its exit code.
        let _ = stdin.write_all(payload.as_bytes());
    }
    let out = child.wait_with_output()?;
    Ok((out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned()))
}

/// `<rule>: <reason>` from the hook's first stderr line
/// (`saiife: BLOCKED by <rule>: <reason>`), sanitized.
fn block_reason(stderr: &str) -> String {
    let first = stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let first = first.trim();
    let first = first.strip_prefix("saiife: ").unwrap_or(first);
    let first = first.strip_prefix("BLOCKED by ").unwrap_or(first);
    let first = if first.is_empty() {
        "the guard (no reason given)"
    } else {
        first
    };
    crate::text::sanitize(first)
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
struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn create(temp: &Path) -> std::io::Result<Sandbox> {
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

    fn project(&self) -> PathBuf {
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
    fn block_reason_is_the_rule_and_reason_from_the_first_line() {
        assert_eq!(
            block_reason("saiife: BLOCKED by core.filesystem: wipes home\nmore\n"),
            "core.filesystem: wipes home"
        );
        assert_eq!(block_reason(""), "the guard (no reason given)");
        assert!(!block_reason("saiife: BLOCKED by x: a\u{1b}[31mb").contains('\u{1b}'));
    }

    #[test]
    fn sandbox_is_new_and_removed_on_drop() {
        let base = std::env::var_os("SAIIFE_TEST_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let s = Sandbox::create(&base).unwrap();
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
        let c = ctx(true, Box::new(|_| Some("core.filesystem: wipes home".to_string())));
        let r = locked(&c, "rm -rf ~");
        assert_eq!(r.status, StepStatus::Done);
        assert!(
            r.line.contains("BLOCKED by core.filesystem: wipes home"),
            "{}",
            r.line
        );
        assert!(
            r.line.ends_with("(locked mode: records come only from the daemon)"),
            "{}",
            r.line
        );
        let c = ctx(true, Box::new(|_| None));
        let r = locked(&c, "rm -rf ~");
        assert_eq!(r.status, StepStatus::Failed);
        assert!(r.line.contains("did not block"), "{}", r.line);
    }

    #[test]
    fn a_guard_that_cannot_start_fails_the_step() {
        let c = ctx(false, Box::new(|_| None));
        let r = developer(&c, None);
        assert_eq!(r.status, StepStatus::Failed);
        assert!(r.line.contains("saiife doctor"), "{}", r.line);
    }
}
