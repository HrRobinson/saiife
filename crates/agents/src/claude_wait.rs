//! Whether the Claude Code hook may wait for a phone approval.
//!
//! The hook's entry sets `SAIIFE_HOOK_TIMEOUT=<n>` in front of the command
//! (off Windows), but the variable can also be inherited (an exported
//! shell variable, a settings `env`). A hook that waits under an entry with
//! a shorter timeout is killed by Claude Code, and the tool then runs. So
//! the hook waits only when every source of hooks Claude Code may use was
//! read and covers the wait; any doubt means no wait (the plain deny).
//! Linux only: elsewhere the ancestor processes are not read, so the answer
//! is always no (the caller does not even ask there).
//!
//! Checked: the settings files from the hook's folder and from the project
//! root up, of a linked worktree's main checkout, and of the user; that no
//! managed settings exist (files, the server-managed cache; on WSL the
//! Windows policy cannot be read, so never a wait);
//! that no plugin is enabled in those files, named by
//! `CLAUDE_CODE_PLUGIN_DIRS`, in a `skills` folder or synced from the
//! account; and that Claude Code (the ancestor process `CLAUDE_PID`) and the
//! other ancestors were started without flags that add settings or plugins.
//! A `.git` file that is not a linked worktree's means no wait: submodules
//! and repositories with a separate git folder never wait.
//!
//! Known gaps (not checked here):
//! - hooks declared in agent or skill frontmatter;
//! - a session started before a later `saiife init` (it may still run the
//!   entry it loaded at start while the file now says more);
//! - a folder added during the session (`/add-dir`), whose settings can
//!   enable plugins.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::{claude_blocking, Agent};

/// One settings file as read: its path and its text, `Ok(None)` when it
/// does not exist, or why it could not be read.
pub type SettingsRead = (PathBuf, Result<Option<String>, String>);

/// An ancestor process of the hook.
#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    /// Its command line.
    pub argv: Vec<String>,
    /// Whether its command line may be a rewritten process title, so that
    /// its real arguments cannot be seen.
    pub hidden: bool,
}

/// The hook's ancestor processes, nearest first, or why they could not be
/// read.
pub type Chain = Result<Vec<Proc>, String>;

/// A settings file larger than this is not read (no wait).
pub const MAX_SETTINGS_BYTES: u64 = 1 << 20;

/// How many ancestor processes are checked for flags that add settings or
/// plugins.
pub const MAX_ANCESTORS: usize = 8;

/// A folder with more entries than this is not looked through (no wait).
pub const MAX_LISTED: usize = 1000;

/// Everything the check reads, gathered by [`hook_covers_timeout`] (tests
/// build it by hand).
pub struct Sources<'a> {
    /// The hook input's `cwd`.
    pub hook_cwd: &'a Path,
    /// `CLAUDE_PROJECT_DIR`, as the hook sees it.
    pub project_dir: Option<&'a OsStr>,
    /// The hook process's own current folder.
    pub process_cwd: Option<&'a Path>,
    /// The user's home folder.
    pub home: Option<&'a Path>,
    /// `CLAUDE_CONFIG_DIR`, when set.
    pub config_dir: Option<&'a Path>,
    /// Claude Code's managed-settings directories.
    pub managed_dirs: &'a [PathBuf],
    /// The highest folder the upward walks read (tests); `None`: `/`.
    pub top: Option<&'a Path>,
    /// The ancestor processes.
    pub ancestors: &'a dyn Fn() -> Chain,
    /// `CLAUDE_PID`: Claude Code's own process id.
    pub claude_pid: Option<&'a OsStr>,
    /// `CLAUDE_CODE_PLUGIN_DIRS`.
    pub plugin_dirs: Option<&'a OsStr>,
    /// The file naming the kernel release (WSL is told by it).
    pub osrelease: &'a Path,
}

/// Whether a hook that sees `SAIIFE_HOOK_TIMEOUT=n` may wait. All of:
/// - the project root (`CLAUDE_PROJECT_DIR`, else the process's own
///   folder) and the hook's `cwd` are absolute and canonical, and the
///   `cwd` is at or under the root;
/// - no managed settings are present ([`managed_present`],
///   `remote_settings_empty`) and this is not WSL;
/// - every settings file from the `cwd`, from the root and from the main
///   checkout of a linked worktree (`main_checkouts`) up to `/`, and the
///   user settings (home and `CLAUDE_CONFIG_DIR`) is read and covers the
///   wait ([`entries_cover_timeout`]);
/// - no plugin comes from outside the settings: `CLAUDE_CODE_PLUGIN_DIRS`,
///   a `skills` folder (`no_skill_plugin`), the account
///   (`no_synced_plugin`);
/// - the ancestor processes could be read, `CLAUDE_PID` is one of them with
///   its real arguments visible, and none was started with a flag that adds
///   settings or plugins (`is_source_flag`).
pub fn may_wait(n: u64, s: &Sources) -> bool {
    let root_raw = match s.project_dir.filter(|v| !v.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => match s.process_cwd {
            Some(c) => c.to_path_buf(),
            None => return false,
        },
    };
    if !root_raw.is_absolute() || !s.hook_cwd.is_absolute() {
        return false;
    }
    let (Ok(root), Ok(cwd)) = (
        std::fs::canonicalize(&root_raw),
        std::fs::canonicalize(s.hook_cwd),
    ) else {
        return false;
    };
    if !cwd.starts_with(&root) {
        return false;
    }
    if managed_present(s.managed_dirs)
        || !is_not_wsl(s.osrelease)
        || s.plugin_dirs.is_some_and(|v| !v.is_empty())
    {
        return false;
    }
    let Some(checkouts) = main_checkouts(&[&root, &cwd], s.top) else {
        return false;
    };
    let mut starts = vec![s.hook_cwd, &cwd, &root_raw, &root];
    starts.extend(checkouts.iter().map(PathBuf::as_path));
    let files = read_hook_settings(&starts, s.top, s.home, s.config_dir);
    if !entries_cover_timeout(n, &files) {
        return false;
    }
    let mut user: Vec<PathBuf> = s.home.iter().map(|h| h.join(".claude")).collect();
    user.extend(s.config_dir.map(Path::to_path_buf));
    let walked = folders_up(&starts, s.top);
    let user_clean =
        |d: &PathBuf| remote_settings_empty(d) && no_synced_plugin(d) && no_skill_plugin(d);
    if !user.iter().all(user_clean) || !walked.iter().all(|d| no_skill_plugin(&d.join(".claude"))) {
        return false;
    }
    let Some(pid) = s.claude_pid.and_then(|p| p.to_str()?.parse::<u32>().ok()) else {
        return false;
    };
    (s.ancestors)().is_ok_and(|chain| {
        chain.iter().any(|p| p.pid == pid && !p.hidden)
            && !chain
                .iter()
                .flat_map(|p| &p.argv)
                .any(|a| is_source_flag(a))
    })
}

/// [`may_wait`] over this machine: `CLAUDE_PROJECT_DIR`, the process's
/// folder, the home folder, `CLAUDE_CONFIG_DIR`, the managed directories
/// and the real ancestor processes.
pub fn hook_covers_timeout(n: u64, hook_cwd: &Path) -> bool {
    let project_dir = std::env::var_os("CLAUDE_PROJECT_DIR");
    let process_cwd = std::env::current_dir().ok();
    let home = saiife_win::profile::home_dir();
    let config_dir = std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let managed = crate::claude::managed_dirs();
    let claude_pid = std::env::var_os("CLAUDE_PID");
    let plugin_dirs = std::env::var_os("CLAUDE_CODE_PLUGIN_DIRS");
    may_wait(
        n,
        &Sources {
            hook_cwd,
            project_dir: project_dir.as_deref(),
            process_cwd: process_cwd.as_deref(),
            home: home.as_deref(),
            config_dir: config_dir.as_deref(),
            managed_dirs: &managed,
            top: None,
            ancestors: &process_chain,
            claude_pid: claude_pid.as_deref(),
            plugin_dirs: plugin_dirs.as_deref(),
            osrelease: Path::new("/proc/sys/kernel/osrelease"),
        },
    )
}

/// Whether an argument starts Claude Code with more settings or plugins
/// than the files say. An argument that holds a whole command line
/// (`sh -c`) is split first. `--setting-sources` only leaves out files read here.
fn is_source_flag(arg: &str) -> bool {
    arg.split_whitespace().any(|w| {
        w.starts_with("--plugin-")
            || w.starts_with("--managed-settings")
            || ["--settings", "--agents", "--add-dir"].iter().any(|f| {
                w.strip_prefix(f)
                    .is_some_and(|r| r.is_empty() || r.starts_with('='))
            })
    })
}

/// The entries of folder `dir` (none when it does not exist). `None` when it
/// cannot be listed or has more than [`MAX_LISTED`] entries.
fn list(dir: &Path) -> Option<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut out = Vec::new();
    for e in entries {
        if out.len() == MAX_LISTED {
            return None;
        }
        out.push(e.ok()?.path());
    }
    Some(out)
}

/// Whether nothing in `claude_dir/skills` is a plugin (a plugin there loads
/// without an `enabledPlugins` entry). A plain file there is none.
fn no_skill_plugin(claude_dir: &Path) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let plain = |skill: &PathBuf| {
        std::fs::symlink_metadata(skill.join(".claude-plugin"))
            .is_err_and(|e| matches!(e.kind(), NotFound | NotADirectory))
    };
    list(&claude_dir.join("skills")).is_some_and(|skills| skills.iter().all(plain))
}

/// Whether the user folder `claude_dir` holds no plugin synced from the
/// account: `plugins/synced/<account>/<plugin>`, dot names ignored.
fn no_synced_plugin(claude_dir: &Path) -> bool {
    let visible = |dir: &Path| {
        let mut l = list(dir)?;
        l.retain(|p| {
            !p.file_name()
                .is_some_and(|n| n.as_encoded_bytes().starts_with(b"."))
        });
        Some(l)
    };
    visible(&claude_dir.join("plugins/synced")).is_some_and(|accounts| {
        accounts
            .iter()
            .all(|a| visible(a).is_some_and(|plugins| plugins.is_empty()))
    })
}

/// Whether the user folder's cache of server-managed settings is absent or
/// an empty object.
fn remote_settings_empty(claude_dir: &Path) -> bool {
    match read_settings(&claude_dir.join("remote-settings.json")) {
        Ok(None) => true,
        Ok(Some(t)) => serde_json::from_str::<Value>(&t)
            .is_ok_and(|v| v.as_object().is_some_and(|o| o.is_empty())),
        Err(_) => false,
    }
}

/// Whether the kernel release in `osrelease` is known and not WSL's.
fn is_not_wsl(osrelease: &Path) -> bool {
    matches!(read_settings(osrelease),
        Ok(Some(t)) if !t.to_ascii_lowercase().contains("microsoft"))
}

/// The main checkouts of the linked worktrees at or above `starts` (Claude
/// Code reads `settings.local.json` there). `None` when a `.git` is neither
/// a folder nor a worktree's file that resolves.
fn main_checkouts(starts: &[&Path], top: Option<&Path>) -> Option<Vec<PathBuf>> {
    let mut out = Vec::new();
    for dir in folders_up(starts, top) {
        match std::fs::symlink_metadata(dir.join(".git")) {
            Ok(m) if m.is_dir() => {}
            Ok(m) if m.is_file() => out.push(main_checkout(&dir)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    Some(out)
}

/// The main checkout of the linked worktree `dir`: its `.git` file names the
/// git folder, whose `commondir` names the main checkout's `.git` folder.
/// `None` for anything else (a submodule, a bare repository).
pub(crate) fn main_checkout(dir: &Path) -> Option<PathBuf> {
    let line = |file: &Path| {
        let text = read_settings(file).ok()??;
        let line = text.trim_end_matches(['\r', '\n']);
        (!line.is_empty() && !line.contains('\n')).then(|| line.to_string())
    };
    let pointer = line(&dir.join(".git"))?;
    let target = pointer.strip_prefix("gitdir: ").filter(|t| !t.is_empty())?;
    let gitdir = std::fs::canonicalize(dir.join(target)).ok()?;
    let common = std::fs::canonicalize(gitdir.join(line(&gitdir.join("commondir"))?)).ok()?;
    if common.file_name()? != ".git" || !common.is_dir() {
        return None;
    }
    Some(common.parent()?.to_path_buf())
}

/// Whether an administrator or an organisation manages Claude Code on this
/// machine, or that cannot be ruled out: managed-settings files, the cached
/// settings of the claude.ai console, and on macOS a configuration profile
/// for the machine or for the user, whose name `user` looks up.
pub fn managed_machine(user: impl FnOnce() -> Option<String>) -> bool {
    let home = saiife_win::profile::home_dir().map(|h| h.join(".claude"));
    let config_dir = std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    managed_present(&crate::claude::managed_dirs())
        || home.is_none()
        || home
            .iter()
            .chain(&config_dir)
            .any(|d| !remote_settings_empty(d))
        || (cfg!(target_os = "macos")
            && macos_profile_present(&crate::claude::profiles_dir(), user))
}

/// Whether `dir` (`/Library/Managed Preferences`) holds a Claude Code profile
/// for the machine or for the user. Present, or not certain to be absent, is
/// yes.
///
/// `user` asks the directory service, which can take seconds, so it runs only
/// when some user's folder has such a profile. Without one no name could make
/// the answer yes. A name that is not known then is yes.
pub fn macos_profile_present(dir: &Path, user: impl FnOnce() -> Option<String>) -> bool {
    use std::io::ErrorKind::NotFound;
    const PLIST: &str = "com.anthropic.claudecode.plist";
    let there = |p: PathBuf| !std::fs::symlink_metadata(p).is_err_and(|e| e.kind() == NotFound);
    if there(dir.join(PLIST)) {
        return true;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return e.kind() != NotFound,
    };
    let mut for_someone = false;
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        // The other profiles are files, in which nothing can be.
        let is_file = entry.file_type().is_ok_and(|t| t.is_file());
        for_someone |= !is_file && there(entry.path().join(PLIST));
    }
    if !for_someone {
        return false;
    }
    match user().filter(|u| !u.is_empty() && !u.contains('/')) {
        Some(user) => there(dir.join(user).join(PLIST)),
        None => true,
    }
}

/// Linux that is not WSL (a Windows policy can apply there and cannot be
/// read), or macOS.
pub fn blocking_platform() -> bool {
    cfg!(target_os = "macos")
        || (cfg!(target_os = "linux") && is_not_wsl(Path::new("/proc/sys/kernel/osrelease")))
}

/// Whether managed settings are present (or cannot be ruled out) in any of
/// `dirs`: a `managed-settings.json`, or a `managed-settings.d` with
/// anything in it. They are not read as covering the wait.
pub fn managed_present(dirs: &[PathBuf]) -> bool {
    for dir in dirs {
        match std::fs::symlink_metadata(dir.join("managed-settings.json")) {
            Ok(_) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
        match std::fs::read_dir(dir.join("managed-settings.d")) {
            Ok(mut rd) => {
                if rd.next().is_some() {
                    return true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}

/// Whether every hook source in `files` covers a wait under hook timeout
/// `n`. Pure. True only when at least one saiife handler is found and:
/// - every file was read and is a settings object;
/// - no file enables a plugin (`enabledPlugins` with any value but
///   `false`; any other shape is doubt too);
/// - `hooks`, `PreToolUse`, each group and its `hooks` have the right
///   shape;
/// - every `PreToolUse` handler that mentions saiife anywhere (case
///   ignored) is exactly the entry `saiife init` writes for `n`
///   ([`is_canonical`]), or exactly the personal blocking entry, whose own
///   timeout is long enough. Handlers that do not mention saiife are ignored,
///   and so is the exact path check ([`crate::claude_path`]), which never waits.
pub fn entries_cover_timeout(n: u64, files: &[SettingsRead]) -> bool {
    let mut found = false;
    for (_, read) in files {
        let text = match read {
            Ok(None) => continue,
            Ok(Some(t)) => t,
            Err(_) => return false,
        };
        let Ok(Value::Object(v)) = serde_json::from_str::<Value>(text) else {
            return false;
        };
        if let Some(p) = v.get("enabledPlugins") {
            let Some(p) = p.as_object() else {
                return false;
            };
            if p.values().any(|on| on != &Value::Bool(false)) {
                return false;
            }
        }
        let Some(hooks) = v.get("hooks") else {
            continue;
        };
        let Some(hooks) = hooks.as_object() else {
            return false;
        };
        let Some(groups) = hooks.get("PreToolUse") else {
            continue;
        };
        let Some(groups) = groups.as_array() else {
            return false;
        };
        for g in groups {
            let Some(g) = g.as_object() else {
                return false;
            };
            let Some(handlers) = g.get("hooks") else {
                continue;
            };
            let Some(handlers) = handlers.as_array() else {
                return false;
            };
            for h in handlers {
                if !h.to_string().to_ascii_lowercase().contains("saiife")
                    || crate::claude_path::is_exact(h)
                {
                    continue;
                }
                let blocking = *h == claude_blocking::handler();
                if !(is_canonical(h, n) || blocking && claude_blocking::TIMEOUT_SECS >= n) {
                    return false;
                }
                found = true;
            }
        }
    }
    found
}

/// Whether `h` is exactly the entry `saiife init` writes off Windows for
/// timeout `n`: only `type: "command"`, `command`
/// `SAIIFE_HOOK_TIMEOUT=<n> saiife check --hook-exit --agent claude` and an
/// integer `timeout` of at least `n` (shell form: no `args`).
pub fn is_canonical(h: &Value, n: u64) -> bool {
    let Some(o) = h.as_object() else {
        return false;
    };
    let want = format!("SAIIFE_HOOK_TIMEOUT={n} {}", Agent::Claude.hook_command());
    o.keys()
        .all(|k| matches!(k.as_str(), "type" | "command" | "timeout"))
        && o.get("type").and_then(Value::as_str) == Some("command")
        && o.get("command").and_then(Value::as_str) == Some(want.as_str())
        && o.get("timeout")
            .and_then(Value::as_u64)
            .is_some_and(|t| t >= n)
}

/// Each absolute folder of `starts` and every folder above it, up to and
/// including `top` (`None`: `/`).
fn folders_up(starts: &[&Path], top: Option<&Path>) -> Vec<PathBuf> {
    let tops: Vec<PathBuf> = top
        .into_iter()
        .flat_map(|t| {
            [
                t.to_path_buf(),
                std::fs::canonicalize(t).unwrap_or_default(),
            ]
        })
        .collect();
    let mut out: Vec<PathBuf> = Vec::new();
    for start in starts.iter().filter(|s| s.is_absolute()) {
        for dir in start.ancestors() {
            if !out.iter().any(|d| d == dir) {
                out.push(dir.to_path_buf());
            }
            if tops.iter().any(|t| t == dir) {
                break;
            }
        }
    }
    out
}

/// The settings files that can hold a hook for a call: `.claude/settings.json`
/// and `.claude/settings.local.json` in each of `starts` and every folder
/// above it (up to and including `top`; `None`: `/`), then the user
/// settings in `home` and `config_dir`. Each path once. A start that is not
/// absolute or an unknown `home` is an error entry.
pub fn read_hook_settings(
    starts: &[&Path],
    top: Option<&Path>,
    home: Option<&Path>,
    config_dir: Option<&Path>,
) -> Vec<SettingsRead> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |f: PathBuf, out: &mut Vec<SettingsRead>| {
        if seen.insert(f.clone()) {
            let r = read_settings(&f);
            out.push((f, r));
        }
    };
    for start in starts {
        if !start.is_absolute() {
            out.push((
                start.to_path_buf(),
                Err("the folder is not absolute".into()),
            ));
        }
    }
    for dir in folders_up(starts, top) {
        add(dir.join(".claude/settings.json"), &mut out);
        add(dir.join(".claude/settings.local.json"), &mut out);
    }
    match home {
        Some(h) => add(h.join(".claude/settings.json"), &mut out),
        None => out.push((PathBuf::from("~"), Err("no home folder".into()))),
    }
    if let Some(c) = config_dir {
        add(c.join("settings.json"), &mut out);
    }
    out
}

/// A settings file's text, bounded: `Ok(None)` when it does not exist; an
/// error for anything but a regular file (after symlinks), a file over
/// [`MAX_SETTINGS_BYTES`] or text that is not UTF-8. Opened non-blocking,
/// so a FIFO swapped in cannot stall the read.
fn read_settings(path: &Path) -> Result<Option<String>, String> {
    match std::fs::metadata(path) {
        Ok(m) if !m.is_file() => return Err("not a regular file".into()),
        Ok(m) if m.len() > MAX_SETTINGS_BYTES => return Err("too large".into()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let f = opts.open(path).map_err(|e| e.to_string())?;
    if !f.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("not a regular file".into());
    }
    let mut buf = Vec::new();
    f.take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_SETTINGS_BYTES {
        return Err("too large".into());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "not UTF-8".into())
}

/// Up to [`MAX_ANCESTORS`] ancestor processes, from the parent up to pid 1
/// (Claude Code can be pid 1 in a container): `/proc/<pid>/cmdline` and the
/// parent from `/proc/<pid>/stat`. Any failure is an error.
#[cfg(target_os = "linux")]
pub fn process_chain() -> Chain {
    let mut pid = std::os::unix::process::parent_id();
    let mut out = Vec::new();
    for _ in 0..MAX_ANCESTORS {
        if pid == 0 {
            break;
        }
        let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).map_err(|e| e.to_string())?;
        let (argv, hidden) = parse_cmdline(&cmd);
        if argv.is_empty() {
            return Err(format!("process {pid} has no command line"));
        }
        let stat =
            std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|e| e.to_string())?;
        let ppid = parse_ppid(&stat).ok_or_else(|| format!("process {pid}: bad stat"))?;
        out.push(Proc { pid, argv, hidden });
        pid = ppid;
    }
    Ok(out)
}

/// The arguments in a `/proc/<pid>/cmdline`, and whether it may be a
/// rewritten title: the area of the old arguments is then padded with NULs
/// (an empty argument looks the same: doubt) or its last NUL is gone.
#[cfg(target_os = "linux")]
fn parse_cmdline(cmd: &[u8]) -> (Vec<String>, bool) {
    let argv = cmd
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let hidden = !cmd.ends_with(&[0]) || cmd.windows(2).any(|w| w == [0, 0]);
    (argv, hidden)
}

/// The parent pid in a `/proc/<pid>/stat` line: the second field after the
/// command name's closing parenthesis.
#[cfg(target_os = "linux")]
fn parse_ppid(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    fields.next()?;
    fields.next()?.parse().ok()
}

/// Elsewhere the chain cannot be read: no wait.
#[cfg(not(target_os = "linux"))]
pub fn process_chain() -> Chain {
    Err("the process chain cannot be read on this platform".into())
}

#[cfg(all(test, unix))]
mod profile_tests {
    use super::macos_profile_present;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_profile_for_the_machine_or_the_user_counts() {
        let d = tempfile::tempdir().unwrap();
        let at = |dir: &std::path::Path, u: Option<&str>| {
            macos_profile_present(dir, || u.map(str::to_string))
        };
        let there = |u| at(d.path(), u);
        let plist = "com.anthropic.claudecode.plist";
        assert!(!at(&d.path().join("none"), Some("alice")));
        assert!(!there(Some("alice")));
        let alice = d.path().join("alice");
        fs::create_dir(&alice).unwrap();
        fs::write(alice.join("com.example.plist"), "").unwrap();
        assert!(!there(Some("alice")));
        fs::write(alice.join(plist), "").unwrap();
        assert!(there(Some("alice")));
        assert!(!there(Some("bob")));
        // One of them has a profile, and it is not known which of them asks.
        for unknown in [None, Some(""), Some("../x")] {
            assert!(there(unknown), "{unknown:?}");
        }
        fs::write(d.path().join(plist), "").unwrap();
        assert!(there(Some("bob")));
        fs::remove_file(d.path().join(plist)).unwrap();
        // A folder that cannot be looked into.
        if !rustix::process::geteuid().is_root() {
            fs::remove_file(alice.join(plist)).unwrap();
            for closed in [alice.as_path(), d.path()] {
                fs::set_permissions(closed, fs::Permissions::from_mode(0o000)).unwrap();
                let r = there(Some("alice"));
                fs::set_permissions(closed, fs::Permissions::from_mode(0o700)).unwrap();
                assert!(r, "{closed:?}");
            }
        }
    }

    /// The lookup can take longer than the hook has.
    #[test]
    fn the_name_is_looked_up_only_when_a_user_has_a_profile() {
        let d = tempfile::tempdir().unwrap();
        let plist = "com.anthropic.claudecode.plist";
        let asked = std::cell::Cell::new(false);
        let there = || {
            macos_profile_present(d.path(), || {
                asked.set(true);
                Some("alice".to_string())
            })
        };
        fs::write(d.path().join("com.example.plist"), "").unwrap();
        fs::create_dir(d.path().join("bob")).unwrap();
        assert!(!there());
        fs::write(d.path().join(plist), "").unwrap();
        assert!(there());
        assert!(!asked.get());
        fs::remove_file(d.path().join(plist)).unwrap();
        fs::write(d.path().join("bob").join(plist), "").unwrap();
        assert!(!there());
        assert!(asked.get());
    }
}

// The wait exists on Linux only.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::claude::{MATCHER, SETTINGS_REL};
    use serde_json::json;
    use std::fs;

    const NEW: &str = "SAIIFE_HOOK_TIMEOUT=150 saiife check --hook-exit --agent claude";
    const OLD: &str = "saiife check --hook-exit --agent claude";

    /// A settings file holding one PreToolUse handler.
    fn with_handler(h: Value) -> String {
        json!({"hooks": {"PreToolUse": [{"matcher": MATCHER, "hooks": [h]}]}}).to_string()
    }

    /// A settings file holding saiife's hook with `command` and `timeout`.
    fn with_entry(command: &str, timeout: u64) -> String {
        with_handler(json!({"type": "command", "command": command, "timeout": timeout}))
    }

    fn file(path: &str, text: Option<String>) -> SettingsRead {
        (PathBuf::from(path), Ok(text))
    }

    /// The `CLAUDE_PID` of every setup here.
    const PID: &str = "20";

    /// A chain of these command lines; the one that runs claude has [`PID`].
    fn procs(argvs: &[&[&str]]) -> Chain {
        let proc = |(i, argv): (usize, &&[&str])| Proc {
            pid: if argv[0].contains("claude") {
                PID.parse().unwrap()
            } else {
                100 + i as u32
            },
            argv: argv.iter().map(|a| a.to_string()).collect(),
            hidden: false,
        };
        Ok(argvs.iter().enumerate().map(proc).collect())
    }

    fn no_flags() -> Chain {
        procs(&[&["sh", "-c", NEW], &["claude"], &["-bash"]])
    }

    /// A plain setup in a temp folder: `home/shop` with the new entry, a
    /// user settings file without hooks, the empty server-managed cache, an
    /// account without synced plugins, a plain skill, no managed settings.
    struct Setup {
        t: tempfile::TempDir,
        home: PathBuf,
        project: PathBuf,
        managed: Vec<PathBuf>,
        osrelease: PathBuf,
    }

    impl Setup {
        fn new() -> Self {
            let t = tempfile::tempdir().unwrap();
            let s = Setup {
                home: t.path().join("home"),
                project: t.path().join("home/shop"),
                managed: vec![t.path().join("managed")],
                osrelease: t.path().join("osrelease"),
                t,
            };
            fs::create_dir_all(s.project().join(".claude")).unwrap();
            fs::create_dir_all(s.project().join("src")).unwrap();
            fs::create_dir_all(s.home().join(".claude")).unwrap();
            fs::create_dir_all(s.managed()).unwrap();
            fs::write(s.project().join(SETTINGS_REL), with_entry(NEW, 150)).unwrap();
            fs::write(s.home().join(SETTINGS_REL), "{\"model\": \"opus\"}").unwrap();
            fs::write(s.osrelease.as_path(), "6.1.0-generic\n").unwrap();
            let user = s.home().join(".claude");
            fs::write(user.join("remote-settings.json"), "{}\n").unwrap();
            let account = user.join("plugins/synced/account-1");
            fs::create_dir_all(&account).unwrap();
            fs::write(account.join(".last-sync"), "").unwrap();
            fs::write(user.join("plugins/synced/.state"), "").unwrap();
            fs::create_dir_all(user.join("skills/notes")).unwrap();
            fs::write(user.join("skills/notes/SKILL.md"), "# Notes").unwrap();
            s
        }
        fn home(&self) -> PathBuf {
            self.home.clone()
        }
        fn project(&self) -> PathBuf {
            self.project.clone()
        }
        fn managed(&self) -> PathBuf {
            self.managed[0].clone()
        }
        fn sources<'a>(
            &'a self,
            cwd: &'a Path,
            project_dir: Option<&'a Path>,
            chain: &'a dyn Fn() -> Chain,
        ) -> Sources<'a> {
            Sources {
                hook_cwd: cwd,
                project_dir: project_dir.map(Path::as_os_str),
                process_cwd: None,
                home: Some(&self.home),
                config_dir: None,
                managed_dirs: &self.managed,
                top: Some(self.t.path()),
                ancestors: chain,
                claude_pid: Some(OsStr::new(PID)),
                plugin_dirs: None,
                osrelease: &self.osrelease,
            }
        }
        fn waits_with(
            &self,
            cwd: &Path,
            project_dir: Option<&Path>,
            chain: &dyn Fn() -> Chain,
        ) -> bool {
            may_wait(150, &self.sources(cwd, project_dir, chain))
        }
        /// [`Setup::waits`] with one source changed.
        fn waits_if<'a>(&'a self, change: impl FnOnce(&mut Sources<'a>)) -> bool {
            let mut src = self.sources(&self.project, Some(&self.project), &no_flags);
            change(&mut src);
            may_wait(150, &src)
        }
        fn waits(&self) -> bool {
            let p = self.project();
            self.waits_with(&p.join("src"), Some(&p), &no_flags)
        }
    }

    /// A plain setup (project and user settings, no plugins, no managed
    /// settings, started as `claude` in the project) still waits.
    #[test]
    fn a_normal_setup_waits() {
        let s = Setup::new();
        assert!(s.waits());
        // The process's own folder serves when CLAUDE_PROJECT_DIR is unset.
        let p = s.project();
        let mut src = s.sources(&p, None, &no_flags);
        src.process_cwd = Some(&p);
        assert!(may_wait(150, &src));
    }

    /// The variable came from the shell, but the entry that runs is today's
    /// 10 s one: no wait (Claude Code would kill the hook and run the tool).
    #[test]
    fn inherited_env_with_a_10s_entry_means_no_wait() {
        let files = [
            file(
                "/home/dev/shop/.claude/settings.json",
                Some(with_entry(OLD, 10)),
            ),
            file("/home/dev/.claude/settings.json", None),
        ];
        assert!(!entries_cover_timeout(150, &files));
        let short = [file("/p/.claude/settings.json", Some(with_entry(NEW, 10)))];
        assert!(!entries_cover_timeout(150, &short));
        let no_timeout = with_handler(json!({"type": "command", "command": NEW}));
        assert!(!entries_cover_timeout(
            150,
            &[file("/p/.claude/settings.json", Some(no_timeout))]
        ));
        let s = Setup::new();
        fs::write(s.project().join(SETTINGS_REL), with_entry(OLD, 10)).unwrap();
        assert!(!s.waits());
    }

    #[test]
    fn matching_150s_entry_waits() {
        let files = [
            file(
                "/home/dev/shop/.claude/settings.json",
                Some(with_entry(NEW, 150)),
            ),
            file("/home/dev/shop/.claude/settings.local.json", None),
            file(
                "/home/dev/.claude/settings.json",
                Some("{\"model\": \"opus\"}".into()),
            ),
        ];
        assert!(entries_cover_timeout(150, &files));
        let longer = [file("/p/.claude/settings.json", Some(with_entry(NEW, 600)))];
        assert!(entries_cover_timeout(150, &longer));
        // What `saiife init` writes passes.
        let p = Setup::new();
        crate::claude::install(&p.project()).unwrap();
        assert!(p.waits());
        // Plugins listed but all off: fine.
        let off = json!({"enabledPlugins": {"x@y": false}}).to_string();
        assert!(entries_cover_timeout(
            150,
            &[
                file("/p/a.json", Some(with_entry(NEW, 150))),
                file("/p/b.json", Some(off))
            ]
        ));
    }

    #[test]
    fn mismatched_prefix_value_means_no_wait() {
        for (cmd, t) in [
            (
                "SAIIFE_HOOK_TIMEOUT=600 saiife check --hook-exit --agent claude",
                600,
            ),
            (
                "SAIIFE_HOOK_TIMEOUT=0150 saiife check --hook-exit --agent claude",
                150,
            ),
            (
                "SAIIFE_HOOK_TIMEOUT=60 saiife check --hook-exit --agent claude",
                150,
            ),
        ] {
            let files = [file("/p/.claude/settings.json", Some(with_entry(cmd, t)))];
            assert!(!entries_cover_timeout(150, &files), "{cmd}");
        }
    }

    #[test]
    fn old_and_new_entry_together_mean_no_wait() {
        let files = [
            file(
                "/home/dev/shop/.claude/settings.json",
                Some(with_entry(NEW, 150)),
            ),
            file("/home/dev/.claude/settings.json", Some(with_entry(OLD, 10))),
        ];
        assert!(!entries_cover_timeout(150, &files));
        let both = json!({"hooks": {"PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": NEW, "timeout": 150}]},
            {"matcher": "Bash", "hooks": [{"type": "command", "command": OLD, "timeout": 10}]}
        ]}})
        .to_string();
        assert!(!entries_cover_timeout(
            150,
            &[file("/p/.claude/settings.json", Some(both))]
        ));
        // An old entry in the user settings spoils a good project.
        let s = Setup::new();
        fs::write(s.home().join(SETTINGS_REL), with_entry(OLD, 10)).unwrap();
        assert!(!s.waits());
        // ...and so does one in CLAUDE_CONFIG_DIR.
        let s = Setup::new();
        let cfg = s.t.path().join("cfg");
        fs::create_dir_all(&cfg).unwrap();
        fs::write(cfg.join("settings.json"), with_entry(OLD, 10)).unwrap();
        let read = read_hook_settings(
            &[&s.project()],
            Some(s.t.path()),
            Some(&s.home()),
            Some(&cfg),
        );
        assert!(!entries_cover_timeout(150, &read));
    }

    #[test]
    fn unrecognised_saiife_handler_means_no_wait() {
        let rest = "saiife check --hook-exit --agent claude";
        for h in [
            json!({"type": "command", "command": "SAIIFE_HOOK_TIMEOUT=150 \"saiife\" check --hook-exit --agent claude", "timeout": 150}),
            json!({"type": "command", "command": "SAIIFE_HOOK_TIMEOUT=150 '/usr/local/bin/saiife' check --hook-exit --agent claude", "timeout": 150}),
            json!({"type": "command", "command": format!("SAIIFE_HOOK_TIMEOUT=150 env {rest}"), "timeout": 150}),
            json!({"type": "command", "command": format!("env {rest}"), "timeout": 150}),
            json!({"type": "command", "command": format!("FOO=1 {rest}"), "timeout": 150}),
            json!({"type": "command", "command": format!("SAIIFE_HOOK_TIMEOUT=150 FOO=1 {rest}"), "timeout": 150}),
            json!({"type": "command", "command": format!("bash -c '{rest}'"), "timeout": 150}),
            json!({"type": "command", "command": format!("SAIIFE_HOOK_TIMEOUT=150 bash -c '{rest}'"), "timeout": 150}),
            json!({"type": "command", "command": "saiife", "args": ["check", "--hook-exit", "--agent", "claude"], "timeout": 150}),
            json!({"type": "command", "command": "/bin/sh", "args": ["-c", NEW], "timeout": 150}),
            json!({"type": "command", "command": NEW, "args": [], "timeout": 150}),
            json!({"type": "command", "command": NEW, "timeout": 150, "onFailure": "block"}),
            json!({"type": "command", "command": format!("{NEW} "), "timeout": 150}),
            json!({"type": "command", "command": "SAIIFE.EXE check", "timeout": 150}),
            json!({"type": "http", "url": "http://127.0.0.1/saiife", "timeout": 150}),
            json!({"type": "command", "command": NEW, "timeout": 150.0}),
            json!("saiife check"),
        ] {
            let files = [
                file("/p/.claude/settings.json", Some(with_entry(NEW, 150))),
                file(
                    "/p/.claude/settings.local.json",
                    Some(with_handler(h.clone())),
                ),
            ];
            assert!(!entries_cover_timeout(150, &files), "{h}");
        }
        // A handler that does not mention saiife is ignored.
        let lint = json!({"type": "command", "command": "./scripts/lint-hook.sh"});
        assert!(entries_cover_timeout(
            150,
            &[
                file("/p/.claude/settings.json", Some(with_entry(NEW, 150))),
                file("/p/.claude/settings.local.json", Some(with_handler(lint))),
            ]
        ));
    }

    #[test]
    fn unreadable_settings_file_means_no_wait() {
        let ok = file("/p/.claude/settings.json", Some(with_entry(NEW, 150)));
        for bad in [
            (
                PathBuf::from("/home/dev/.claude/settings.json"),
                Err("permission denied".to_string()),
            ),
            file("/home/dev/.claude/settings.json", Some("{ not json".into())),
            file("/home/dev/.claude/settings.json", Some("[]".into())),
            file(
                "/home/dev/.claude/settings.json",
                Some("{\"hooks\": {\"PreToolUse\": {}}}".into()),
            ),
            file(
                "/home/dev/.claude/settings.json",
                Some("{\"hooks\": []}".into()),
            ),
            file(
                "/home/dev/.claude/settings.json",
                Some("{\"hooks\": {\"PreToolUse\": [1]}}".into()),
            ),
        ] {
            assert!(
                !entries_cover_timeout(150, &[ok.clone(), bad.clone()]),
                "{bad:?}"
            );
        }
        // A start that is not absolute, or no home folder: an error entry.
        let read = read_hook_settings(
            &[Path::new("shop")],
            None,
            Some(Path::new("/nonexistent-home")),
            None,
        );
        assert!(!entries_cover_timeout(150, &read));
        let s = Setup::new();
        let read = read_hook_settings(&[&s.project()], Some(s.t.path()), None, None);
        assert!(!entries_cover_timeout(150, &read));
    }

    #[test]
    fn no_entry_found_means_no_wait() {
        assert!(!entries_cover_timeout(150, &[]));
        let files = [
            file("/p/.claude/settings.json", None),
            file("/home/dev/.claude/settings.json", Some("{}".into())),
        ];
        assert!(!entries_cover_timeout(150, &files));
        let s = Setup::new();
        fs::write(s.project().join(SETTINGS_REL), "{}").unwrap();
        assert!(!s.waits());
    }

    #[test]
    fn hook_cwd_outside_project_root_means_no_wait() {
        let s = Setup::new();
        let other = s.home().join("other");
        fs::create_dir_all(&other).unwrap();
        assert!(!s.waits_with(&other, Some(&s.project()), &no_flags));
        // A sibling whose name starts like the root is outside it too.
        let sibling = s.home().join("shop2");
        fs::create_dir_all(&sibling).unwrap();
        assert!(!s.waits_with(&sibling, Some(&s.project()), &no_flags));
        // The cwd must exist (canonicalize) and be absolute.
        assert!(!s.waits_with(&s.project().join("gone"), Some(&s.project()), &no_flags));
        assert!(!s.waits_with(Path::new("shop/src"), Some(&s.project()), &no_flags));
        // Inside the root: waits.
        assert!(s.waits());
    }

    #[test]
    fn missing_project_root_means_no_wait() {
        let s = Setup::new();
        let p = s.project();
        // Neither CLAUDE_PROJECT_DIR nor a process folder.
        assert!(!s.waits_with(&p, None, &no_flags));
        // A relative or missing root.
        assert!(!s.waits_with(&p, Some(Path::new("shop")), &no_flags));
        assert!(!s.waits_with(&p, Some(&s.home().join("gone")), &no_flags));
        // An empty CLAUDE_PROJECT_DIR is unset (and there is no process folder).
        assert!(!s.waits_if(|src| src.project_dir = Some(OsStr::new(""))));
    }

    #[test]
    fn managed_settings_present_means_no_wait() {
        let s = Setup::new();
        fs::write(s.managed().join("managed-settings.json"), "{}").unwrap();
        assert!(!s.waits());
        let s = Setup::new();
        fs::create_dir_all(s.managed().join("managed-settings.d")).unwrap();
        assert!(s.waits(), "an empty drop-in folder is fine");
        fs::write(s.managed().join("managed-settings.d/50-x.txt"), "").unwrap();
        assert!(!s.waits());
        assert!(managed_present(&[s.managed()]));
        assert!(!managed_present(&[s.t.path().join("none")]));
    }

    #[test]
    fn enabled_plugin_means_no_wait() {
        let s = Setup::new();
        fs::write(
            s.home().join(SETTINGS_REL),
            json!({"enabledPlugins": {"tool@market": true}}).to_string(),
        )
        .unwrap();
        assert!(!s.waits());
        for odd in [
            json!({"x@y": "yes"}),
            json!(["x@y"]),
            json!(true),
            json!(null),
        ] {
            let f = json!({"enabledPlugins": odd}).to_string();
            assert!(
                !entries_cover_timeout(
                    150,
                    &[
                        file("/p/a.json", Some(with_entry(NEW, 150))),
                        file("/p/b.json", Some(f))
                    ]
                ),
                "{odd}"
            );
        }
    }

    #[test]
    fn settings_flag_in_ancestor_means_no_wait() {
        let s = Setup::new();
        for argv in [
            vec!["claude", "--settings", "/x.json"],
            vec!["claude", "--settings=/x.json"],
            vec!["node /usr/lib/claude/cli.js --settings /x.json"],
        ] {
            let chain = || procs(&[&["sh"], &argv]);
            assert!(!s.waits_with(&s.project(), Some(&s.project()), &chain));
        }
    }

    #[test]
    fn plugin_dir_flag_in_ancestor_means_no_wait() {
        let s = Setup::new();
        for argv in [
            vec!["claude", "--plugin-dir", "/p"],
            vec!["claude", "--plugin-dir=/p"],
        ] {
            let chain = || procs(&[&argv]);
            assert!(!s.waits_with(&s.project(), Some(&s.project()), &chain));
        }
        // A look-alike is not the flag.
        let chain = || procs(&[&["claude", "--settingsx"]]);
        assert!(s.waits_with(&s.project(), Some(&s.project()), &chain));
    }

    #[test]
    fn unreadable_process_chain_means_no_wait() {
        let s = Setup::new();
        let chain = || -> Chain { Err("permission denied".into()) };
        assert!(!s.waits_with(&s.project(), Some(&s.project()), &chain));
        assert_eq!(parse_ppid("1234 (a b) c) S 77 1234 1 0"), Some(77));
        assert_eq!(parse_ppid("1234 (sh) S"), None);
        assert_eq!(parse_ppid("garbage"), None);
    }

    /// The real reader works here (read-only: this test's own ancestors).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_real_chain_is_read_on_linux() {
        let chain = process_chain().unwrap();
        assert!(chain.len() <= MAX_ANCESTORS);
        assert_eq!(chain[0].pid, std::os::unix::process::parent_id());
    }

    #[test]
    fn other_source_flags_in_ancestor_mean_no_wait() {
        let s = Setup::new();
        let waits = |arg: &str| {
            let chain = || procs(&[&["sh", "-c", NEW], &["claude", arg, "x"]]);
            s.waits_with(&s.project(), Some(&s.project()), &chain)
        };
        for arg in [
            "--plugin-url",
            "--plugin-url=https://example.com/p.zip",
            "--plugin-anything",
            "--managed-settings",
            "--managed-settings={}",
            "--agents",
            "--agents={}",
            "--add-dir",
            "--add-dir=/x",
        ] {
            assert!(!waits(arg), "{arg}");
        }
        // Only a subset of the files read here, and saiife's own flag.
        for arg in ["--setting-sources", "--setting-sources=user", "--agent"] {
            assert!(waits(arg), "{arg}");
        }
    }

    #[test]
    fn claude_pid_not_an_ancestor_means_no_wait() {
        let s = Setup::new();
        assert!(s.waits_if(|_| {}));
        assert!(!s.waits_if(|src| src.claude_pid = None));
        for pid in ["", "x", "0", "-20", "20 ", "21"] {
            assert!(
                !s.waits_if(|src| src.claude_pid = Some(OsStr::new(pid))),
                "{pid:?}"
            );
        }
        assert!(!s.waits_if(|src| src.ancestors = &|| Ok(Vec::new())));
        // Claude Code as pid 1 in a container.
        let one = || {
            Ok(vec![Proc {
                pid: 1,
                argv: vec!["claude".into()],
                hidden: false,
            }])
        };
        assert!(s.waits_if(|src| {
            src.claude_pid = Some(OsStr::new("1"));
            src.ancestors = &one;
        }));
    }

    #[test]
    fn rewritten_claude_title_means_no_wait() {
        let s = Setup::new();
        let hide = |i: usize| {
            move || {
                let mut c = no_flags()?;
                c[i].hidden = true;
                Ok(c)
            }
        };
        let (claude, shell) = (hide(1), hide(2));
        assert!(!s.waits_if(|src| src.ancestors = &claude));
        assert!(s.waits_if(|src| src.ancestors = &shell), "another process");
        let argv = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_cmdline(b"claude\0"), (argv(&["claude"]), false));
        assert_eq!(
            parse_cmdline(b"claude\0-c\0"),
            (argv(&["claude", "-c"]), false)
        );
        assert_eq!(parse_cmdline(b"claude\0\0"), (argv(&["claude"]), true));
        assert_eq!(
            parse_cmdline(b"claude\0\0\0\0\0"),
            (argv(&["claude"]), true)
        );
        assert_eq!(parse_cmdline(b"claude"), (argv(&["claude"]), true));
        assert_eq!(parse_cmdline(b""), (Vec::new(), true));
    }

    #[test]
    fn plugin_dirs_variable_means_no_wait() {
        let s = Setup::new();
        assert!(!s.waits_if(|src| src.plugin_dirs = Some(OsStr::new("/p"))));
        assert!(s.waits_if(|src| src.plugin_dirs = Some(OsStr::new(""))));
    }

    #[test]
    fn plugin_in_a_skills_folder_means_no_wait() {
        let cfg = |s: &Setup| s.t.path().join("cfg");
        for at in [
            |s: &Setup| s.home().join(".claude"),
            |s: &Setup| s.project().join(".claude"),
            |s: &Setup| s.project().join("src/.claude"),
            |s: &Setup| s.t.path().join("cfg"),
        ] {
            let s = Setup::new();
            let cfg = cfg(&s);
            let src = s.project().join("src");
            let waits = || {
                let p = s.project();
                let mut from = s.sources(&src, Some(&p), &no_flags);
                from.config_dir = Some(&cfg);
                may_wait(150, &from)
            };
            let skill = at(&s).join("skills/tool");
            fs::create_dir_all(&skill).unwrap();
            assert!(waits());
            fs::create_dir_all(skill.join(".claude-plugin")).unwrap();
            assert!(!waits(), "{skill:?}");
        }
        // A plain file among the skills is not a plugin; a folder whose
        // `.claude-plugin` cannot be looked at may be one.
        let s = Setup::new();
        let skills = s.project().join(".claude/skills");
        fs::create_dir_all(&skills).unwrap();
        fs::write(skills.join(".DS_Store"), "").unwrap();
        assert!(s.waits());
        std::os::unix::fs::symlink("loop", skills.join("loop")).unwrap();
        assert!(!s.waits());
        // Not a folder that can be listed.
        let s = Setup::new();
        fs::write(s.project().join(".claude/skills"), "").unwrap();
        assert!(!s.waits());
        // Too many to look at.
        let s = Setup::new();
        let skills = s.project().join(".claude/skills");
        for i in 0..MAX_LISTED {
            fs::create_dir_all(skills.join(i.to_string())).unwrap();
        }
        assert!(s.waits());
        fs::create_dir_all(skills.join("one-more")).unwrap();
        assert!(!s.waits());
    }

    #[test]
    fn synced_plugin_means_no_wait() {
        let s = Setup::new();
        fs::create_dir_all(s.home().join(".claude/plugins/synced/account-1/tool")).unwrap();
        assert!(!s.waits());
        let s = Setup::new();
        let cfg = s.t.path().join("cfg");
        fs::create_dir_all(cfg.join("plugins/synced/account-2")).unwrap();
        assert!(s.waits_if(|src| src.config_dir = Some(&cfg)));
        fs::create_dir_all(cfg.join("plugins/synced/account-2/tool")).unwrap();
        assert!(!s.waits_if(|src| src.config_dir = Some(&cfg)));
        // Not a folder that can be listed.
        let s = Setup::new();
        fs::write(s.home().join(".claude/plugins/synced/odd"), "").unwrap();
        assert!(!s.waits());
    }

    #[test]
    fn server_managed_settings_mean_no_wait() {
        for text in ["{\"hooks\": {}}", "[]", "null", "", "{ not json"] {
            let s = Setup::new();
            let f = s.home().join(".claude/remote-settings.json");
            fs::write(&f, text).unwrap();
            assert!(!s.waits(), "{text:?}");
            fs::remove_file(&f).unwrap();
            assert!(s.waits(), "absent is fine");
            let cfg = s.t.path().join("cfg");
            fs::create_dir_all(&cfg).unwrap();
            fs::write(cfg.join("remote-settings.json"), text).unwrap();
            assert!(!s.waits_if(|src| src.config_dir = Some(&cfg)), "{text:?}");
        }
        let s = Setup::new();
        let f = s.home().join(".claude/remote-settings.json");
        fs::remove_file(&f).unwrap();
        fs::create_dir_all(&f).unwrap();
        assert!(!s.waits(), "unreadable");
    }

    #[test]
    fn wsl_means_no_wait() {
        for text in [
            "5.15.90.1-microsoft-standard-WSL2\n",
            "4.4.0-19041-Microsoft\n",
        ] {
            let s = Setup::new();
            fs::write(&s.osrelease, text).unwrap();
            assert!(!s.waits(), "{text}");
        }
        let s = Setup::new();
        fs::remove_file(&s.osrelease).unwrap();
        assert!(!s.waits(), "unknown kernel");
    }

    /// A linked worktree `home/wt` of `home/main`, with saiife's entry.
    fn linked(s: &Setup) -> (PathBuf, PathBuf) {
        let (main, wt) = (s.home().join("main"), s.home().join("wt"));
        let gitdir = main.join(".git/worktrees/wt");
        fs::create_dir_all(&gitdir).unwrap();
        fs::create_dir_all(main.join(".claude")).unwrap();
        fs::create_dir_all(wt.join(".claude")).unwrap();
        fs::create_dir_all(wt.join("src")).unwrap();
        fs::write(wt.join(SETTINGS_REL), with_entry(NEW, 150)).unwrap();
        fs::write(wt.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
        fs::write(gitdir.join("commondir"), "../..\n").unwrap();
        (main, wt)
    }

    #[test]
    fn old_entry_in_the_main_checkout_of_a_worktree_means_no_wait() {
        let s = Setup::new();
        let (main, wt) = linked(&s);
        let waits = || s.waits_with(&wt.join("src"), Some(&wt), &no_flags);
        assert!(waits(), "a worktree with nothing else waits");
        fs::write(wt.join(".git"), "gitdir: ../main/.git/worktrees/wt\n").unwrap();
        assert!(waits(), "relative to the worktree");
        let local = main.join(".claude/settings.local.json");
        fs::write(&local, with_entry(OLD, 10)).unwrap();
        assert!(!waits());
        fs::remove_file(&local).unwrap();
        assert!(waits());
        fs::create_dir_all(main.join(".claude/skills/x/.claude-plugin")).unwrap();
        assert!(!waits(), "a plugin in the main checkout");
        // A worktree below the project root, entered by the agent.
        let s = Setup::new();
        let (main, wt) = linked(&s);
        let inner = s.project().join("inner");
        fs::rename(&wt, &inner).unwrap();
        let waits = || s.waits_with(&inner, Some(&s.project()), &no_flags);
        assert!(waits());
        fs::write(
            main.join(".claude/settings.local.json"),
            with_entry(OLD, 10),
        )
        .unwrap();
        assert!(!waits());
    }

    #[test]
    fn unresolvable_git_file_means_no_wait() {
        let s = Setup::new();
        let (main, wt) = linked(&s);
        let waits = || s.waits_with(&wt, Some(&wt), &no_flags);
        assert!(waits());
        let good = fs::read_to_string(wt.join(".git")).unwrap();
        for bad in [
            "",
            "gitdir: ",
            "gitdir: ../gone\n",
            "../main/.git/worktrees/wt\n",
            "gitdir: ../main/.git/worktrees/wt\nmore\n",
        ] {
            fs::write(wt.join(".git"), bad).unwrap();
            assert!(!waits(), "{bad:?}");
        }
        fs::write(wt.join(".git"), good).unwrap();
        assert!(waits());
        // The common folder is not a `.git` folder (a bare repository).
        let commondir = main.join(".git/worktrees/wt/commondir");
        fs::write(&commondir, "..\n").unwrap();
        assert!(!waits());
        // No `commondir`: a submodule.
        fs::remove_file(&commondir).unwrap();
        assert!(!waits());
        // A `.git` symlink; a plain `.git` folder is fine.
        fs::remove_file(wt.join(".git")).unwrap();
        fs::create_dir_all(wt.join(".git")).unwrap();
        assert!(waits());
        #[cfg(unix)]
        {
            fs::remove_dir(wt.join(".git")).unwrap();
            std::os::unix::fs::symlink(main.join(".git"), wt.join(".git")).unwrap();
            assert!(!waits());
        }
    }

    #[test]
    fn fifo_or_oversized_settings_means_no_wait() {
        // Oversized.
        let s = Setup::new();
        let big = format!(
            "{{\"model\": \"{}\"}}",
            "x".repeat(MAX_SETTINGS_BYTES as usize)
        );
        fs::write(s.home().join(SETTINGS_REL), big).unwrap();
        assert!(!s.waits());
        // A folder where the file should be.
        let s = Setup::new();
        fs::create_dir_all(s.project().join(".claude/settings.local.json")).unwrap();
        assert!(!s.waits());
        // A FIFO (never opened for a blocking read).
        #[cfg(target_os = "linux")]
        {
            let s = Setup::new();
            rustix::fs::mkfifoat(
                rustix::fs::CWD,
                s.project().join(".claude/settings.local.json"),
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .unwrap();
            assert!(!s.waits());
        }
        // Exactly at the limit is read.
        let s = Setup::new();
        let pad = MAX_SETTINGS_BYTES as usize - "{\"model\": \"\"}".len();
        let at = format!("{{\"model\": \"{}\"}}", "x".repeat(pad));
        assert_eq!(at.len() as u64, MAX_SETTINGS_BYTES);
        fs::write(s.home().join(SETTINGS_REL), at).unwrap();
        assert!(s.waits());
    }

    /// The personal blocking entry beside the shared one is no doubt, but
    /// only exactly as it is written.
    #[test]
    fn only_the_exact_handler_covers() {
        let covers = |n, h: Value| {
            let files = [
                file("a", Some(with_entry(NEW, 150))),
                file("b", Some(with_handler(h))),
            ];
            entries_cover_timeout(n, &files)
        };
        let good = claude_blocking::handler();
        assert!(covers(150, good.clone()));
        assert!(!covers(151, good.clone()));
        let changed = |k: &str, v: Value| {
            let mut h = good.clone();
            h[k] = v;
            h
        };
        let command = good["command"].as_str().unwrap().replace("150", "151");
        for h in [
            changed("timeout", 149.into()),
            changed("onFailure", "allow".into()),
            changed("async", true.into()),
            changed("command", command.into()),
        ] {
            assert!(!covers(150, h.clone()), "{h}");
        }
        let mut h = good.clone();
        h.as_object_mut().unwrap().remove("onFailure");
        assert!(!covers(150, h));
    }
}
