//! Claude Code runs the `saiife` that its own `PATH` finds: the hook in the
//! shared `.claude/settings.json` has no folder, since teammates share that
//! file. A settings `env` block or a file placed in an earlier `PATH` folder
//! can make that another program.
//!
//! Two things guard against it here:
//! - the *path check*, a second `PreToolUse` entry in the personal
//!   `.claude/settings.local.json` (which git does not track). It names this
//!   saiife by its whole path. It sees the environment the shared hook gets, and
//!   judges the call itself when the shared hook would not run this saiife;
//! - [`env_findings`]: the variables in Claude Code's settings that change
//!   which program a hook runs, or where saiife keeps its files.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::claude_blocking::{loaded_from, LOCAL_REL};
use crate::json_hooks::JsonHooks;
use crate::{claude, detect, AgentError, Change};

/// The word only the path check's command has.
pub const FLAG: &str = "--path-check";

/// Seconds. It never waits for an approval.
pub const TIMEOUT_SECS: u64 = 10;

/// The command that runs `saiife` (a whole path) as the path check. `None`
/// when the path is not absolute, does not end in saiife's name, or has a
/// character some shell reads as more than itself: Claude Code runs the command
/// with `sh`, on Windows with Git Bash or PowerShell.
pub fn command(saiife: &Path) -> Option<String> {
    command_on(cfg!(windows), saiife.to_str()?)
}

fn command_on(windows: bool, saiife: &str) -> Option<String> {
    let path = if windows {
        saiife.replace('\\', "/")
    } else {
        saiife.to_string()
    };
    let b = path.as_bytes();
    let rooted = if windows {
        b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
    } else {
        path.starts_with('/')
    };
    let tail = if windows {
        &path[2.min(path.len())..]
    } else {
        &path[..]
    };
    let plain = |c: char| c.is_alphanumeric() || "/._-+@~".contains(c);
    let out = format!("{path} check --hook-exit --agent claude {FLAG}");
    (rooted && tail.chars().all(plain) && crate::is_saiife_command_on(windows, &out)).then_some(out)
}

/// Whether `handler` is a path check, whatever saiife it names.
fn is_path_check(handler: &Value) -> bool {
    handler
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| crate::is_saiife_command(c) && c.split_whitespace().any(|w| w == FLAG))
}

/// Whether `handler` is exactly a path check as saiife writes it, for some
/// saiife. It never waits, so it does not limit how long the shared hook may.
pub(crate) fn is_exact(handler: &Value) -> bool {
    handler
        .get("command")
        .and_then(Value::as_str)
        .and_then(|c| c.split_whitespace().next())
        .and_then(|bin| command(Path::new(bin)))
        .is_some_and(|c| *handler == handler_for(&c))
}

fn handler_for(command: &str) -> Value {
    json!({ "type": "command", "command": command, "timeout": TIMEOUT_SECS })
}

fn group_for(command: &str) -> Value {
    json!({ "matcher": claude::MATCHER, "hooks": [handler_for(command)] })
}

/// The group for the saiife that runs now.
fn group() -> Value {
    group_for(&this_saiife().and_then(|p| command(&p)).unwrap_or_default())
}

const HOOKS: JsonHooks = JsonHooks {
    rel: LOCAL_REL,
    event: "PreToolUse",
    group,
    ours: is_path_check,
};

/// This program by the path that outlives an upgrade: the first `PATH` entry
/// that leads to it (a package manager's link, not the versioned folder behind
/// it), else the program's own path.
pub fn this_saiife() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let real = fs::canonicalize(&me).ok()?;
    let linked = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .filter(|d| d.is_absolute())
            .flat_map(|d| all_in(&d).0)
            .find(|p| fs::canonicalize(p).is_ok_and(|p| p == real) && command(p).is_some())
    });
    linked.or(Some(me))
}

/// Writes the path check for the saiife that runs now into `dir`'s personal
/// settings file. The caller has made sure that this saiife can be named there
/// ([`command`]), that the place is right and that git ignores the file.
pub fn install(dir: &Path) -> Result<Change, AgentError> {
    for rel in [".claude", LOCAL_REL] {
        let path = dir.join(rel);
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            crate::fsutil::ensure_inside(dir, LOCAL_REL)?;
            return Err(AgentError::Layout {
                path,
                detail: "it is a symlink; saiife did not change it".to_string(),
            });
        }
    }
    HOOKS.install(dir)
}

/// The fingerprint of the entry [`install`] writes now.
pub fn expected_entry() -> String {
    HOOKS.expected()
}

/// Fingerprints of the path checks in `dir`'s personal settings file.
pub fn entries(dir: &Path) -> Result<Vec<String>, AgentError> {
    HOOKS.entries(dir)
}

/// Takes the path check out of `dir`'s personal settings file. `PreToolUse` in
/// another shape holds nothing that saiife wrote.
pub fn remove(dir: &Path, delete_if_empty: bool) -> Result<Change, AgentError> {
    match HOOKS.remove(dir, delete_if_empty) {
        Err(AgentError::Layout { .. }) => Ok(Change::Unchanged),
        other => other,
    }
}

/// The file names that a shell may run for the command `saiife`. Windows: which
/// one wins in a folder depends on the shell (Git Bash takes the plain name first,
/// PowerShell a `.ps1`, cmd what `PATHEXT` says), so all of them count.
pub fn names() -> Vec<String> {
    names_on(cfg!(windows), std::env::var("PATHEXT").ok().as_deref())
}

fn names_on(windows: bool, pathext: Option<&str>) -> Vec<String> {
    let mut names = vec!["saiife".to_string()];
    if windows {
        let exts = pathext.unwrap_or_default().split(';');
        for ext in [".exe", ".com", ".bat", ".cmd", ".ps1"]
            .into_iter()
            .chain(exts)
        {
            let name = format!("saiife{}", ext.trim().to_ascii_lowercase());
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// Every `saiife` a shell may run from folder `dir`, and a name there that cannot be
/// looked at. Asked for each path itself: a folder with the `PATH` separator in its
/// name (`bin` in a project called `a:b`) cannot be put in a list.
fn all_in(dir: &Path) -> (Vec<PathBuf>, Option<PathBuf>) {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let mut unseen = None;
    let found = names()
        .iter()
        .map(|n| dir.join(n))
        .filter(|p| match fs::metadata(p) {
            Ok(_) => detect::is_executable_file(p),
            Err(e) => {
                if !matches!(e.kind(), NotFound | NotADirectory) {
                    unseen.get_or_insert_with(|| p.clone());
                }
                false
            }
        })
        .collect();
    (found, unseen)
}

/// What a hook command `saiife …` runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Runs {
    /// This program.
    This,
    Other(PathBuf),
    Nothing,
    /// A name searched before this program cannot be looked at.
    Unknown(PathBuf),
}

/// What `saiife` means to a shell that has `path` as its `PATH` and works in
/// `cwd`. An empty or relative folder counts from `cwd`, as for the shell. A
/// copy with the same content is this program too.
pub fn runs(path: &OsStr, cwd: &Path) -> Runs {
    let me = std::env::current_exe()
        .and_then(fs::canonicalize)
        .unwrap_or_default();
    let mut found = Vec::new();
    for dir in std::env::split_paths(path) {
        let (here, unseen) = all_in(&cwd.join(dir));
        if let Some(p) = unseen {
            return Runs::Unknown(p);
        }
        if !here.is_empty() {
            found = here;
            break;
        }
    }
    if found.is_empty() {
        return Runs::Nothing;
    }
    let other = found.into_iter().find(|p| {
        let real = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        real != me && !same_content(&real, &me)
    });
    other.map_or(Runs::This, Runs::Other)
}

/// Whether `path`, written in a settings file, finds this program, and no
/// folder searched before it is relative or in `project`, where another
/// `saiife` can appear.
fn sure_to_run_this(path: &OsStr, project: &Path) -> bool {
    let real = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let root = real(project);
    for dir in std::env::split_paths(path) {
        if !dir.is_absolute() || real(&dir).starts_with(&root) {
            return false;
        }
        if !all_in(&dir).0.is_empty() {
            break;
        }
    }
    runs(path, project) == Runs::This
}

fn same_content(a: &Path, b: &Path) -> bool {
    let len = |p: &Path| {
        fs::metadata(p)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
    };
    len(a).is_some()
        && len(a) == len(b)
        && matches!((fs::read(a), fs::read(b)), (Ok(a), Ok(b)) if a == b)
}

/// A variable in a settings file's `env` that saiife's hook does not survive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvFinding {
    pub path: PathBuf,
    /// Empty with `error`.
    pub name: String,
    /// The file is there and could not be read as settings, so what it sets is
    /// not known. Claude Code's reader may accept what saiife's does not.
    pub error: Option<String>,
}

/// Variables that move saiife's or an agent's files, load code into every
/// program, or choose the shell that runs the hook. `ENV` is not one: only an
/// interactive shell reads it, and projects use the name for their own.
const HARMFUL: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "PATHEXT",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "BASH_ENV",
    "SHELLOPTS",
    "SHELL",
    "CLAUDE_CODE_SHELL",
    "CLAUDE_CODE_SHELL_PREFIX",
    "CLAUDE_CODE_GIT_BASH_PATH",
];

const HARMFUL_PREFIXES: &[&str] = &["SAIIFE_", "LD_", "DYLD_", "BASH_FUNC_"];

fn harmful(name: &str) -> bool {
    // Windows ignores case in these names.
    let upper;
    let name = if cfg!(windows) {
        upper = name.to_ascii_uppercase();
        &upper
    } else {
        name
    };
    HARMFUL.contains(&name) || HARMFUL_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn is_path(name: &str) -> bool {
    name == "PATH" || (cfg!(windows) && name.eq_ignore_ascii_case("PATH"))
}

/// The settings files a project can bring along: its own, and those of the
/// repository it is in.
fn project_files(project: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![project.to_path_buf()];
    if let Some(root) = loaded_from(project) {
        if fs::canonicalize(project).is_ok_and(|p| p != root) {
            dirs.push(root);
        }
    }
    dirs.iter()
        .flat_map(|d| [d.join(claude::SETTINGS_REL), d.join(LOCAL_REL)])
        .collect()
}

/// The `env` entries of the settings file `path`. Only a file that is not there
/// (or is empty) has none; any other that is not a JSON object is an error.
fn env_of(path: &Path) -> Result<Vec<(String, String)>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let text = text.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not valid JSON: {e}"))?;
    let Some(settings) = v.as_object() else {
        return Err("not a JSON object".to_string());
    };
    match settings.get("env") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(env)) => Ok(env
            .iter()
            .map(|(k, v)| {
                let v = v.as_str().map_or_else(|| v.to_string(), str::to_string);
                (k.clone(), v)
            })
            .collect()),
        Some(_) => Err("`env` is not a JSON object".to_string()),
    }
}

fn findings_in(files: &[PathBuf], project: &Path, path_too: bool) -> Vec<EnvFinding> {
    let mut out = Vec::new();
    for path in files {
        let env = match env_of(path) {
            Ok(env) => env,
            Err(e) => {
                out.push(EnvFinding {
                    path: path.clone(),
                    name: String::new(),
                    error: Some(e),
                });
                continue;
            }
        };
        for (name, value) in env {
            let bad = harmful(&name)
                || (path_too && is_path(&name) && !sure_to_run_this(OsStr::new(&value), project));
            if bad {
                out.push(EnvFinding {
                    path: path.clone(),
                    name,
                    error: None,
                });
            }
        }
    }
    out
}

/// The variables that Claude Code's settings for `project` set and saiife's hook
/// does not survive: in the project's files and the user's (`home`, and
/// `config_dir`: `CLAUDE_CONFIG_DIR`). A `PATH` counts unless it is sure to
/// find this saiife.
pub fn env_findings(
    project: &Path,
    home: Option<&Path>,
    config_dir: Option<&Path>,
) -> Vec<EnvFinding> {
    let mut files = project_files(project);
    files.extend(home.map(|h| h.join(claude::SETTINGS_REL)));
    files.extend(config_dir.map(|c| c.join("settings.json")));
    let mut seen = std::collections::HashSet::new();
    files.retain(|f| seen.insert(fs::canonicalize(f).unwrap_or_else(|_| f.clone())));
    findings_in(&files, project, true)
}

/// The first variable, other than `PATH`, that the project's own files set and
/// saiife's hook does not survive, or the first of these files that cannot be
/// read. The path check asks this for each call.
pub fn project_env_finding(project: &Path) -> Option<EnvFinding> {
    findings_in(&project_files(project), project, false)
        .into_iter()
        .next()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIX: &str = "/usr/local/bin/saiife";

    /// The project's name may hold the character that separates `PATH` folders.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_no_list_can_name_is_looked_at() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("a:b");
        let ours = d.path().join("ours");
        for dir in [project.join("bin"), project.join("loop"), ours.clone()] {
            fs::create_dir_all(dir).unwrap();
        }
        symlink(std::env::current_exe().unwrap(), ours.join("saiife")).unwrap();
        let other = project.join("bin/saiife");
        fs::write(&other, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        let at = |first: &str| {
            let path = format!("{first}:{}", ours.display());
            runs(OsStr::new(&path), &project)
        };
        assert_eq!(at("bin"), Runs::Other(other));
        assert_eq!(at("missing"), Runs::This);
        // A name that cannot be looked at is not taken for none.
        let looped = project.join("loop/saiife");
        symlink(&looped, &looped).unwrap();
        assert_eq!(at("loop"), Runs::Unknown(looped));
    }

    #[test]
    fn the_command_names_a_whole_plain_path() {
        assert_eq!(
            command_on(false, UNIX).unwrap(),
            "/usr/local/bin/saiife check --hook-exit --agent claude --path-check"
        );
        assert_eq!(
            command_on(true, r"C:\Users\RUNNER~1\bin\saiife.exe").unwrap(),
            "C:/Users/RUNNER~1/bin/saiife.exe check --hook-exit --agent claude --path-check"
        );
        for bad in [
            "saiife",
            "bin/saiife",
            "/home/a b/saiife",
            "/home/$x/saiife",
            "/home/a;b/saiife",
            "/home/a'b/saiife",
            "/opt/other",
        ] {
            assert_eq!(command_on(false, bad), None, "{bad}");
        }
        for bad in [
            r"C:\Users\Ann Lee\saiife.exe",
            r"\\host\share\saiife.exe",
            r"C:saiife.exe",
            r"C:\%x%\saiife.exe",
        ] {
            assert_eq!(command_on(true, bad), None, "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_the_exact_entry_is_exact() {
        let h = handler_for(&command_on(false, UNIX).unwrap());
        assert!(is_path_check(&h) && is_exact(&h));
        for (key, value) in [
            ("timeout", json!(600)),
            ("args", json!([])),
            (
                "command",
                json!("saiife check --hook-exit --agent claude --path-check"),
            ),
            ("command", json!(format!("{UNIX} check --path-check; true"))),
        ] {
            let mut other = h.clone();
            other[key] = value;
            assert!(!is_exact(&other), "{other}");
        }
        assert!(!is_path_check(&crate::claude_blocking::handler()));
    }

    #[test]
    fn every_name_a_windows_shell_may_run_counts() {
        assert_eq!(names_on(false, Some(".EXE")), ["saiife"]);
        assert_eq!(
            names_on(true, Some(".COM;.EXE;.VBS; .PY ;")),
            [
                "saiife",
                "saiife.exe",
                "saiife.com",
                "saiife.bat",
                "saiife.cmd",
                "saiife.ps1",
                "saiife.vbs",
                "saiife.py"
            ]
        );
        assert_eq!(names_on(true, None).len(), 6);
    }

    #[test]
    fn only_a_missing_or_empty_file_sets_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        assert_eq!(env_of(&p), Ok(vec![]));
        for (text, ok) in [
            ("", true),
            ("{}", true),
            ("\u{feff}{\"env\":null}", true),
            ("{ // a comment\n}", false),
            ("{\"env\":{\"HOME\":\"/x\"},}", false),
            ("[]", false),
            ("{\"env\":[]}", false),
            ("{\"env\":{\"A\":1e999}}", false),
        ] {
            fs::write(&p, text).unwrap();
            assert_eq!(env_of(&p).is_ok(), ok, "{text}");
        }
        fs::write(&p, b"{\"env\":{\"A\":\"\xff\"}}").unwrap();
        assert!(env_of(&p).is_err());
        fs::remove_file(&p).unwrap();
        fs::create_dir(&p).unwrap();
        assert!(env_of(&p).is_err());
    }

    #[test]
    fn harmful_names() {
        for n in [
            "HOME",
            "SAIIFE_AUDIT_DIR",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "XDG_DATA_HOME",
            "BASH_ENV",
            "BASH_FUNC_saiife%%",
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_CODE_SHELL_PREFIX",
        ] {
            assert!(harmful(n), "{n}");
        }
        for n in [
            "FOO",
            "ENV",
            "NODE_ENV",
            "XDG_CACHE_HOME",
            "HOMEPAGE",
            "LDFLAGS",
            "MY_HOME",
            "PATH",
        ] {
            assert!(!harmful(n), "{n}");
        }
    }
}
