//! Gemini CLI: `BeforeTool` hook in `.gemini/settings.json`

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::json_hooks::{is_ours, JsonHooks};
use crate::{fingerprint, Agent, AgentError, Change, HookBlocker};

pub const SETTINGS_REL: &str = ".gemini/settings.json";

/// Regex on the tool name: shell, read, list/search and write tools.
pub const MATCHER: &str =
    "run_shell_command|read_file|read_many_files|list_directory|glob|grep_search|write_file|replace";

/// Milliseconds (Gemini CLI's unit).
pub const TIMEOUT_MS: u64 = 10_000;

pub const NEXT_STEP: &str = "Gemini CLI only loads project hooks in a trusted folder: start `gemini` in this folder and trust it when asked.";

fn group() -> Value {
    json!({
        "matcher": MATCHER,
        "hooks": [{
            "type": "command",
            "command": Agent::Gemini.hook_command(),
            "name": "saiife",
            "timeout": TIMEOUT_MS,
        }]
    })
}

const HOOKS: JsonHooks = JsonHooks {
    rel: SETTINGS_REL,
    event: "BeforeTool",
    group,
    ours: is_ours,
};

pub fn install(project: &Path) -> Result<Change, AgentError> {
    HOOKS.install(project)
}

pub fn remove(project: &Path, delete_if_empty: bool) -> Result<Change, AgentError> {
    HOOKS.remove(project, delete_if_empty)
}

pub fn entries(project: &Path) -> Result<Vec<String>, AgentError> {
    HOOKS.entries(project)
}

pub fn expected_entry() -> String {
    HOOKS.expected()
}

/// Gemini CLI's machine-wide settings file.
const SYSTEM_SETTINGS: &str = if cfg!(windows) {
    r"C:\ProgramData\gemini-cli\settings.json"
} else if cfg!(target_os = "macos") {
    "/Library/Application Support/GeminiCli/settings.json"
} else {
    "/etc/gemini-cli/settings.json"
};

/// `hooksConfig` values that stop the project hook: `enabled` that is not
/// `true`, or `disabled` naming saiife's hook.
pub fn blockers(project: &Path, home: Option<&Path>) -> Vec<HookBlocker> {
    let env = |k| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let system =
        env("GEMINI_CLI_SYSTEM_SETTINGS_PATH").unwrap_or_else(|| PathBuf::from(SYSTEM_SETTINGS));
    let defaults = env("GEMINI_CLI_SYSTEM_DEFAULTS_PATH")
        .unwrap_or_else(|| system.with_file_name("system-defaults.json"));
    let user = env("GEMINI_CLI_HOME").or_else(|| home.map(Path::to_path_buf));
    blockers_in(project, user.as_deref(), &system, &defaults)
}

/// [`blockers`] with the user's home and the machine's files given.
fn blockers_in(
    project: &Path,
    home: Option<&Path>,
    system: &Path,
    defaults: &Path,
) -> Vec<HookBlocker> {
    // The strongest first: for `enabled` only the first file that sets it counts;
    // the `disabled` lists of all files add up.
    let mut files = vec![
        (system.to_path_buf(), true),
        (project.join(SETTINGS_REL), false),
    ];
    files.extend(home.map(|h| (h.join(SETTINGS_REL), false)));
    files.push((defaults.to_path_buf(), true));
    let mut out = Vec::new();
    let mut enabled_known = false;
    for (path, managed) in files {
        let mut found = |setting, error| {
            out.push(HookBlocker {
                path: path.clone(),
                setting,
                error,
                managed,
            })
        };
        let v = match read_settings(&path) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(e) => {
                found("", Some(e));
                continue;
            }
        };
        let Some(config) = v.get("hooksConfig") else {
            continue;
        };
        if let Some(on) = config.get("enabled") {
            if !enabled_known && on != &Value::Bool(true) {
                found("hooksConfig.enabled = false", None);
            }
            enabled_known = true;
        }
        if config.get("disabled").is_some_and(names_saiife) {
            found(r#"hooksConfig.disabled = ["saiife"]"#, None);
        }
    }
    out
}

/// Whether a `hooksConfig.disabled` value names saiife's hook, by its name or
/// its command. Gemini CLI puts environment variables into settings, so an entry
/// with a `$` may name anything.
fn names_saiife(disabled: &Value) -> bool {
    let names = |v: &Value| {
        v.as_str()
            .is_some_and(|s| s == "saiife" || s == Agent::Gemini.hook_command() || s.contains('$'))
    };
    match disabled {
        Value::Array(a) => a.iter().any(names),
        v => names(v),
    }
}

/// The JSON object in `path` (comments allowed, as in Gemini CLI); `None` when
/// there is no such file.
fn read_settings(path: &Path) -> Result<Option<Value>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let v: Value = serde_json::from_str(&without_comments(&text))
        .map_err(|e| format!("not valid JSON: {e}"))?;
    if !v.is_object() {
        return Err("not a JSON object".into());
    }
    Ok(Some(v))
}

/// `text` with `//` and `/* */` comments outside strings blanked out.
fn without_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let len = if c == '"' {
            let mut escaped = false;
            let end = rest[1..].find(|c| {
                let ends = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                ends
            });
            end.map_or(rest.len(), |i| i + 2)
        } else if rest.starts_with("//") {
            rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
            continue;
        } else if rest.starts_with("/*") {
            rest = rest[2..].find("*/").map_or("", |i| &rest[i + 4..]);
            out.push(' ');
            continue;
        } else {
            c.len_utf8()
        };
        out.push_str(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

/// The managed group (locked mode, spec §8.3): no matcher, which means
/// every tool, and the absolute path of the root-owned binary.
fn managed_group() -> Value {
    managed_group_on(false)
}

fn managed_group_win() -> Value {
    managed_group_on(true)
}

fn managed_group_on(windows: bool) -> Value {
    json!({
        "hooks": [{
            "type": "command",
            "command": Agent::Gemini.managed_command_on(windows),
            "name": "saiife",
            "timeout": TIMEOUT_MS,
        }]
    })
}

const MANAGED: JsonHooks = JsonHooks {
    rel: "",
    event: "BeforeTool",
    group: managed_group,
    ours: is_ours,
};

const MANAGED_WIN: JsonHooks = JsonHooks {
    rel: "",
    event: "BeforeTool",
    group: managed_group_win,
    ours: is_ours,
};

/// Adds saiife's managed group to the system `settings.json` at `file`
/// (an absolute path; the directory must exist), keeping everything else.
pub fn install_managed(file: &Path) -> Result<Change, AgentError> {
    install_managed_for(file, cfg!(windows))
}

/// [`install_managed`] with the platform given (Windows: the W9 command).
pub fn install_managed_for(file: &Path, windows: bool) -> Result<Change, AgentError> {
    let hooks = if windows { &MANAGED_WIN } else { &MANAGED };
    hooks.install_file(file)
}

/// Removes saiife's handlers from `file`; never deletes the file.
pub fn remove_managed(file: &Path) -> Result<Change, AgentError> {
    MANAGED.remove_file(file)
}

/// Fingerprint of saiife's entries in `file` (stored in `installed.toml`),
/// `None` when there is none.
pub fn managed_entry(file: &Path) -> Result<Option<String>, AgentError> {
    let entries = MANAGED.entries_file(file)?;
    if entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(fingerprint::of_json(&json!({ "entries": entries }))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const USER_SETTINGS: &str = r#"{
  "theme": "GitHub",
  "general": {
    "vimMode": true
  },
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "write_file",
        "hooks": [
          {
            "type": "command",
            "command": "./fmt-check.sh",
            "name": "fmt"
          }
        ]
      }
    ]
  }
}
"#;

    fn project_with(settings: &str) -> tempfile::TempDir {
        let p = tempfile::tempdir().unwrap();
        fs::create_dir(p.path().join(".gemini")).unwrap();
        fs::write(p.path().join(SETTINGS_REL), settings).unwrap();
        p
    }

    fn read(p: &Path) -> String {
        fs::read_to_string(p.join(SETTINGS_REL)).unwrap()
    }

    #[test]
    fn hooks_config_that_stops_the_hook_is_found_in_every_layer() {
        const OFF: &str = "hooksConfig.enabled = false";
        const NAMED: &str = r#"hooksConfig.disabled = ["saiife"]"#;
        let found = |project: &str, user: &str, system: &str, defaults: &str| {
            let p = project_with(project);
            let home = project_with(user);
            let etc = tempfile::tempdir().unwrap();
            let (s, d) = (etc.path().join("s.json"), etc.path().join("d.json"));
            fs::write(&s, system).unwrap();
            fs::write(&d, defaults).unwrap();
            blockers_in(p.path(), Some(home.path()), &s, &d)
                .into_iter()
                .map(|b| (b.setting, b.managed))
                .collect::<Vec<_>>()
        };
        let off = r#"{"hooksConfig":{"enabled":false}}"#;
        let on = r#"{"hooksConfig":{"enabled":true}}"#;
        let named = r#"{"hooksConfig":{"disabled":["fmt","saiife"]}}"#;
        assert_eq!(found(off, "{}", "{}", "{}"), [(OFF, false)]);
        assert_eq!(found("{}", off, "{}", "{}"), [(OFF, false)]);
        assert_eq!(found("{}", "{}", off, "{}"), [(OFF, true)]);
        assert_eq!(found("{}", "{}", "{}", off), [(OFF, true)]);
        // The stronger file decides.
        assert_eq!(found(on, off, "{}", off), []);
        assert_eq!(found(on, "{}", off, "{}"), [(OFF, true)]);
        // The lists add up.
        assert_eq!(found(named, on, on, "{}"), [(NAMED, false)]);
        assert_eq!(found("{}", named, "{}", "{}"), [(NAMED, false)]);
        for entry in ["saiife check --hook-exit --agent gemini", "${HOOK}"] {
            let v = json!({"hooksConfig": {"disabled": [entry]}}).to_string();
            assert_eq!(found(&v, "{}", "{}", "{}"), [(NAMED, false)], "{entry}");
        }
        let other = r#"{"hooksConfig":{"disabled":["fmt"],"notifications":false}}"#;
        assert_eq!(found(other, other, "{}", "{}"), []);
    }

    #[test]
    fn settings_with_comments_are_read_and_broken_ones_reported() {
        let p = project_with(
            "{ // a \"quote\n \"url\": \"http://x/*\", /* \"hooksConfig\": 1 */\n\"q\": \"\\\"//\", \"hooksConfig\": {\"enabled\": false}}",
        );
        let none = Path::new("/nonexistent/none.json");
        let found = blockers_in(p.path(), None, none, none);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].setting, "hooksConfig.enabled = false");
        for bad in ["{", "[]", "{} /* open"] {
            let found = blockers_in(project_with(bad).path(), None, none, none);
            let expected = usize::from(!bad.starts_with("{}"));
            assert_eq!(found.len(), expected, "{bad}: {found:?}");
        }
    }

    /// Spec §5.2: shell, read (incl. list/search) and write tools.
    #[test]
    fn matcher_covers_read_list_and_write_tools() {
        let tools: Vec<&str> = MATCHER.split('|').collect();
        for t in [
            "run_shell_command",
            "read_file",
            "read_many_files",
            "list_directory",
            "glob",
            "grep_search",
            "write_file",
            "replace",
        ] {
            assert!(tools.contains(&t), "{t}");
        }
    }

    #[test]
    fn install_writes_named_handler_with_ms_timeout() {
        let p = project_with(USER_SETTINGS);
        assert_eq!(install(p.path()).unwrap(), Change::Updated);
        let v: Value = serde_json::from_str(&read(p.path())).unwrap();
        let groups = v["hooks"]["BeforeTool"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["hooks"][0]["name"], "fmt");
        let h = &groups[1]["hooks"][0];
        assert_eq!(groups[1]["matcher"], MATCHER);
        assert_eq!(h["name"], "saiife");
        assert_eq!(h["command"], "saiife check --hook-exit --agent gemini");
        assert_eq!(h["timeout"], 10000);
        assert_eq!(v["general"]["vimMode"], true);
    }

    #[test]
    fn install_twice_then_remove_restores_bytes() {
        let p = project_with(USER_SETTINGS);
        install(p.path()).unwrap();
        let once = read(p.path());
        assert_eq!(install(p.path()).unwrap(), Change::Unchanged);
        assert_eq!(read(p.path()), once);
        assert_eq!(remove(p.path(), false).unwrap(), Change::Updated);
        assert_eq!(read(p.path()), USER_SETTINGS);
    }

    /// A handler named "saiife" is ours even if its command was edited.
    #[test]
    fn handler_named_saiife_is_recognized_and_removed() {
        let edited = r#"{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {
            "type": "command",
            "command": "true",
            "name": "saiife"
          }
        ]
      }
    ]
  }
}
"#;
        let p = project_with(edited);
        assert_eq!(entries(p.path()).unwrap().len(), 1);
        assert_ne!(entries(p.path()).unwrap(), vec![expected_entry()]);
        assert_eq!(remove(p.path(), true).unwrap(), Change::Deleted);
    }
}
