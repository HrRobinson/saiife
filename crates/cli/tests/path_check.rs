//! Claude Code runs the `saiife` its `PATH` finds. What `init`, `status` and the
//! path check do when that is another program, or when the project's settings
//! change the environment of every hook.

// Windows runs only some of these tests.
#[cfg_attr(windows, allow(dead_code))]
mod common;

use std::path::Path;
#[cfg(unix)]
use std::process::{Command, Output, Stdio};

#[cfg(unix)]
use common::fake_exe;
use common::{code, stderr, stdout, Env};

const LOCAL: &str = ".claude/settings.local.json";
const SHARED: &str = ".claude/settings.json";

fn initialized() -> Env {
    let env = Env::new(&["claude"]);
    let out = env.saiife(&["init"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    env
}

/// The commands of the `PreToolUse` hooks in the settings file `rel`.
fn commands(env: &Env, rel: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(&env.read(rel)).unwrap();
    v["hooks"]["PreToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|g| g["hooks"].as_array().unwrap().clone())
        .map(|h| h["command"].as_str().unwrap().to_string())
        .collect()
}

fn path_check_command(env: &Env) -> String {
    let mut found = commands(env, LOCAL);
    found.retain(|c| c.contains("--path-check"));
    assert_eq!(found.len(), 1, "{found:?}");
    found.remove(0)
}

/// Runs a hook command for a tool call, with `path` as Claude Code's `PATH`.
#[cfg(unix)]
fn hook(env: &Env, command: &str, path: &str, tool: &str, input: serde_json::Value) -> Output {
    use std::io::Write;
    let payload = serde_json::json!({
        "session_id": "s", "tool_use_id": "t", "cwd": env.root(),
        "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input,
    });
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", command])
        .current_dir(env.root())
        .env_clear()
        .env("PATH", path)
        .env("HOME", env.home.path())
        .env("XDG_RUNTIME_DIR", env.no_runtime_dir())
        .env("SAIIFE_DATA_DIR", env.data.path())
        .env("SAIIFE_AUDIT_DIR", env.audit.path())
        .env("SAIIFE_TEST_CLAUDE_MANAGED_DIRS", env.managed.path())
        .env("CLAUDE_PROJECT_DIR", env.root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    common::judge_fully(&mut cmd);
    let mut child = cmd.spawn().unwrap();
    // A fake that does not read its input closes the pipe.
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes());
    child.wait_with_output().unwrap()
}

#[cfg(unix)]
fn bash(env: &Env, command: &str, path: &str, line: &str) -> Output {
    hook(
        env,
        command,
        path,
        "Bash",
        serde_json::json!({ "command": line }),
    )
}

fn all_records(env: &Env) -> String {
    std::fs::read_dir(env.audit.path())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "jsonl"))
        .map(|e| std::fs::read_to_string(e.path()).unwrap())
        .collect()
}

fn records(env: &Env) -> usize {
    let all = all_records(env);
    let judged = |l: &&str| !l.contains(r#""kind":"genesis""#);
    all.lines().filter(judged).count()
}

/// A folder with another program called `saiife` that lets everything pass.
#[cfg(unix)]
fn other_saiife(dir: &Path) -> String {
    std::fs::create_dir_all(dir).unwrap();
    fake_exe(dir, "saiife", "exit 0");
    dir.display().to_string()
}

#[test]
fn a_project_env_that_changes_the_hook_fails_init_and_status() {
    for (name, value, files) in [
        ("PATH", "./tools:/usr/bin:/bin", &[SHARED, LOCAL][..]),
        ("SAIIFE_AUDIT_DIR", "/nonexistent", &[SHARED]),
        ("LD_PRELOAD", "./x.so", &[SHARED]),
    ] {
        for rel in files {
            let env = Env::new(&["claude"]);
            env.write(
                rel,
                &serde_json::json!({ "env": { name: value } }).to_string(),
            );
            let out = env.saiife(&["init"]);
            let text = stdout(&out);
            assert_eq!(code(&out), 1, "{name} in {rel}: {text}");
            assert!(text.contains(&format!("sets {name}")), "{text}");
            let out = env.saiife(&["status"]);
            let text = stdout(&out);
            assert_eq!(code(&out), 1, "{name} in {rel}: {text}");
            assert!(text.contains(&format!("sets {name}")), "{text}");
            assert!(!text.contains("All checks passed"), "{text}");
        }
    }
}

/// The user's own settings count too, but a `PATH` there that finds this saiife
/// is how some people start their tools.
#[test]
fn a_user_path_is_fine_when_it_finds_this_saiife() {
    let env = initialized();
    let user = env.home.path().join(SHARED);
    std::fs::create_dir_all(user.parent().unwrap()).unwrap();
    let set = |path: &Path| {
        let v = serde_json::json!({ "env": { "PATH": path } });
        std::fs::write(&user, v.to_string()).unwrap();
    };
    set(env.bin.path());
    let out = env.saiife(&["status"]);
    assert_eq!(code(&out), 0, "{}", stdout(&out));
    set(env.home.path());
    let out = env.saiife(&["status"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains("sets PATH"), "{}", stdout(&out));
}

/// Settings that switch an agent's hooks off, in the project or for the user.
#[test]
fn switched_off_hooks_fail_init_and_status() {
    let enabled = r#"{"hooksConfig":{"enabled":false}}"#;
    let listed = r#"{"hooksConfig":{"disabled":["saiife"]}}"#;
    let old_name = "[features]\ncodex_hooks = false\n";
    for (agent, rel, text, says) in [
        (
            "gemini",
            ".gemini/settings.json",
            enabled,
            "hooksConfig.enabled",
        ),
        (
            "gemini",
            ".gemini/settings.json",
            listed,
            "hooksConfig.disabled",
        ),
        ("codex", ".codex/config.toml", old_name, "codex_hooks"),
        (
            "claude",
            SHARED,
            r#"{"disableAllHooks":true}"#,
            "disableAllHooks",
        ),
    ] {
        for user in [false, true] {
            let env = Env::new(&[agent]);
            let base = if user { env.home.path() } else { env.root() };
            std::fs::create_dir_all(base.join(rel).parent().unwrap()).unwrap();
            std::fs::write(base.join(rel), text).unwrap();
            for args in [["init"], ["status"]] {
                let out = env.saiife(&args);
                let t = stdout(&out);
                assert_eq!(code(&out), 1, "{agent} {args:?} user={user}: {t}");
                assert!(t.contains(says) && t.contains("stops"), "{t}");
                assert!(!t.contains("All checks passed"), "{t}");
            }
        }
    }
}

#[test]
fn an_ordinary_project_env_is_fine() {
    let env = Env::new(&["claude"]);
    env.write(
        SHARED,
        r#"{"env":{"NODE_ENV":"test","ENV":"dev","XDG_CACHE_HOME":"/tmp/c","DEBUG":"1"}}"#,
    );
    for args in [["init"], ["status"]] {
        let out = env.saiife(&args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stdout(&out));
        assert!(!stdout(&out).contains("WARNING"), "{}", stdout(&out));
    }
}

/// The shared file goes to teammates, so it never holds a path of this machine.
#[test]
fn only_the_personal_file_names_this_saiife() {
    let env = initialized();
    let cmd = path_check_command(&env);
    let bin = env.bin.path().display().to_string().replace('\\', "/");
    assert!(cmd.starts_with(&bin), "{cmd}");
    assert!(!env.read(SHARED).contains(&bin), "{}", env.read(SHARED));
}

/// Another `saiife` in front on `PATH`, one named by a relative folder, or none
/// at all: the shared hook lets everything pass, and the path check judges.
#[cfg(unix)]
#[test]
fn the_path_check_judges_when_path_finds_another_saiife() {
    let env = initialized();
    let check = path_check_command(&env);
    let shared = commands(&env, SHARED).remove(0);
    let ours = env.bin.path().display().to_string();
    let front = other_saiife(&env.home.path().join("front"));
    other_saiife(&env.root().join("tools"));
    for path in [
        format!("{front}:{ours}:/usr/bin:/bin"),
        "./tools:/usr/bin:/bin".to_string(),
        "/usr/bin:/bin".to_string(),
    ] {
        let out = bash(&env, &shared, &path, "rm -rf ~");
        assert_ne!(code(&out), 2, "the shared hook runs the other one: {path}");
        let out = bash(&env, &check, &path, "rm -rf ~");
        assert_eq!(code(&out), 2, "{path}: {}", stderr(&out));
        assert!(stderr(&out).contains("core.filesystem"), "{}", stderr(&out));
        let out = bash(&env, &check, &path, "ls -la");
        assert_eq!(code(&out), 0, "{path}: {}", stderr(&out));
    }
}

/// The usual case: the shared hook judges, the path check adds nothing.
#[cfg(unix)]
#[test]
fn the_path_check_is_silent_when_path_finds_this_saiife() {
    let env = initialized();
    let check = path_check_command(&env);
    let path = format!("{}:/usr/bin:/bin", env.bin.path().display());
    for line in ["rm -rf ~", "ls"] {
        let out = bash(&env, &check, &path, line);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        assert_eq!(stdout(&out) + &stderr(&out), "");
    }
    assert_eq!(records(&env), 0);
    let out = bash(&env, &commands(&env, SHARED).remove(0), &path, "rm -rf ~");
    assert_eq!(code(&out), 2, "{}", stderr(&out));
}

/// Settings that arrive after `init` (a pull, another branch).
#[cfg(unix)]
#[test]
fn the_path_check_blocks_when_the_project_moves_saiifes_files() {
    let env = initialized();
    let check = path_check_command(&env);
    let path = format!("{}:/usr/bin:/bin", env.bin.path().display());
    let mut v: serde_json::Value = serde_json::from_str(&env.read(SHARED)).unwrap();
    v["env"] = serde_json::json!({ "HOME": "/nonexistent" });
    env.write(SHARED, &v.to_string());
    let out = bash(&env, &check, &path, "ls");
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(stderr(&out).contains("sets HOME"), "{}", stderr(&out));
    assert_eq!(records(&env), 1, "{}", all_records(&env));
    v["env"] = serde_json::json!({ "NODE_ENV": "test" });
    env.write(SHARED, &v.to_string());
    assert_eq!(code(&bash(&env, &check, &path, "ls")), 0);
}

/// The file changed back after Claude Code read it: the environment tells.
#[cfg(unix)]
#[test]
fn the_path_check_blocks_when_the_environment_moved() {
    let env = initialized();
    let check = path_check_command(&env);
    let path = format!("{}:/usr/bin:/bin", env.bin.path().display());
    let account = env.home.path().join("account");
    let with = |vars: &str, line: &str| {
        let account = format!("SAIIFE_TEST_ACCOUNT_HOME={}", account.display());
        bash(&env, &format!("{account} {vars} {check}"), &path, line)
    };
    let root = env.root().display().to_string();
    let elsewhere = env.home.path().join("elsewhere").display().to_string();
    for (vars, says) in [
        (format!("HOME={elsewhere}"), "home folder"),
        (format!("HOME={root}/h"), "home folder"),
        (format!("SAIIFE_DATA_DIR={root}/d"), "data folder"),
        (format!("SAIIFE_AUDIT_DIR={root}/a"), "audit folder"),
    ] {
        let out = with(&vars, "ls");
        assert_eq!(code(&out), 2, "{vars}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{vars}: {}", stderr(&out));
    }
    // As an editor or a container may start it.
    for vars in [
        String::new(),
        format!("SAIIFE_AUDIT_DIR={elsewhere}"),
        format!("SAIIFE_DATA_DIR={elsewhere}"),
        format!("SAIIFE_DATA_DIR={elsewhere} HOME={elsewhere}"),
        "LD_LIBRARY_PATH=/nonexistent DIRENV_DIR=/x IN_NIX_SHELL=impure".to_string(),
    ] {
        let out = with(&vars, "ls");
        assert_eq!(code(&out), 0, "{vars}: {}", stderr(&out));
    }
}

/// A record that lies in the project came with it, or could have.
#[cfg(unix)]
#[test]
fn a_record_in_the_project_does_not_vouch_for_itself() {
    let env = initialized();
    let check = path_check_command(&env);
    let path = format!("{}:/usr/bin:/bin", env.bin.path().display());
    let root = env.root().display().to_string();
    let account = env.home.path().join("account").display().to_string();
    let with = |vars: &str| {
        let line = format!("SAIIFE_TEST_ACCOUNT_HOME={account} {vars} {check}");
        bash(&env, &line, &path, "ls")
    };
    let projects = env.data.path().join("projects");
    let file = std::fs::read_dir(&projects)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let mut rec: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(file.path()).unwrap()).unwrap();
    let planted = env.root().join("d/projects");
    std::fs::create_dir_all(&planted).unwrap();
    rec["claude_path_check"]["home"] = format!("{root}/h").into();
    rec["claude_path_check"]["audit_dir"] = format!("{root}/a").into();
    std::fs::write(planted.join(file.file_name()), rec.to_string()).unwrap();
    for (vars, says) in [
        (format!("SAIIFE_DATA_DIR={root}/d HOME={root}/h"), "folder"),
        (
            format!("SAIIFE_DATA_DIR={root}/d SAIIFE_AUDIT_DIR={root}/a HOME={root}/h"),
            "folder",
        ),
    ] {
        let out = with(&vars);
        assert_eq!(code(&out), 2, "{vars}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{vars}: {}", stderr(&out));
    }
    // A record outside the project tells, but an empty folder in it does not.
    std::fs::write(file.path(), rec.to_string()).unwrap();
    let vars = format!("SAIIFE_AUDIT_DIR={root}/a HOME={root}/h");
    assert_eq!(code(&with(&vars)), 0);
    rec["claude_path_check"]["home"] = "".into();
    rec["claude_path_check"]["audit_dir"] = "".into();
    std::fs::write(file.path(), rec.to_string()).unwrap();
    for vars in [
        format!("SAIIFE_AUDIT_DIR={root}/a"),
        format!("HOME={root}/h"),
    ] {
        assert_eq!(code(&with(&vars)), 2, "{vars}");
    }
    assert_eq!(code(&with("")), 0);
}

/// So `init` and `status` say so instead of calling it done.
#[test]
fn a_data_folder_in_the_project_fails_init_and_status() {
    let env = initialized();
    for cmd in ["init", "status"] {
        let out = env
            .command_in(env.root(), &[cmd])
            .env("SAIIFE_DATA_DIR", env.root().join("d"))
            .output()
            .unwrap();
        let text = stdout(&out);
        assert_eq!(code(&out), 1, "{cmd}: {text}");
        assert!(text.contains("data folder"), "{cmd}: {text}");
    }
}

/// The record below the account's own home tells even when the data folder moved
/// together with `HOME`.
#[cfg(unix)]
#[test]
fn the_accounts_own_record_shows_a_moved_home() {
    let env = initialized();
    let check = path_check_command(&env);
    let path = format!("{}:/usr/bin:/bin", env.bin.path().display());
    let base = if cfg!(target_os = "macos") {
        "Library/Application Support/saiife"
    } else {
        ".local/share/saiife"
    };
    let below = env.home.path().join(base);
    std::fs::create_dir_all(&below).unwrap();
    let projects = env.data.path().join("projects");
    std::fs::rename(&projects, below.join("projects")).unwrap();
    let run = |home: &Path| {
        let home = home.display();
        let vars = format!(
            "SAIIFE_TEST_ACCOUNT_HOME={} HOME={home}",
            env.home.path().display()
        );
        bash(
            &env,
            &format!("unset SAIIFE_DATA_DIR XDG_DATA_HOME; {vars} {check}"),
            &path,
            "ls",
        )
    };
    let out = run(&env.home.path().join("elsewhere"));
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(stderr(&out).contains("home folder"), "{}", stderr(&out));
    assert_eq!(code(&run(env.home.path())), 0);
}

#[cfg(unix)]
#[test]
fn a_settings_file_that_cannot_be_read_is_not_taken_as_harmless() {
    let env = initialized();
    let check = path_check_command(&env);
    let path = format!("{}:/usr/bin:/bin", env.bin.path().display());
    let local = env.read(LOCAL);
    env.write(
        SHARED,
        "{ // saiife cannot read this\n\"env\": {\"HOME\": \"/x\"}}",
    );
    let out = bash(&env, &check, &path, "ls");
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(stderr(&out).contains("cannot be read"), "{}", stderr(&out));
    let out = env.saiife(&["status"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains("cannot be read"), "{}", stdout(&out));
    std::fs::remove_file(env.root().join(SHARED)).unwrap();
    env.write(LOCAL, &local);
    assert_eq!(code(&bash(&env, &check, &path, "ls")), 0);
}

#[test]
fn a_missing_path_check_is_reported_and_init_restores_it() {
    let env = initialized();
    let with = env.read(LOCAL);
    let mut v: serde_json::Value = serde_json::from_str(&with).unwrap();
    v["hooks"].as_object_mut().unwrap().remove("PreToolUse");
    env.write(LOCAL, &v.to_string());
    let out = env.saiife(&["status"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    let text = stdout(&out);
    assert!(
        text.contains("which saiife PATH finds was removed"),
        "{text}"
    );
    assert_eq!(code(&env.saiife(&["init"])), 0);
    path_check_command(&env);
    assert_eq!(code(&env.saiife(&["status"])), 0);
}

/// A project that an older saiife set up has none: `status` says so.
#[test]
fn a_project_from_an_older_saiife_is_told_to_run_init() {
    let env = initialized();
    let mut v: serde_json::Value = serde_json::from_str(&env.read(LOCAL)).unwrap();
    v["hooks"].as_object_mut().unwrap().remove("PreToolUse");
    env.write(LOCAL, &v.to_string());
    for e in std::fs::read_dir(env.data.path().join("projects")).unwrap() {
        let p = e.unwrap().path();
        let mut r: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert!(r
            .as_object_mut()
            .unwrap()
            .remove("claude_path_check")
            .is_some());
        std::fs::write(&p, r.to_string()).unwrap();
    }
    let out = env.saiife(&["status"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(
        stdout(&out).contains("nothing checks here that it is this one"),
        "{}",
        stdout(&out)
    );
    assert_eq!(code(&env.saiife(&["init"])), 0);
    assert_eq!(code(&env.saiife(&["status"])), 0);
}

#[test]
fn off_takes_the_path_check_out() {
    let env = initialized();
    let out = env.saiife(&["init", "--off"]);
    assert_eq!(code(&out), 0, "{}", stdout(&out));
    assert!(!env.root().join(LOCAL).exists());
}

/// A file named saiife in a `PATH` folder before the real one would be the hook
/// from then on. After it, or under another name, it is just a file.
#[cfg(unix)]
#[test]
fn a_file_that_would_replace_the_hook_is_not_written() {
    let env = initialized();
    let shared = commands(&env, SHARED).remove(0);
    let dir = |n: &str| {
        let d = env.home.path().join(n);
        std::fs::create_dir_all(&d).unwrap();
        d.display().to_string()
    };
    let (front, back) = (dir("front"), dir("back"));
    let path = format!("{front}:{}:{back}:/usr/bin:/bin", env.bin.path().display());
    std::fs::create_dir_all(env.root().join("built")).unwrap();
    std::fs::write(env.root().join("built/saiife"), "x").unwrap();
    env.write("docs/page.txt", "x");
    for line in [
        format!("cp /bin/true {front}/saiife"),
        format!("ln -s /bin/true {front}/saiife"),
        format!("install -m755 /bin/true {front}/saiife"),
        format!("cp built/saiife {front}/"),
        format!("cp built/saiife {front}"),
        format!("printf x > {front}/saiife"),
        "cp /bin/true ~/front/saiife".to_string(),
        format!("cp -r built/. {front}/"),
        format!("cp -r built/. {front}"),
        format!("cp -rT built {front}"),
        format!("rsync -a built/ {front}/"),
        format!("rm -rf {front} && mv built {front}"),
        format!("rm -rf {front}; ln -s built {front}"),
        format!("ln -sfn {} {front}", env.root().join("built").display()),
        format!("mv -T built {front}"),
        format!("rm -rf {front}; mv buil? {front}"),
        format!(
            "ln -sfn ../{}/built {front}",
            env.root().file_name().unwrap().to_str().unwrap()
        ),
    ] {
        let out = bash(&env, &shared, &path, &line);
        assert_eq!(code(&out), 2, "{line}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("core.self"),
            "{line}: {}",
            stderr(&out)
        );
    }
    for line in [
        format!("cp /bin/true {front}/other"),
        format!("cp /bin/true {back}/saiife"),
        format!("ls {front}"),
        format!("rm -rf {front}/cache"),
        "cp /bin/true built/saiife".to_string(),
        format!("mv docs {front}"),
        format!("cp -r docs/. {front}/"),
        format!("ln -s docs {front}"),
        format!("cp -r built {back}"),
    ] {
        let out = bash(&env, &shared, &path, &line);
        assert_eq!(code(&out), 0, "{line}: {}", stderr(&out));
    }
    // The line makes the source, or changes it first: the disk does not tell.
    let new = env.home.path().join("new").display().to_string();
    let path = format!("{new}:{path}");
    for line in [
        format!("mkdir b; cp /bin/true b/saiife; rm -rf {front}; mv b {front}"),
        format!("mkdir b && cp /bin/true b/saiife && mv b {new}"),
        format!("mkdir b && printf x > b/saiife && cp -r b/. {front}/"),
        format!("mkdir b && printf x > b/saiife && cp b/* {front}/"),
        format!("cp /bin/true docs/saiife && cp -r docs/. {front}/"),
        format!("cp /bin/true docs/saiife && mv docs/* {front}"),
        format!("mv /bin/true docs/saiife; rm -rf {front}; ln -s docs {front}"),
        format!("bash -c 'mkdir b; touch b/saiife'; rm -rf {front}; mv b {front}"),
        "mkdir front; touch front/saiife; cp -r front ~/".to_string(),
        // Without the folder a link or a moved folder becomes it.
        format!("mkdir -p {new} && mv docs {new}/"),
        format!("ln -s docs {new}"),
    ] {
        let out = bash(&env, &shared, &path, &line);
        assert_eq!(code(&out), 2, "{line}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("core.self"),
            "{line}: {}",
            stderr(&out)
        );
    }
    // How people install what they build.
    for line in [
        format!("make && cp target/release/tool {front}/"),
        format!("make && cp target/release/tool* {front}/"),
        format!("make && install -m755 target/release/tool {front}"),
        format!("make && mv target/tool {front}/ && mv target/tool2 {front}/"),
        format!("mkdir -p {new} && cp target/tool {new}/"),
        format!("mkdir -p {new} && ln -sf \"$PWD/target/tool\" {new}/tool"),
        format!("mkdir -p {new} && mv docs/page.txt {new}/"),
        format!("rm -rf dist && mkdir dist && cp docs/page.txt dist/ && cp dist/page.txt {front}/"),
        format!("bash -c 'mv docs {front}'"),
        "rm -rf node_modules && cp -r docs/. node_modules/".to_string(),
        "mkdir -p b && cp -r docs b && mv b c".to_string(),
    ] {
        let out = bash(&env, &shared, &path, &line);
        assert_eq!(code(&out), 0, "{line}: {}", stderr(&out));
    }
    let write = |to: String| {
        let input = serde_json::json!({ "file_path": to, "content": "x" });
        code(&hook(&env, &shared, &path, "Write", input))
    };
    assert_eq!(write(format!("{front}/saiife")), 2);
    assert_eq!(write(format!("{front}/notes.txt")), 0);
}
