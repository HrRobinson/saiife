mod common;

use common::{code, stderr, stdout, Env};

#[test]
fn packs_shows_what_is_on_here() {
    let env = Env::new(&[]);
    let out = env.saiife(&["packs"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("showing the defaults"));
    env.write(
        ".saiife/config.toml",
        "version = 1\npacks = [\"db.postgres\"]\n",
    );
    let out = env.saiife(&["packs"]);
    let text = stdout(&out);
    let pg = text
        .lines()
        .find(|l| l.starts_with("db.postgres "))
        .unwrap();
    assert!(pg.contains(" off     on "), "{pg}");
    assert!(text.lines().count() >= 12, "{text}");
}

/// A broken project config never breaks `saiife packs`: warn, show defaults.
#[test]
fn broken_config_warns_and_shows_the_defaults() {
    let env = Env::new(&[]);
    env.write(".saiife/config.toml", "packs = [\n");
    let out = env.saiife(&["packs"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("using the default packs only"),
        "{}",
        stderr(&out)
    );
    let text = stdout(&out);
    let git = text.lines().find(|l| l.starts_with("core.git ")).unwrap();
    assert!(git.contains(" on      on "), "{git}");
    let pg = text
        .lines()
        .find(|l| l.starts_with("db.postgres "))
        .unwrap();
    assert!(pg.contains(" off     off "), "{pg}");
}

/// With `SAIIFE_AUDIT_DIR` unset the audit dir defaults to one under the
/// user's data dir; a relative HOME (and no XDG_DATA_HOME) leaves that
/// default undeterminable too, so the audit-dir rules cannot apply and
/// `packs <id>` marks them inactive.
// Windows always finds the data dir through the known folder (ruling P4), so a
// relative profile leaves nothing undeterminable and the note never appears.
#[cfg(unix)]
#[test]
fn explain_prints_inactive_note() {
    let env = Env::new(&[]);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_saiife"))
        .args(["packs", "core.self"])
        .current_dir(env.root())
        .env("PATH", env.bin.path())
        .env("HOME", "relative-home")
        .env_remove("XDG_DATA_HOME")
        .env("SAIIFE_DATA_DIR", env.data.path())
        .env_remove("SAIIFE_AUDIT_DIR")
        .output()
        .unwrap();
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}");
    assert!(
        text.contains("(inactive here: $SAIIFE_AUDIT_DIR is not set)"),
        "{text}"
    );
}

#[test]
fn packs_lists_user_packs() {
    let env = Env::new(&[]);
    let dir = common::personal_packs_dir(env.home.path());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("user.t.toml"),
        "[pack]\nid = \"user.t\"\nname = \"Mine\"\ntriggers = [\"deploy-prod\"]\n[[deny]]\nid = \"no-prod\"\npattern = '^deploy-prod\\b'\nreason = \"never deploy prod\"\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        env.command_in(env.root(), args)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap()
    };
    let out = run(&["packs"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    let row = text.lines().find(|l| l.starts_with("user.t ")).unwrap();
    assert!(row.contains(" user ") && row.contains("    1"), "{row}");
    let out = run(&["packs", "user.t"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.starts_with("user.t — Mine\n"), "{text}");
    assert!(text.contains("user pack: always on"), "{text}");
    assert!(text.contains("  deny   ^deploy-prod"), "{text}");
    assert!(text.contains("never deploy prod"), "{text}");
}

/// `test`, `explain` and `packs` read the project's packs the same way: a pack
/// that `.saiife/config.toml` turns on judges in `test` and `explain` too.
#[test]
fn test_and_explain_use_the_project_packs() {
    let env = Env::new(&[]);
    let cmd = "psql -c 'DROP TABLE users'";
    assert_eq!(code(&env.saiife(&["test", cmd])), 0);
    env.write(
        ".saiife/config.toml",
        "version = 1\npacks = [\"db.postgres\"]\n",
    );
    let out = env.saiife(&["test", cmd]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let out = env.saiife(&["explain", cmd]);
    assert!(stdout(&out).contains("db.postgres"), "{}", stdout(&out));
    // The packs table agrees.
    let out = env.saiife(&["packs"]);
    let text = stdout(&out);
    let pg = text
        .lines()
        .find(|l| l.starts_with("db.postgres "))
        .unwrap();
    assert!(pg.contains(" off     on "), "{pg}");
}

/// An unknown pack in the project config is warned about once, by each command.
#[test]
fn project_pack_warning_is_shown_once() {
    let env = Env::new(&[]);
    env.write(
        ".saiife/config.toml",
        "version = 1\npacks = [\"db.oracle\"]\n",
    );
    for args in [&["test", "ls"][..], &["packs"][..]] {
        let out = env.saiife(args);
        let err = stderr(&out);
        assert_eq!(
            err.matches("unknown pack \"db.oracle\"").count(),
            1,
            "{args:?}: {err}"
        );
    }
}

#[test]
fn packs_json_lists_builtins() {
    let env = Env::new(&[]);
    let out = env.saiife(&["packs", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let packs = v["packs"].as_array().unwrap();
    let ids: Vec<&str> = packs.iter().map(|p| p["id"].as_str().unwrap()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    assert!(ids.iter().all(|i| !i.starts_with("user.")), "{ids:?}");
    let git = packs.iter().find(|p| p["id"] == "core.git").unwrap();
    assert_eq!(git["default_on"], true);
    assert!(git["summary"].as_str().is_some_and(|s| !s.is_empty()));
    let rules: Vec<&str> = git["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert!(rules.contains(&"force-push"), "{rules:?}");
    let pg = packs.iter().find(|p| p["id"] == "db.postgres").unwrap();
    assert_eq!(pg["default_on"], false);
}
