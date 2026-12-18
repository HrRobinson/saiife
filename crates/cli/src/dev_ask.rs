//! The developer `[guard] ask` (first-run phase 2): the rules whose deny the
//! developer hook parks with the personal broker instead of only denying.
//! They come from the personal broker's config (`personal_paths().config`)
//! and its drop-ins, as the broker loads them: `[guard] ask` plus every user
//! pack rule with `ask = true` (`saiife_policy::load_system` merges those).
//!
//! Every entry must name a deny rule of an active pack
//! ([`saiife_policy::check_guard_ask`], as the broker checks at load): an
//! unknown one is a config error, never a silent allow. The hook answers an
//! error here with the plain deny it already has (fail closed).

use std::path::{Path, PathBuf};

/// The merged `[guard] ask` of the developer config at `config`. No file:
/// nothing is asked (`Ok(vec![])`). A config that does not load, or an
/// entry that names no rule of an active pack: `Err` naming the file.
pub(crate) fn load(config: &Path) -> Result<Vec<String>, String> {
    match std::fs::symlink_metadata(config) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        _ => {}
    }
    let loaded =
        saiife_policy::load_system(config).map_err(|e| crate::text::for_agent(&e.to_string()))?;
    let cfg = &loaded.config;
    if cfg.guard.ask.is_empty() {
        return Ok(Vec::new());
    }
    saiife_policy::check_guard_ask(cfg, &crate::policy_cmd::pack_catalog())
        .map_err(|e| crate::text::for_agent(&format!("{}: {e}", config.display())))?;
    Ok(cfg.guard.ask.clone())
}

/// The developer config: the personal broker's `config.toml`, found as the
/// broker finds it. `None` without a home directory or usable paths.
pub(crate) fn config_path() -> Option<PathBuf> {
    let home = saiife_win::profile::home_dir();
    // Any absolute runtime dir satisfies `personal_paths` (the socket dir
    // is not needed to find the config), as `check::dev_user_packs` does.
    let env = |k: &str| match k {
        "XDG_RUNTIME_DIR" => Some(std::ffi::OsString::from("/")),
        _ => std::env::var_os(k),
    };
    saiife_system::personal::personal_paths(&env, home.as_deref())
        .ok()
        .map(|p| p.config)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config dir holding `config.toml` with `text`, and the user pack
    /// files `packs` (`(file name, text)`).
    fn dir_with(text: &str, packs: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let cfg = t.path().join("config.toml");
        std::fs::write(&cfg, text).unwrap();
        if !packs.is_empty() {
            let d = t.path().join("policy.d/packs");
            std::fs::create_dir_all(&d).unwrap();
            for (name, body) in packs {
                std::fs::write(d.join(name), body).unwrap();
            }
        }
        (t, cfg)
    }

    /// A real `pack/rule` of a default-on built-in pack.
    fn builtin_rule() -> String {
        let cat = crate::policy_cmd::pack_catalog();
        let p = cat
            .iter()
            .find(|p| p.default_on && !p.rules.is_empty())
            .expect("a default-on pack with rule ids");
        format!("{}/{}", p.id, p.rules[0])
    }

    const DEMO_PACK: &str = "[pack]\nid = \"user.t\"\ntriggers = [\"zz\"]\n[[deny]]\nid = \"asked\"\npattern = '^zz asked'\nreason = \"r\"\nask = true\n";

    #[test]
    fn missing_config_asks_nothing() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(load(&t.path().join("config.toml")), Ok(Vec::new()));
    }

    #[test]
    fn known_builtin_and_user_rules_load() {
        let rule = builtin_rule();
        let (_t, cfg) = dir_with(
            &format!("version = 2\n[guard]\nask = [{rule:?}]\n"),
            &[("t.toml", DEMO_PACK)],
        );
        let ask = load(&cfg).unwrap();
        assert!(ask.contains(&rule), "{ask:?}");
        assert!(ask.contains(&"user.t/asked".to_string()), "{ask:?}");
    }

    #[test]
    fn unknown_rule_is_an_error() {
        let rule = builtin_rule();
        let pack = rule.split('/').next().unwrap();
        let (_t, cfg) = dir_with(
            &format!("version = 2\n[guard]\nask = [\"{pack}/no-such-rule\"]\n"),
            &[],
        );
        let e = load(&cfg).unwrap_err();
        assert!(
            e.contains("core.filesystem does not have") && !e.contains("no-such-rule"),
            "{e}"
        );
        assert!(e.contains("config.toml"), "{e}");
        let (_t, cfg) = dir_with("version = 2\n[guard]\nask = [\"nope.pack/x\"]\n", &[]);
        assert!(load(&cfg).unwrap_err().contains("that is not active"));
    }

    #[test]
    fn bad_shape_is_an_error() {
        let (_t, cfg) = dir_with("version = 2\n[guard]\nask = [\"nope\"]\n", &[]);
        assert!(load(&cfg).unwrap_err().contains("not valid"));
        let (_t, cfg) = dir_with("version = [\n", &[]);
        assert!(load(&cfg).is_err());
    }
}
