//! Which packs a project turns on (spec §5.1, §9.1 precedence): default-on
//! packs always, plus the opt-in packs listed in the nearest
//! `.saiife/config.toml`, plus any `--pack` given on the command line.

use std::path::{Path, PathBuf};

use saiife_agents::config::{self, CONFIG_REL};
use saiife_agents::integrity::{self, Integrity};
use saiife_audit::mask::{mask, mask_cut};
use saiifeguard::Pack;

use crate::text::sanitize;

/// The saiife project `status`, `init` and `init --off` work on: the
/// nearest directory at or above `cwd` that holds `.saiife/config.toml` as a
/// file or has an integrity record on this machine; `cwd` if none does.
/// A project whose config was removed is still found by its record, so
/// `init` restores that project instead of re-baselining a parent's config
/// or starting a new project below it. A stray `.saiife/` with neither does
/// not count. (The hook's own lookup is config-only:
/// `config::find_project_root`.)
pub fn project_root(cwd: &Path) -> PathBuf {
    cwd.ancestors()
        .find(|d| d.join(CONFIG_REL).is_file() || has_record(d))
        .unwrap_or(cwd)
        .to_path_buf()
}

/// `dir` has a loadable integrity record on this machine (`saiife init`
/// ran there).
pub fn has_record(dir: &Path) -> bool {
    integrity::record_path(dir)
        .ok()
        .flatten()
        .is_some_and(|p| matches!(Integrity::load(&p), Ok(Some(_))))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProjectPacks {
    /// Directory holding `.saiife/config.toml` as a file, if one was found.
    pub root: Option<PathBuf>,
    /// Directory of the config the packs were read from: `root`, or one above
    /// it when that cannot be used.
    pub used: Option<PathBuf>,
    /// Known pack ids from the config, in file order.
    pub enabled: Vec<String>,
    /// Plain-language problems (unknown ids, unreadable config). Never fatal.
    pub warnings: Vec<String>,
    /// The same problems without what saiife does about them: some packs the
    /// project asks for are not on.
    pub problems: Vec<String>,
    /// Hex SHA-256 of the bytes of `root`'s config, from the same read;
    /// `None` without a config or when it could not be read.
    pub config_sha256: Option<String>,
}

/// Find the project config at or above `start` and read its packs. Unknown
/// pack ids are warned about and ignored. A config that cannot be used is a
/// problem, and the packs come from the next one above it: a broken entry in
/// a subfolder must not switch the project's packs off.
pub fn project_packs(start: &Path, known: &[Pack]) -> ProjectPacks {
    project_packs_known(
        start,
        |id| known.iter().any(|p| p.id == id),
        || known.iter().map(|p| p.id.clone()).collect(),
    )
}

/// `project_packs` with `known` telling which pack ids exist, and `all`
/// listing them.
pub fn project_packs_known(
    start: &Path,
    known: impl Fn(&str) -> bool,
    all: impl Fn() -> Vec<String>,
) -> ProjectPacks {
    let mut out = ProjectPacks {
        root: config::find_project_root(start),
        ..Default::default()
    };
    let mut unusable: Vec<String> = Vec::new();
    let mut more = 0usize;
    let mut cfg = None;
    // Every level up to the first usable config is read, however many broken
    // ones there are: ending early would switch the project's packs off. Only
    // too many of them end it (`MAX_BROKEN_BYTES`), so that they cannot use up
    // the hook's time; which packs are on is then unknown, so all of them are.
    let mut bytes = 0;
    let mut gave_up = false;
    for dir in start.ancestors().filter(|d| config::has_config(d)) {
        let loaded = config::load_hashed(dir);
        if out.root.as_deref() == Some(dir) {
            out.config_sha256 = loaded.sha256;
        }
        match loaded.config {
            Ok(c) => {
                cfg = Some((dir, c));
                break;
            }
            Err(e) if unusable.len() < MAX_NAMED => unusable.push(e.to_string()),
            Err(_) => more += 1,
        }
        let file = dir.join(CONFIG_REL);
        bytes += if file.is_symlink() || dir.join(".saiife").is_symlink() {
            config::MAX_CONFIG_BYTES
        } else {
            let size = std::fs::metadata(&file).map_or(0, |m| m.len());
            size.clamp(MIN_LEVEL_BYTES, config::MAX_CONFIG_BYTES)
        };
        if bytes > MAX_BROKEN_BYTES {
            gave_up = true;
            break;
        }
    }
    if more > 0 {
        unusable.push(format!("{more} more like that above it"));
    }
    let mut problem = |what: String, then: &str| {
        let what = sanitize(&mask(&what));
        out.warnings.push(format!("{what}; {then}"));
        out.problems.push(what);
    };
    let then = match &cfg {
        Some((dir, _)) => sanitize(&format!("using the packs of {}", dir.display())),
        None if gave_up => "too many to read them all, so every built-in pack is on".to_string(),
        None => "using the default packs only".to_string(),
    };
    for e in unusable {
        problem(e, &then);
    }
    if gave_up {
        out.enabled = all();
    }
    let Some((dir, cfg)) = cfg else {
        return out;
    };
    let path = dir.join(CONFIG_REL);
    let (enabled, unknown): (Vec<_>, Vec<_>) = cfg.packs.into_iter().partition(|id| known(id));
    for id in unknown.iter().take(MAX_NAMED) {
        let id = mask_cut(id, MAX_ID_BYTES);
        problem(
            format!("unknown pack {id:?} in {}", path.display()),
            "ignored",
        );
    }
    if let Some(more @ 1..) = unknown.len().checked_sub(MAX_NAMED) {
        problem(
            format!("{more} more unknown packs in {}", path.display()),
            "ignored",
        );
    }
    if cfg.not_text > 0 {
        problem(
            format!(
                "`packs` in {} has entries that are not text ({})",
                path.display(),
                cfg.not_text
            ),
            "ignored",
        );
    }
    out.enabled = enabled;
    out.used = Some(dir.to_path_buf());
    out
}

/// The most bytes of unusable configs looked at for one call, and what one
/// counts for at least: a folder or a dead link has no size and still costs a
/// look. A link counts as the largest file: finding out where it leads walks
/// the whole path. So 8 of the largest files or links, or 128 small entries.
const MAX_BROKEN_BYTES: u64 = 512 * 1024;
const MIN_LEVEL_BYTES: u64 = 4096;

/// The most unusable configs and unknown packs named one by one (all of them
/// count), and the most of each pack name: the file is not trusted, and what
/// is said about it reaches the agent and the audit log.
const MAX_NAMED: usize = 5;
const MAX_ID_BYTES: usize = 64;

/// What in a project config does nothing, for a person to read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConfigNotes {
    /// Probably a mistake: keys saiife does not know, values it cannot use.
    pub unused: Vec<String>,
    /// Left out on purpose, in locked mode.
    pub dropped: Vec<String>,
}

impl ConfigNotes {
    pub fn all(self) -> impl Iterator<Item = String> {
        self.unused.into_iter().chain(self.dropped)
    }
}

/// The [`ConfigNotes`] of the config in `dir`; none when it cannot be read or
/// is no TOML, which its other readers say. For `status`, `init` and
/// `doctor` only, never for the hook: whoever wrote the project chose the
/// keys, and the hook's words reach the agent. So a key is quoted, masked,
/// short and on one line, and only the first few are named.
pub fn config_notes(dir: &Path, locked: bool) -> ConfigNotes {
    use saiife_policy::{merge_project, parse_project, unknown_keys, Mode};
    let mut out = ConfigNotes::default();
    let Ok(Some(bytes)) = config::read_config_bytes(dir) else {
        return out;
    };
    let is_toml = std::str::from_utf8(&bytes).is_ok_and(|t| t.parse::<toml::Table>().is_ok());
    if !is_toml {
        return out;
    }
    let file = saiife_win::display::shown(&dir.join(CONFIG_REL));
    let line = |what: String| sanitize(&mask(&format!("{file}: {what}")));
    let quoted = |s: &str| format!("{:?}", mask_cut(s, MAX_ID_BYTES));
    let capped = |mut notes: Vec<String>, what: &str| {
        let more = notes.len().saturating_sub(MAX_NAMED);
        notes.truncate(MAX_NAMED);
        if more > 0 {
            notes.push(line(format!("{more} more {what}")));
        }
        notes
    };
    let unknown = unknown_keys(&bytes)
        .into_iter()
        .map(|u| {
            let place = u
                .service
                .map(|s| format!(" in [services.{}]", quoted(&s)))
                .unwrap_or_default();
            let near = u
                .near
                .map(|n| format!("; did you mean {n:?}?"))
                .unwrap_or_default();
            line(format!(
                "saiife does not know the key {}{place}, so it does nothing{near}",
                quoted(&u.key)
            ))
        })
        .collect();
    out.unused = capped(unknown, "unknown keys");
    match parse_project(&bytes) {
        Ok(p) if locked => {
            let notes = merge_project(&[], &p, Mode::Locked).notes;
            out.dropped = capped(notes.into_iter().map(line).collect(), "ignored settings");
        }
        Ok(_) => {}
        Err(e) => out.unused.push(line(format!(
            "its `env` and [services] are not used: {}",
            crate::text::for_agent(&e.to_string())
        ))),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use saiifeguard::builtins::builtin_packs;

    #[test]
    fn reads_known_packs_and_warns_about_unknown_ones() {
        let (known, _) = builtin_packs();
        let p = tempfile::tempdir().unwrap();
        std::fs::create_dir(p.path().join(".saiife")).unwrap();
        std::fs::write(
            p.path().join(CONFIG_REL),
            "packs = [\"core.git\", \"db.postgres\", \"db.oracle\"]\n",
        )
        .unwrap();
        let got = project_packs(&p.path().join("src"), &known);
        assert_eq!(got.root.as_deref(), Some(p.path()));
        assert_eq!(got.enabled, ["core.git", "db.postgres"]);
        assert_eq!(got.warnings.len(), 1);
        assert!(got.warnings[0].contains("\"db.oracle\""));
    }

    #[test]
    fn no_config_means_defaults_only() {
        let (known, _) = builtin_packs();
        let p = tempfile::tempdir().unwrap();
        assert_eq!(project_packs(p.path(), &known), ProjectPacks::default());
    }

    #[test]
    fn broken_config_is_a_warning() {
        let (known, _) = builtin_packs();
        let p = tempfile::tempdir().unwrap();
        std::fs::create_dir(p.path().join(".saiife")).unwrap();
        std::fs::write(p.path().join(CONFIG_REL), "packs = [\n").unwrap();
        let got = project_packs(p.path(), &known);
        assert!(got.enabled.is_empty());
        assert!(got.warnings[0].contains("default packs only"));
    }
}
