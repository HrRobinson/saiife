//! The integrity record (spec §7.5): what `saiife init` wrote into a
//! project, kept OUTSIDE the project at
//! `<data dir>/saiife/projects/<sha256 of canonical project path>.json`, so
//! `saiife status` can tell when it was removed or changed.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fingerprint::sha256_hex;
use crate::fsutil::io_err;
use crate::AgentError;

/// Overrides `<data dir>/saiife` (tests, admins); mirrors the audit crate's
/// `SAIIFE_AUDIT_DIR`.
pub const DATA_DIR_ENV: &str = "SAIIFE_DATA_DIR";

pub const INTEGRITY_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integrity {
    pub v: u32,
    /// Canonical project path.
    pub project: String,
    /// Canonical path of the `saiife` binary that ran `init`.
    pub saiife_path: String,
    /// Its version (`CARGO_PKG_VERSION`).
    pub saiife_version: String,
    /// SHA-256 of the `saiife` binary file that ran `init`. Empty in records
    /// from older versions.
    #[serde(default)]
    pub saiife_sha256: String,
    /// Set when `init` could not compute `saiife_sha256` (the reason), so
    /// `status` can tell "could not hash" from an older record without the
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saiife_sha256_error: Option<String>,
    /// SHA-256 of `.saiife/config.toml` as `init` left it.
    pub config_sha256: String,
    /// SHA-256 of `.saiife/config.toml` as saiife itself last wrote it
    /// (created, or packs appended). `init --off` deletes the file only
    /// while it still matches. Empty in records from older versions.
    #[serde(default)]
    pub config_written_sha256: String,
    /// Agent name (`claude`, `codex`, `gemini`) -> the hook entry written.
    pub hooks: BTreeMap<String, HookRecord>,
    /// Files and directories `init` created, relative to the project, in
    /// creation order (a directory before what is inside it).
    #[serde(default)]
    pub created: Vec<String>,
    /// The blocking Claude Code entry (`claude_blocking`), when saiife wrote
    /// one for this project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_blocking: Option<BlockingRecord>,
    /// Fingerprint of Claude Code's `PostToolUse` entry (the check after the
    /// run), when `init` wrote one. Not in records from older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_after_run: Option<String>,
    /// Fingerprint of Claude Code's `PostToolUseFailure` entry (the check
    /// after a failed call), when `init` wrote one (Claude Code 2.0.56 or
    /// later). Not in records from older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_after_failure: Option<String>,
    /// Claude Code's path check ([`crate::claude_path`]), when `init` wrote
    /// one. Not in records from older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_path_check: Option<PathCheckRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathCheckRecord {
    /// Fingerprint of the entry.
    pub sha256: String,
    /// The `saiife` it names.
    pub saiife: String,
    /// The home and audit folders when `init` wrote it: the check compares them
    /// with those the hook gets.
    #[serde(default)]
    pub home: String,
    #[serde(default)]
    pub audit_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockingRecord {
    /// The folder whose `.claude/settings.local.json` holds the entry.
    pub dir: String,
    /// Whether saiife created that file.
    #[serde(default)]
    pub created_file: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRecord {
    /// Config file, relative to the project.
    pub file: String,
    /// Fingerprint of the hook entry (`Agent::expected_entry`). Empty when
    /// `error` is set.
    pub sha256: String,
    /// Set when `init` tried to set this agent up and failed (the reason).
    /// `status` reports such an agent as a failed check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// With `error`: the failure was `init --off` not removing the hook (it
    /// may still be in place), not `init` failing to add it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off_failed: bool,
    /// With `off_failed`: the config is a symlink to this file outside the
    /// project, which saiife will not edit; the user removes the hook there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off_outside: Option<String>,
    /// With `off_failed`: the agent's `init` before that `--off` had failed,
    /// so the hook may never have been written (status says "may still be
    /// in place", not "is still in place").
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub init_failed: bool,
}

/// `$SAIIFE_DATA_DIR`, else `<data dir>/saiife`.
pub fn data_dir() -> Option<PathBuf> {
    data_dir_from(std::env::var_os(DATA_DIR_ENV))
}

/// A relative `SAIIFE_DATA_DIR` is ignored: it would resolve against the
/// caller's working directory, usually the project.
fn data_dir_from(var: Option<std::ffi::OsString>) -> Option<PathBuf> {
    match var {
        Some(d) if Path::new(&d).is_absolute() => Some(PathBuf::from(d)),
        _ => saiife_win::profile::data_base_dir().map(|d| d.join("saiife")),
    }
}

/// The project path that identifies a project: canonical, so a project
/// reached through a symlink or with `..` is still the same project.
pub fn canonical_project(project: &Path) -> Result<PathBuf, AgentError> {
    fs::canonicalize(project).map_err(io_err(project))
}

/// Where the integrity record of `project` lives. `None` if there is no data
/// directory.
pub fn record_path(project: &Path) -> Result<Option<PathBuf>, AgentError> {
    let name = record_name(project)?;
    Ok(data_dir().map(|d| d.join("projects").join(name)))
}

/// The file name of `project`'s record in the `projects` folder.
pub fn record_name(project: &Path) -> Result<String, AgentError> {
    let canonical = canonical_project(project)?;
    let key = sha256_hex(canonical.as_os_str().as_encoded_bytes());
    Ok(format!("{key}.json"))
}

impl Integrity {
    /// `None` if there is no record (never initialized here, or removed).
    pub fn load(path: &Path) -> Result<Option<Integrity>, AgentError> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(path)(e)),
        };
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| AgentError::Parse {
                path: path.to_path_buf(),
                format: "JSON",
                detail: e.to_string(),
            })
    }

    /// Write atomically; the directory is created owner-only (0700) and the
    /// file is owner-only (0600) on unix.
    pub fn save(&self, path: &Path) -> Result<(), AgentError> {
        let dir = path.parent().expect("record path has a parent");
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir).map_err(io_err(dir))?;
        // An older or hand-made directory may be wider than 0700.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir).map_err(io_err(dir))?.permissions().mode();
            if mode & 0o777 != 0o700 {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_err(dir))?;
            }
        }
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(io_err(dir))?;
        let mut body = serde_json::to_string_pretty(self).expect("integrity serializes");
        body.push('\n');
        tmp.write_all(body.as_bytes()).map_err(io_err(path))?;
        tmp.as_file().sync_all().map_err(io_err(path))?;
        tmp.persist(path).map_err(|e| io_err(path)(e.error))?;
        crate::fsutil::sync_dir(dir);
        Ok(())
    }

    /// Delete the record; a missing one is fine.
    pub fn delete(path: &Path) -> Result<(), AgentError> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(path)(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(project: &str) -> Integrity {
        let mut hooks = BTreeMap::new();
        hooks.insert(
            "claude".to_string(),
            HookRecord {
                file: ".claude/settings.json".into(),
                sha256: "ab".repeat(32),
                error: None,
                off_failed: false,
                off_outside: None,
                init_failed: false,
            },
        );
        Integrity {
            v: INTEGRITY_VERSION,
            project: project.into(),
            saiife_path: "/usr/local/bin/saiife".into(),
            saiife_version: "0.1.0".into(),
            saiife_sha256: "12".repeat(32),
            saiife_sha256_error: None,
            config_sha256: "cd".repeat(32),
            config_written_sha256: "ef".repeat(32),
            hooks,
            created: vec![".saiife".into(), ".saiife/config.toml".into()],
            claude_blocking: None,
            claude_after_run: None,
            claude_after_failure: None,
            claude_path_check: None,
        }
    }

    #[test]
    fn save_load_delete_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("projects/x.json");
        assert_eq!(Integrity::load(&path).unwrap(), None);
        let rec = sample("/p");
        rec.save(&path).unwrap();
        assert_eq!(Integrity::load(&path).unwrap(), Some(rec));
        Integrity::delete(&path).unwrap();
        Integrity::delete(&path).unwrap();
        assert_eq!(Integrity::load(&path).unwrap(), None);
    }

    #[test]
    fn an_old_record_loads() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("projects/x.json");
        let mut rec = sample("/p");
        rec.save(&path).unwrap();
        assert!(!fs::read_to_string(&path)
            .unwrap()
            .contains("claude_blocking"));
        assert_eq!(Integrity::load(&path).unwrap().unwrap(), rec);
        rec.claude_blocking = Some(BlockingRecord {
            dir: "/p".into(),
            created_file: true,
        });
        rec.save(&path).unwrap();
        assert_eq!(Integrity::load(&path).unwrap().unwrap(), rec);
    }

    #[cfg(unix)]
    #[test]
    fn record_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("projects/x.json");
        sample("/p").save(&path).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[test]
    fn corrupt_record_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("x.json");
        fs::write(&path, "{").unwrap();
        assert!(Integrity::load(&path).is_err());
    }

    #[test]
    fn a_relative_data_dir_is_ignored() {
        let default = data_dir_from(None);
        assert!(default.as_ref().unwrap().ends_with("saiife"));
        assert_eq!(data_dir_from(Some("rel-data".into())), default);
        let absolute = if cfg!(windows) {
            r"C:\abs\data"
        } else {
            "/abs/data"
        };
        assert_eq!(
            data_dir_from(Some(absolute.into())),
            Some(PathBuf::from(absolute))
        );
    }

    /// Review Focus 3: the same project through a symlink or `..` has one
    /// record. (Only this test in this binary touches DATA_DIR_ENV.)
    #[cfg(unix)]
    #[test]
    fn symlinked_project_path_maps_to_the_same_record() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        fs::create_dir_all(real.join("sub")).unwrap();
        std::os::unix::fs::symlink(&real, d.path().join("link")).unwrap();
        std::env::set_var(DATA_DIR_ENV, d.path().join("data"));
        let a = record_path(&real).unwrap().unwrap();
        let b = record_path(&d.path().join("link")).unwrap().unwrap();
        let c = record_path(&real.join("sub/..")).unwrap().unwrap();
        std::env::remove_var(DATA_DIR_ENV);
        assert_eq!(a, b);
        assert_eq!(a, c);
        assert!(a.starts_with(d.path().join("data/projects")));
        assert_eq!(a.file_name().unwrap().len(), 64 + ".json".len());
    }
}
