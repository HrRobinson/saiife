//! What the developer hook (`saiife check` without `--managed`) needs from
//! `/etc/saiife`: which agents have a managed hook (their project hook then
//! goes quiet, spec §6.1.1) and whether this machine asks for fail closed
//! (spec §11). Read on every hook call, so it stays cheap: the config is
//! read as a raw TOML table ([`saiife_policy::read_config_table`]), never
//! through the full policy loader, and a missing file costs one failed look.
//!
//! A config that is there but cannot be used may have asked for fail closed,
//! so it counts as fail closed. Calls that can be judged are not affected.

use std::io::Read;
use std::path::Path;

use saiife_agents::lock::replaces_project_hook;
use saiife_policy::installed::read_installed;
use saiife_policy::{read_config_table, Fail, FileError};
use saiife_system::wintrust::Trust;

use crate::warn;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SystemView {
    /// Agents whose managed hook replaces the project hook: listed in
    /// `installed.toml` with a fingerprint, and lockable
    /// ([`saiife_agents::lock::replaces_project_hook`]).
    pub managed_agents: Vec<String>,
    /// `locked = true`, `[guard] fail` set to anything but `"open"`, or a
    /// config that is there and cannot be used.
    pub fail_closed: bool,
    /// One line per file that cannot be used, and one for an unknown
    /// `[guard] fail`, for the caller to print once it knows the hook is not
    /// quiet.
    pub warnings: Vec<String>,
    /// What is wrong with the config.
    pub config_problem: Option<ConfigProblem>,
}

/// What is wrong with the system config, for `saiife status` and `doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigProblem {
    /// The doctor check that names it.
    pub check: &'static str,
    /// One line: the file, the reason, what it counts as and the repair.
    /// Safe for the hook to print: nothing the file holds.
    pub text: String,
    /// The whole of it, for a command that a person runs.
    pub for_person: String,
    /// It counts as fail closed. `false` only on Windows, for a file that is
    /// not ours ([`Trust::NotOurs`]) and so decides nothing.
    pub closed: bool,
}

impl SystemView {
    /// `agent` has a managed hook: its project hook stays quiet.
    pub fn is_managed(&self, agent: &str) -> bool {
        self.managed_agents.iter().any(|a| a == agent)
    }

    /// Print the warnings on stderr (once per call).
    pub fn print_warnings(&self) {
        for w in &self.warnings {
            warn(w);
        }
    }
}

/// [`SystemView::config_problem`] of `config`.
pub fn config_problem(config: &Path) -> Option<ConfigProblem> {
    read(config).config_problem
}

/// Reads `config` and the `installed.toml` next to it. A missing config reads
/// as the v1 default (nothing managed, fail open); one that is there and
/// cannot be used reads as fail closed, with one warning. An invalid
/// `installed.toml` manages no agent, with one warning.
pub fn read(config: &Path) -> SystemView {
    read_with(&crate::win_locked::system_file_trust, config)
}

/// [`read`] with the DACL check given. On Windows ProgramData is not root-owned, so a
/// file there counts only once its descriptors say no non-admin could have written it:
///
/// - `config.toml` on a tree that is not ours is ignored, with a warning, readable or
///   not: anyone could have planted it, and it cannot make every other user's hook fail
///   closed. On our tree it is damaged, so this reads as a locked host: fail closed, with
///   a warning.
/// - `installed.toml` that fails is ignored either way, with a warning: no agent is
///   managed, so the project hooks stay on.
fn read_with(trust: &dyn Fn(&Path) -> Trust, config: &Path) -> SystemView {
    let mut view = SystemView::default();
    let table = read_config_table(config);
    // A missing file has no descriptors to check.
    let trusted = match table {
        Ok(None) => Trust::Absent,
        _ => trust(config),
    };
    view.config_problem = match (trusted, table) {
        // Gone again by the time its descriptors were looked at (Windows only).
        (_, Ok(None)) | (Trust::Absent, _) => None,
        (Trust::NotOurs(why), _) => {
            let text = format!(
                "{} ignored: {}. An administrator can remove it, or install locked mode",
                config.display(),
                unprotected(&why)
            );
            Some(ConfigProblem {
                check: "config.valid",
                for_person: text.clone(),
                text,
                closed: false,
            })
        }
        (Trust::Damaged(why), _) => Some(unusable(config, &unprotected(&why).into())),
        (_, Err(why)) => Some(unusable(config, &why)),
        (_, Ok(Some(table))) => {
            let locked = table.get("locked").and_then(toml::Value::as_bool) == Some(true);
            let fail = Fail::read(&table);
            view.fail_closed = locked || fail == Ok(Some(Fail::Closed));
            fail.err().map(|why| ConfigProblem {
                check: "config.guard-fail",
                for_person: format!("{}: {why}. {COUNTS_AS}", config.display()),
                text: format!(
                    "{}: [guard] fail is not a known value: use \"closed\" or \"open\". {COUNTS_AS}",
                    config.display()
                ),
                closed: true,
            })
        }
    };
    if let Some(p) = &view.config_problem {
        view.fail_closed |= p.closed;
        view.warnings.push(format!("warning: {}", p.text));
    }
    read_installed_into(trust, config, &mut view);
    view
}

const COUNTS_AS: &str = "It counts as \"closed\": a call that cannot be judged is blocked";

/// A config that is there and cannot be used.
fn unusable(config: &Path, why: &FileError) -> ConfigProblem {
    let say = |why: &str| {
        format!(
            "{} cannot be used: {why}. {COUNTS_AS}. To repair it, an administrator can correct it (a regular file that every user may read) or remove it to get the defaults",
            config.display()
        )
    };
    ConfigProblem {
        check: "config.valid",
        text: say(&why.to_string()),
        for_person: say(why.for_person()),
        closed: true,
    }
}

fn unprotected(why: &str) -> String {
    format!("not protected as a system file ({why})")
}

fn read_installed_into(trust: &dyn Fn(&Path) -> Trust, config: &Path, view: &mut SystemView) {
    let installed = config
        .parent()
        .unwrap_or(Path::new("/"))
        .join("installed.toml");
    match trust(&installed) {
        Trust::Absent => return,
        Trust::Trusted => {}
        Trust::NotOurs(why) | Trust::Damaged(why) => {
            view.warnings.push(ignored(&installed, &unprotected(&why)));
            return;
        }
    }
    match read_installed(&installed) {
        Ok(Some(i)) => {
            view.managed_agents = i
                .agents
                .into_iter()
                .filter(|a| replaces_project_hook(&a.agent, &a.sha256))
                .map(|a| a.agent)
                .collect()
        }
        Ok(None) => {}
        Err(e) => {
            // `read_installed` names the path itself.
            let prefix = format!("{}: ", installed.display());
            let e = ignored(&installed, e.strip_prefix(&prefix).unwrap_or(&e));
            view.warnings.push(e);
        }
    }
}

fn ignored(path: &Path, error: &str) -> String {
    format!("warning: {} ignored: {error}", path.display())
}

/// The bytes of `path`, `Ok(None)` when it does not exist. The open never
/// blocks (a FIFO cannot hang the caller) and follows a symlink only when
/// `follow` is set; only a regular file of at most `max` bytes is read. The
/// error does not name the path.
pub(crate) fn read_regular(path: &Path, follow: bool, max: u64) -> Result<Option<Vec<u8>>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = if follow { 0 } else { libc::O_NOFOLLOW };
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | nofollow);
    }
    let not_regular = || {
        if follow {
            "not a regular file".to_string()
        } else {
            "not a regular file (symlinks are not followed)".to_string()
        }
    };
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if !follow && e.raw_os_error() == Some(libc::ELOOP) => return Err(not_regular()),
        Err(e) => return Err(e.to_string()),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    let too_big = || format!("larger than {} KiB", max / 1024);
    if meta.len() > max {
        return Err(too_big());
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max {
        return Err(too_big());
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(config: Option<&str>) -> (tempfile::TempDir, SystemView) {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("config.toml");
        if let Some(t) = config {
            std::fs::write(&c, t).unwrap();
        }
        let v = read_with(&|_: &Path| Trust::Trusted, &c);
        (d, v)
    }

    #[test]
    fn missing_files_are_the_v1_default() {
        assert_eq!(view(None).1, SystemView::default());
    }

    #[test]
    fn fail_closed_only_when_set() {
        for (text, closed) in [
            ("version = 2\n", false),
            ("version = 2\n[guard]\nfail = \"open\"\n", false),
            ("version = 2\n[guard]\nfail = \"closed\"\n", true),
            ("version = 2\nlocked = true\n", true),
            ("version = 2\nlocked = false\n", false),
            // A key saiife does not know changes nothing.
            (
                "version = 2\nlock = true\n[Guard]\nfail = \"closed\"\n",
                false,
            ),
        ] {
            let (_d, v) = view(Some(text));
            assert_eq!(v.fail_closed, closed, "{text}");
            assert!(v.warnings.is_empty(), "{text}: {:?}", v.warnings);
            assert_eq!(v.config_problem, None, "{text}");
        }
    }

    /// A config that is there and cannot be used may have said `closed`.
    #[test]
    fn a_config_that_cannot_be_used_is_closed() {
        for text in [
            "version = = 2\n[guard]\nfail = \"open\"\n",
            "version = 2\nlocked = \"true\"\n",
            "version = 2\nlocked = 0\n",
            "",
            "\n# nothing\n",
        ] {
            let (_d, v) = view(Some(text));
            assert!(v.fail_closed, "{text}");
            assert_eq!(v.warnings.len(), 1, "{text}: {:?}", v.warnings);
            let w = &v.warnings[0];
            for part in ["config.toml", "cannot be used", "counts as", "remove it"] {
                assert!(w.contains(part), "{text}: {part}: {w}");
            }
            assert_eq!(w.lines().count(), 1, "{w}");
        }
    }

    /// A value that is not exactly `"open"` or `"closed"` was meant to say
    /// something: it counts as closed, with one warning that names the key
    /// and both accepted values.
    #[test]
    fn an_unknown_fail_value_is_closed_with_a_warning() {
        for value in [
            "\"Closed\"",
            "\"close\"",
            "\"OPEN\"",
            "\" open\"",
            "\"\"",
            "true",
            "false",
            "1",
            "[\"open\"]",
            "{ mode = \"open\" }",
        ] {
            let (_d, v) = view(Some(&format!("version = 2\n[guard]\nfail = {value}\n")));
            assert!(v.fail_closed, "{value}");
            assert_eq!(v.warnings.len(), 1, "{value}: {:?}", v.warnings);
            let w = &v.warnings[0];
            for part in [
                "config.toml",
                "[guard] fail",
                "\"open\"",
                "\"closed\"",
                "counts as",
            ] {
                assert!(w.contains(part), "{value}: {part}: {w}");
            }
            assert!(!w.contains("ignored"), "{w}");
            assert_eq!(w.lines().count(), 1, "{w}");
        }
        // `fail` under a [guard] that is no table cannot be read either.
        let (_d, v) = view(Some("version = 2\n[[guard]]\nfail = \"closed\"\n"));
        assert!(v.fail_closed);
        assert_eq!(v.warnings.len(), 1, "{:?}", v.warnings);
        // Absent stays as it was.
        let (_d, v) = view(Some("version = 2\n[guard]\npacks = []\n"));
        assert!(!v.fail_closed);
        assert!(v.warnings.is_empty(), "{:?}", v.warnings);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_config_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real.toml");
        std::fs::write(&real, "locked = true\n").unwrap();
        let c = d.path().join("config.toml");
        std::os::unix::fs::symlink(&real, &c).unwrap();
        // Not followed, so what it says is unknown.
        std::fs::write(&real, "version = 2\n").unwrap();
        assert!(read(&c).fail_closed);
        assert_eq!(
            read_regular(&c, false, 1024).unwrap_err(),
            "not a regular file (symlinks are not followed)"
        );
        assert!(read_regular(&c, true, 1024).unwrap().is_some());
    }

    const INSTALLED_ONE: &str = "[[agents]]\nagent = \"claude\"\nsha256 = \"ab\"\n";

    /// `config` and `installed.toml` as files, read with `trust` as the DACL check.
    fn view_with(trust: &dyn Fn(&Path) -> Trust) -> (SystemView, SystemView) {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("config.toml");
        std::fs::write(&c, "version = 2\nlocked = true\n").unwrap();
        let open = read_with(&|_: &Path| Trust::Trusted, &c);
        (open, read_with(trust, &c))
    }

    /// A file that cannot be read (held open with no sharing on Windows, say) is no reason
    /// to open the hook. A directory in its place makes the read fail the same way here.
    #[test]
    fn an_unreadable_config_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("config.toml");
        std::fs::create_dir(&c).unwrap();
        let trust = |t: Trust| move |_: &Path| t.clone();

        for t in [Trust::Trusted, Trust::Damaged("users may write".into())] {
            let v = read_with(&trust(t), &c);
            assert!(v.fail_closed);
            assert!(!v.warnings.is_empty());
            assert!(v.config_problem.unwrap().closed);
        }
        // Nothing planted closes anyone's hook.
        let v = read_with(&trust(Trust::NotOurs("planted".into())), &c);
        assert!(!v.fail_closed);
        assert!(!v.warnings.is_empty());
        assert!(!v.config_problem.unwrap().closed);
    }

    /// A planted `locked = true` on a tree that is not ours tightens nothing.
    #[test]
    fn a_planted_config_is_ignored() {
        let (open, v) = view_with(&|_: &Path| Trust::NotOurs("owned by me".into()));
        assert!(open.fail_closed);
        assert!(!v.fail_closed);
        assert_eq!(v.warnings.len(), 2, "{:?}", v.warnings);
        assert!(v.warnings[0].contains("owned by me"), "{:?}", v.warnings);
    }

    /// Our tree with a config open to the users is a locked host gone wrong.
    #[test]
    fn a_damaged_config_fails_closed_whatever_it_says() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("config.toml");
        std::fs::write(&c, "version = 2\nlocked = false\n").unwrap();
        let v = read_with(&|_: &Path| Trust::Damaged("users may write".into()), &c);
        assert!(v.fail_closed);
        assert!(
            v.warnings[0].contains("users may write"),
            "{:?}",
            v.warnings
        );
    }

    /// A planted install record must not make a project hook go quiet.
    #[test]
    fn a_planted_install_record_silences_nothing() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("config.toml");
        let i = d.path().join("installed.toml");
        std::fs::write(&i, INSTALLED_ONE).unwrap();
        for bad in [
            Trust::NotOurs("planted".into()),
            Trust::Damaged("loose".into()),
        ] {
            let v = read_with(
                &|p: &Path| {
                    if p == i {
                        bad.clone()
                    } else {
                        Trust::Absent
                    }
                },
                &c,
            );
            assert!(v.managed_agents.is_empty(), "{v:?}");
            assert_eq!(v.warnings.len(), 1, "{v:?}");
        }
    }

    #[test]
    fn a_config_that_fails_the_check_is_not_even_parsed() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("config.toml");
        std::fs::write(&c, "not = = toml").unwrap();
        let v = read_with(&|_: &Path| Trust::NotOurs("planted".into()), &c);
        assert_eq!(v.warnings.len(), 2, "{v:?}");
        assert!(v.warnings.iter().all(|w| w.contains("planted")), "{v:?}");
    }

    #[test]
    fn oversized_file_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("config.toml");
        std::fs::write(&c, "x".repeat(2048)).unwrap();
        assert!(read_regular(&c, false, 1024).is_err());
        assert!(read_regular(&c, false, 2048).unwrap().is_some());
    }
}
