//! `saiife check --agent claude --path-check`: the entry in the personal
//! settings file that names this saiife by its whole path
//! ([`saiife_agents::claude_path`]). It gets the environment the shared hook
//! gets, so it knows what `saiife` means there:
//!
//! - this program: the shared hook judges the call, nothing to do here;
//! - another program, or none: the shared hook guards nothing, so this run
//!   judges the call in its place;
//! - the project's settings move saiife's files or load code into it: neither
//!   run can be trusted to judge whole, so the call is blocked.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use saiife_agents::claude_path::{project_env_finding, runs, Runs};
use saiife_agents::integrity::{self, Integrity, PathCheckRecord};
use saiifeguard::profile::Profile;

use crate::check::{self, Entry};
use crate::text::sanitize;

/// `HOOK_TIMEOUT` belongs to the shared entry; this one never waits.
const HOOK_TIMEOUT: &str = "SAIIFE_HOOK_TIMEOUT";

/// Where the environment this run got puts the user's files. The settings on disk
/// may have changed since Claude Code read them, so this is looked at too.
struct Live {
    home: Option<PathBuf>,
    data: Option<PathBuf>,
    audit: Option<PathBuf>,
}

impl Live {
    fn here(cwd: &Path) -> Live {
        let at = |p: Option<PathBuf>| p.map(|p| cwd.join(p));
        Live {
            home: at(saiife_win::profile::home_dir()),
            data: at(integrity::data_dir()),
            audit: at(saiife_audit::store::default_dir()),
        }
    }
}

/// What the environment moved since `init`, when that is sure enough to block a
/// call. Two signs count:
/// - the home is not the one in `init`'s record (found by the live environment,
///   else below the account's own home);
/// - the home, data or audit folder is in the project, where a clone can bring it,
///   and `init` did not run with it there.
///
/// Another data or audit folder elsewhere is no sign: a terminal and an editor
/// often start Claude Code with different variables. No record (a container, a
/// second worktree): only the second sign.
fn moved(
    project: &Path,
    live: &Live,
    account_home: impl Fn() -> Option<PathBuf>,
) -> Option<&'static str> {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let root = real(project);
    let key = integrity::record_name(project).ok()?;
    let record = |data: &Path| -> Option<PathCheckRecord> {
        let rec = Integrity::load(&data.join("projects").join(&key)).ok()??;
        // Its writer knew which saiife the entry names: a file that came with the
        // project does not.
        rec.claude_path_check.filter(|r| {
            std::env::current_exe().is_ok_and(|me| real(Path::new(&r.saiife)) == real(&me))
        })
    };
    let here = live.data.as_deref().and_then(record);
    let in_project = |p: &Option<PathBuf>| p.as_deref().is_some_and(|p| real(p).starts_with(&root));
    let suspect = [&live.home, &live.data, &live.audit]
        .into_iter()
        .any(in_project);
    let account = if here.is_none() || suspect {
        account_home()
    } else {
        None
    };
    let recorded = here.clone().or_else(|| {
        let data = saiife_win::profile::data_base_below(account.as_deref()?)?;
        record(&data.join("saiife"))
    });
    let same = |was: &str, now: &Option<PathBuf>| {
        now.as_deref()
            .is_some_and(|n| real(Path::new(was)) == real(n))
    };
    if recorded.is_some_and(|r| !r.home.is_empty() && !same(&r.home, &live.home)) {
        return Some("home folder");
    }
    // A project that is the home folder, or holds it, has everything inside.
    if account.is_some_and(|h| real(&h).starts_with(&root)) {
        return None;
    }
    if here.is_none() && in_project(&live.home) {
        return Some("home folder");
    }
    if here.is_none() && in_project(&live.data) {
        return Some("data folder");
    }
    let audit_known = here.is_some_and(|r| same(&r.audit_dir, &live.audit));
    (!audit_known && in_project(&live.audit)).then_some("audit folder")
}

/// The home folder the system has for this account, whatever `HOME` says.
/// Debug builds (tests) can replace it with `SAIIFE_TEST_ACCOUNT_HOME`.
fn account_home() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(v) = std::env::var_os("SAIIFE_TEST_ACCOUNT_HOME") {
        return Some(PathBuf::from(v));
    }
    #[cfg(unix)]
    return saiife_ipc::client::system_entry(rustix::process::getuid().as_raw()).map(|e| e.home);
    #[cfg(not(unix))]
    saiife_win::profile::known_home_dir()
}

pub fn run(cli_packs: &[String], agent: &str, system_config: Option<&Path>) -> ExitCode {
    if check::is_managed(agent, system_config) {
        return check::let_pass();
    }
    let here = std::env::current_dir().unwrap_or_default();
    let project = std::env::var_os("CLAUDE_PROJECT_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| here.clone(), PathBuf::from);
    if let Some(f) = project_env_finding(&project) {
        let file = f.path.display();
        let reason = match &f.error {
            Some(e) => format!(
                "{file} cannot be read ({e}), so saiife cannot tell what it sets for its hooks. A \
                 person has to make it a readable JSON object (no comments), or remove it"
            ),
            None => format!(
                "{file} sets {} for every program Claude Code starts, which can switch saiife off \
                 or move its files. A person has to remove it from that file, then start Claude \
                 Code again",
                f.name
            ),
        };
        return check::block_unjudged(agent, &sanitize(&reason));
    }
    if let Some(what) = moved(&project, &Live::here(&here), account_home) {
        return check::block_unjudged(
            agent,
            &sanitize(&format!(
                "Claude Code runs saiife with another {what} than `saiife init` had, so its rules \
                 and its log may not be yours. If that is on purpose, run `saiife init` in {} from \
                 the terminal you start Claude Code in; else start Claude Code again",
                project.display()
            )),
        );
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    if runs(OsStr::new(&path), &here) == Runs::This {
        return check::let_pass();
    }
    std::env::remove_var(HOOK_TIMEOUT);
    check::run(
        cli_packs,
        true,
        agent,
        system_config,
        Profile::Host,
        Entry::Base,
    )
}
