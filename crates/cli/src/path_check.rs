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
/// call. One rule: what lies in the project cannot vouch for itself, since a clone
/// can bring it. So `init`'s record counts from a data folder outside the project,
/// else only from below the account's own home, and:
/// - a data folder in the project always counts as moved;
/// - a home or audit folder in the project does unless that record has it;
/// - a home that is not the recorded one does, wherever it is.
///
/// Another data or audit folder elsewhere is no sign: a terminal and an editor
/// often start Claude Code with different variables.
fn moved(
    project: &Path,
    live: &Live,
    account_home: impl Fn() -> Option<PathBuf>,
) -> Option<&'static str> {
    let root = real(project);
    let key = integrity::record_name(project).ok()?;
    let record = |data: &Path| -> Option<PathCheckRecord> {
        let rec = Integrity::load(&data.join("projects").join(&key)).ok()??;
        // Its writer knew which saiife the entry names.
        rec.claude_path_check.filter(|r| {
            std::env::current_exe().is_ok_and(|me| real(Path::new(&r.saiife)) == real(&me))
        })
    };
    let inside = |p: &Option<PathBuf>| p.as_deref().is_some_and(|p| real(p).starts_with(&root));
    let data_inside = inside(&live.data);
    let here = live.data.as_deref().filter(|_| !data_inside);
    let mut recorded = here.and_then(record);
    let account = (recorded.is_none() || inside(&live.home) || inside(&live.audit))
        .then(account_home)
        .flatten();
    if recorded.is_none() {
        let data = account
            .as_deref()
            .and_then(saiife_win::profile::data_base_below);
        recorded = data.and_then(|d| record(&d.join("saiife")));
    }
    // An empty folder in a record is one that `init` did not know.
    let known = |folder: fn(&PathCheckRecord) -> &String| {
        let was = folder(recorded.as_ref()?);
        (!was.is_empty()).then(|| real(Path::new(was)))
    };
    let is = |was: &Option<PathBuf>, now: &Option<PathBuf>| matches!((was, now), (Some(w), Some(n)) if *w == real(n));
    let home = known(|r| &r.home);
    if home.is_some() && !is(&home, &live.home) {
        return Some("home folder");
    }
    // A project that is the home folder, or holds it, has everything inside.
    if account.is_some_and(|h| real(&h).starts_with(&root)) {
        return None;
    }
    if home.is_none() && inside(&live.home) {
        return Some("home folder");
    }
    if data_inside {
        return Some("data folder");
    }
    (inside(&live.audit) && !is(&known(|r| &r.audit_dir), &live.audit)).then_some("audit folder")
}

fn real(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// saiife's data folder, when it is in `project`: what the path check blocks and
/// `init` cannot set right.
pub(crate) fn data_in_project(project: &Path) -> Option<PathBuf> {
    let data = std::path::absolute(integrity::data_dir()?).ok()?;
    let root = real(project);
    let holds_home = || account_home().is_some_and(|h| real(&h).starts_with(&root));
    (real(&data).starts_with(&root) && !holds_home()).then_some(data)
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
    check::crash_blocks(cli_packs, true, agent, Entry::Base, || {
        judge(cli_packs, agent, system_config)
    })
}

fn judge(cli_packs: &[String], agent: &str, system_config: Option<&Path>) -> ExitCode {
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
        if what == "data folder" {
            return check::block_unjudged(
                agent,
                "saiife's data folder is in this project, where the project can change it. A \
                 person has to set SAIIFE_DATA_DIR (or HOME, XDG_DATA_HOME) to a folder outside \
                 it, run `saiife init`, then start Claude Code again",
            );
        }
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
