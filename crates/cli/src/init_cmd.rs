//! `saiife init` and `saiife init --off` (spec §5, §5.1, §5.2, §7.5).

use saiife_agents::claude_blocking::LOCAL_REL;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use saiife_agents::config::{self, CONFIG_REL};
use saiife_agents::detect::{detect_agents, which};
use saiife_agents::fingerprint::sha256_hex;
use saiife_agents::integrity::{self, HookRecord, Integrity, PathCheckRecord, INTEGRITY_VERSION};
use saiife_agents::{claude, claude_path, Agent, Change};
use saiifeguard::Pack;

use saiife_policy::installed::read_installed;
use saiife_system::layout::INSTALLED;
use saiife_system::wintrust::Trust;
use saiife_system::Layout;

use crate::project::project_root;

/// Locked mode (spec §7 `init`): `Some(agents whose managed hook replaces
/// the project hook)` when `<root>/etc/saiife/installed.toml` exists,
/// `None` in developer mode. An agent whose managed file was not written or
/// whose lock does not hold still gets a project hook. An unreadable record
/// is locked mode with no agent known to be managed.
fn locked_mode(system_root: Option<PathBuf>) -> Option<Vec<String>> {
    locked_mode_with(&crate::win_locked::system_file_trust, system_root)
}

/// Whether this host is in locked mode, as `init` decides it.
pub fn is_locked(system_root: Option<PathBuf>) -> bool {
    locked_mode(system_root).is_some()
}

/// [`locked_mode`] with Windows' DACL check given. ProgramData is not root-owned, so a
/// planted record must not make `init` skip the project hook. On a tree that is not ours
/// the record is ignored: developer mode, with a warning. On our tree one that fails is
/// locked mode with no agent known to be managed, as an unreadable record is. In both
/// every agent gets a project hook.
fn locked_mode_with(
    trust: &dyn Fn(&Path) -> Trust,
    system_root: Option<PathBuf>,
) -> Option<Vec<String>> {
    let layout = system_root
        .map(Layout::under)
        .unwrap_or_else(Layout::system);
    let path = layout.at(INSTALLED);
    std::fs::symlink_metadata(&path).ok()?;
    let warn_ignored = |why: &str| {
        let line = crate::win_locked::not_protected(&path, why);
        crate::warn(&format!(
            "{}; every agent gets a project hook",
            crate::text::sanitize(&line)
        ));
    };
    match trust(&path) {
        Trust::Absent | Trust::Trusted => {}
        Trust::NotOurs(why) => {
            warn_ignored(&why);
            return None;
        }
        Trust::Damaged(why) => {
            warn_ignored(&why);
            return Some(Vec::new());
        }
    }
    match read_installed(&path) {
        Ok(i) => Some(
            i.map(|i| {
                i.agents
                    .into_iter()
                    .filter(|a| saiife_agents::lock::replaces_project_hook(&a.agent, &a.sha256))
                    .map(|a| a.agent)
                    .collect()
            })
            .unwrap_or_default(),
        ),
        Err(e) => {
            crate::warn(&format!(
                "{}; every agent gets a project hook",
                crate::text::sanitize(&e)
            ));
            Some(Vec::new())
        }
    }
}

/// `system_root`: the hidden `--root` (tests); the real `/` otherwise.
pub fn run(
    builtin: &[Pack],
    agent_names: &[String],
    pack_ids: &[String],
    system_root: Option<PathBuf>,
) -> ExitCode {
    let mut print = |line: &str| outln!("{line}");
    let opts = RunOpts {
        allow_no_agent: false,
        detect: true,
        quiet_hints: false,
    };
    let outcome = run_with(
        builtin,
        agent_names,
        pack_ids,
        system_root,
        opts,
        &mut print,
    );
    // `saiife setup` calls run_with and prints its own single `Next:` line.
    // With a PATH problem the warning's own fix is the next step.
    if outcome.code == 0 && outcome.path_problem.is_none() {
        outln!("Next: try saiife test \"rm -rf ~\"");
    }
    ExitCode::from(outcome.code)
}

/// How [`run_with`] behaves where `saiife setup` differs from `saiife init`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RunOpts {
    /// No agent named and none on PATH: write the project config anyway
    /// (guarded for when one is installed) instead of exiting 2.
    pub allow_no_agent: bool,
    /// No agent named: look for the supported agents on PATH. `false`: no
    /// agent named means no agent hook (the caller resolved the agents).
    pub detect: bool,
    /// `saiife setup`: its own `Next:` line is the one next step, so the
    /// per-agent lines come under "To finish:" and the `saiife status`
    /// hint is left out.
    pub quiet_hints: bool,
}

/// What [`run_with`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    /// The exit code `saiife init` returns.
    pub code: u8,
    /// Whether any file was created or changed (false: already set up).
    pub changed: bool,
    /// The PATH warning init printed, if any.
    pub path_problem: Option<PathProblem>,
}

/// Why the project hooks may not run this binary (the warning text included).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathProblem {
    /// No `saiife` on PATH: the hooks cannot run, nothing is guarded.
    NotOnPath(String),
    /// The hooks will run another `saiife` than this one.
    OtherBinary(String),
}

impl RunOutcome {
    fn exit(code: u8) -> RunOutcome {
        RunOutcome {
            code,
            changed: false,
            path_problem: None,
        }
    }
}

/// Print one line, through `out`.
macro_rules! say {
    ($out:expr, $($arg:tt)*) => {
        ($out)(&format!($($arg)*))
    };
}

/// [`run`] with its stdout lines given to `out` (errors still go to stderr).
pub fn run_with(
    builtin: &[Pack],
    agent_names: &[String],
    pack_ids: &[String],
    system_root: Option<PathBuf>,
    opts: RunOpts,
    out: &mut dyn FnMut(&str),
) -> RunOutcome {
    let locked = locked_mode(system_root);
    let managed = locked.clone().unwrap_or_default();
    let Ok(cwd) = std::env::current_dir() else {
        eprintln!("saiife: cannot read the current directory");
        return RunOutcome::exit(2);
    };
    let root = project_root(&cwd);
    if root != cwd {
        say!(out, "Using the saiife project at {}", root.display());
    }

    // Which agents.
    let agents = if agent_names.is_empty() && !opts.detect {
        Vec::new()
    } else if agent_names.is_empty() {
        let found = detect_agents();
        // Locked mode still writes the project config (its packs apply).
        if found.is_empty() && locked.is_none() && !opts.allow_no_agent {
            eprintln!(
                "saiife: no supported agent found on PATH (looked for claude, codex, gemini).\n\
                 Install one, or name it: saiife init --agent claude"
            );
            return RunOutcome::exit(2);
        }
        found
    } else {
        let mut chosen = Vec::new();
        for name in agent_names {
            match Agent::from_name(name) {
                Some(a) if !chosen.contains(&a) => chosen.push(a),
                Some(_) => {}
                None => {
                    eprintln!("saiife: unknown agent {name:?} (choose claude, codex or gemini)");
                    return RunOutcome::exit(2);
                }
            }
        }
        chosen
    };

    // Which packs.
    let mut requested = Vec::new();
    for id in pack_ids {
        if builtin.iter().any(|p| &p.id == id) {
            if !requested.contains(id) {
                requested.push(id.clone());
            }
        } else {
            eprintln!("saiife: unknown pack {id:?} ignored (`saiife packs` lists them)");
        }
    }
    let config_existed = root.join(CONFIG_REL).exists();
    let mut packs: Vec<String> = if config_existed {
        Vec::new()
    } else {
        builtin
            .iter()
            .filter(|p| p.default_on)
            .map(|p| p.id.clone())
            .collect()
    };
    for id in requested {
        if !packs.contains(&id) {
            packs.push(id);
        }
    }

    let record_path = match integrity::record_path(&root) {
        Ok(Some(p)) => p,
        Ok(None) => {
            eprintln!("saiife: could not determine the data directory; set SAIIFE_DATA_DIR");
            return RunOutcome::exit(1);
        }
        Err(e) => {
            eprintln!("saiife: {e}");
            return RunOutcome::exit(1);
        }
    };
    let previous = match Integrity::load(&record_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "saiife: WARNING: the integrity record is unreadable ({e}); starting a new one. \
                 What the earlier init created is no longer tracked, so `saiife init --off` \
                 will not delete those files."
            );
            None
        }
    };
    let mut created = previous
        .as_ref()
        .map(|p| p.created.clone())
        .unwrap_or_default();
    let mut config_written_sha256 = previous
        .as_ref()
        .map(|p| p.config_written_sha256.clone())
        .unwrap_or_default();
    let claude_blocking = previous.as_ref().and_then(|p| p.claude_blocking.clone());
    let mut claude_after_run = previous.as_ref().and_then(|p| p.claude_after_run.clone());
    let mut claude_after_failure = previous
        .as_ref()
        .and_then(|p| p.claude_after_failure.clone());
    let mut claude_path_check = previous.as_ref().and_then(|p| p.claude_path_check.clone());
    let mut hooks = previous.map(|p| p.hooks).unwrap_or_default();

    // Was the config still exactly what saiife wrote, before this run?
    let config_was_ours = !config_written_sha256.is_empty()
        && config::read_config_bytes(&root)
            .is_ok_and(|b| b.is_some_and(|b| sha256_hex(&b) == config_written_sha256));

    // Project config first: if it cannot be written, touch nothing else.
    let config_change = match config::ensure(&root, &packs) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("saiife: {e}");
            return RunOutcome::exit(1);
        }
    };
    note_created(&mut created, &config_change, CONFIG_REL);
    let mut changed = config_change != Change::Unchanged;
    let mut failed = false;
    match config_change {
        Change::Created { .. } => {
            if let Ok(Some(bytes)) = config::read_config_bytes(&root) {
                config_written_sha256 = sha256_hex(&bytes);
            }
        }
        // Appending packs to a file the user edited must not make their
        // edits look like saiife's own content.
        Change::Updated if config_was_ours => {
            if let Ok(Some(bytes)) = config::read_config_bytes(&root) {
                config_written_sha256 = sha256_hex(&bytes);
            }
        }
        Change::Updated => config_written_sha256.clear(),
        _ => {}
    }
    let mut lines = vec![format!(
        "  config  {CONFIG_REL} ({})",
        describe(&config_change, "packs added", "already set up")
    )];

    let mut installed = Vec::new();
    for agent in &agents {
        if managed.iter().any(|m| m == agent.name()) {
            lines.push(format!(
                "  {}: managed hook installed by the admin; no project hook written",
                agent.name()
            ));
            continue;
        }
        match agent.install(&root) {
            Ok(change) => {
                let mut no_after_run = None;
                let mut path_line = None;
                let mut after_line = None;
                if *agent == Agent::Claude {
                    claude_after_run = None;
                    claude_after_failure = None;
                    claude_path_check = None;
                    // Into the personal settings file only, never the shared
                    // one (a teammate's older saiife would run it).
                    let home = saiife_win::profile::home_dir();
                    let dir = saiife_agents::claude_blocking::place(&root, home.as_deref())
                        .and_then(|d| saiife_agents::claude_blocking::make_ignored(&d).map(|()| d));
                    match dir {
                        Err(skip) => {
                            no_after_run = Some(format!(
                                "  {:<7} note: no check after each run here, and none of which saiife PATH finds: {}",
                                agent.name(),
                                skip.why()
                            ));
                        }
                        Ok(dir) => {
                            match write_path_check(&dir) {
                                Ok((rec, after)) => {
                                    if dir == root
                                        || std::fs::canonicalize(&root).is_ok_and(|r| r == dir)
                                    {
                                        note_created(&mut created, &after, LOCAL_REL);
                                    }
                                    changed |= after != Change::Unchanged;
                                    if after != Change::Unchanged {
                                        path_line = Some(format!(
                                            "  {:<7} {LOCAL_REL} (check of which saiife PATH finds: {})",
                                            agent.name(),
                                            describe(&after, "added", "already set up")
                                        ));
                                    }
                                    claude_path_check = Some(rec);
                                }
                                Err(e) => {
                                    failed |= e.failed;
                                    path_line = Some(format!("  {:<7} {}", agent.name(), e.text));
                                }
                            }
                            let failure = knows_failure_event();
                            match claude::install_after_run(&root, &dir, failure) {
                                Ok(after) => {
                                    claude_after_run = Some(claude::after_run_expected());
                                    claude_after_failure =
                                        failure.then(claude::after_failure_expected);
                                    if dir == root
                                        || std::fs::canonicalize(&root).is_ok_and(|r| r == dir)
                                    {
                                        note_created(&mut created, &after, LOCAL_REL);
                                    }
                                    changed |= after != Change::Unchanged;
                                    if after != Change::Unchanged {
                                        after_line = Some(format!(
                                            "  {:<7} {LOCAL_REL} (check after each run: {})",
                                            agent.name(),
                                            describe(&after, "added", "already set up")
                                        ));
                                    }
                                }
                                Err(e) => {
                                    failed = true;
                                    no_after_run = Some(format!(
                                    "  {:<7} FAILED: the guard is on, but the check after each run could not be added: {e}",
                                    agent.name()
                                ));
                                }
                            }
                        }
                    }
                }
                changed |= change != Change::Unchanged;
                note_created(&mut created, &change, agent.config_rel());
                hooks.insert(
                    agent.name().to_string(),
                    HookRecord {
                        file: agent.config_rel().to_string(),
                        sha256: agent.expected_entry(),
                        error: None,
                        off_failed: false,
                        off_outside: None,
                        init_failed: false,
                    },
                );
                installed.push(*agent);
                lines.push(format!(
                    "  {:<7} {} ({})",
                    agent.name(),
                    agent.config_rel(),
                    describe(&change, "hook added", "already set up")
                ));
                lines.extend(path_line);
                lines.extend(after_line);
                lines.extend(no_after_run);
            }
            Err(e) => {
                failed = true;
                // Recorded, so `status` reports the agent as not guarded
                // instead of "not set up".
                hooks.insert(
                    agent.name().to_string(),
                    HookRecord {
                        file: agent.config_rel().to_string(),
                        sha256: String::new(),
                        error: Some(e.to_string()),
                        off_failed: false,
                        off_outside: None,
                        init_failed: false,
                    },
                );
                lines.push(format!("  {:<7} FAILED: {e}", agent.name()));
            }
        }
    }

    let config_sha256 = match config::read_config_bytes(&root) {
        Ok(Some(bytes)) => sha256_hex(&bytes),
        Ok(None) => {
            failed = true;
            lines.push(format!(
                "  config  FAILED to read {CONFIG_REL}: it is missing"
            ));
            String::new()
        }
        Err(e) => {
            failed = true;
            lines.push(format!("  config  FAILED to read {CONFIG_REL}: {e}"));
            String::new()
        }
    };
    let mut warnings = Vec::new();
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .unwrap_or_default();
    let (saiife_sha256, saiife_sha256_error) = match std::fs::read(&exe) {
        Ok(b) => (sha256_hex(&b), None),
        Err(e) => {
            let reason = format!("{}: {e}", exe.display());
            warnings.push(format!(
                "WARNING: could not compute the SHA-256 of the saiife binary ({reason}), so \
                 `saiife status` cannot detect if it is replaced and will report a failed check. \
                 Make the binary readable, then run `saiife init` again."
            ));
            (String::new(), Some(reason))
        }
    };
    let record = Integrity {
        v: INTEGRITY_VERSION,
        project: integrity::canonical_project(&root)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| root.display().to_string()),
        saiife_path: exe.display().to_string(),
        saiife_version: env!("CARGO_PKG_VERSION").to_string(),
        saiife_sha256,
        saiife_sha256_error,
        config_sha256,
        config_written_sha256,
        hooks,
        created,
        claude_blocking,
        claude_after_run,
        claude_after_failure,
        claude_path_check,
    };
    if let Err(e) = record.save(&record_path) {
        failed = true;
        lines.push(format!("  integrity record FAILED: {e}"));
    }
    // After the record: the blocking entry goes only beside a recorded hook.
    #[cfg(unix)]
    {
        use crate::claude_blocking_cmd::{sync, Host};
        let blocking = sync(&root, &Host::here());
        changed |= blocking.changed();
        failed |= blocking.failed();
        lines.extend(blocking.line());
    }

    // Settings that stop the hook or change what it runs. The hook is written
    // all the same (it may still guard), but this is no success.
    let home = saiife_win::profile::home_dir();
    for agent in &installed {
        for b in agent.blockers(&root, home.as_deref()) {
            failed = true;
            let p = crate::status_cmd::blocker_problem(*agent, &b);
            warnings.push(format!("WARNING: {}\n  Fix: {}", p.what, p.fix));
        }
    }
    if installed.contains(&Agent::Claude) {
        if let Some(p) = crate::status_cmd::data_in_project(&root) {
            failed = true;
            warnings.push(format!("WARNING: {}\n  Fix: {}", p.what, p.fix));
        }
        for f in crate::status_cmd::env_findings(&root) {
            failed = true;
            warnings.push(format!(
                "WARNING: {}\n  Fix: {}",
                crate::status_cmd::env_what(&f),
                crate::status_cmd::env_fix(&f)
            ));
        }
    }

    say!(out, "saiife is on for {}", root.display());
    for l in &lines {
        say!(out, "{l}");
    }
    if let Ok(cfg) = config::load(&root) {
        let active: Vec<&str> = builtin
            .iter()
            .filter(|p| p.default_on || cfg.packs.contains(&p.id))
            .map(|p| p.id.as_str())
            .collect();
        say!(out, "  packs   {}", active.join(", "));
        for n in crate::project::config_notes(&root, locked.is_some()).all() {
            say!(out, "\nNote: {n}");
        }
    }
    for w in &warnings {
        say!(out, "\n{w}");
    }
    // The PATH matters only to project hooks.
    let path_problem = if locked.is_none() || !installed.is_empty() {
        path_warning(&exe)
    } else {
        None
    };
    if let Some(PathProblem::NotOnPath(w) | PathProblem::OtherBinary(w)) = &path_problem {
        say!(out, "\n{w}");
    }
    if !installed.is_empty() {
        let heading = if opts.quiet_hints {
            "To finish:"
        } else {
            "Next steps:"
        };
        say!(out, "\n{heading}");
        for agent in &installed {
            say!(out, "  - {}: {}", agent.label(), agent.next_step());
        }
    }
    if !opts.quiet_hints {
        say!(out, "Check the setup any time with `saiife status`.");
    }
    RunOutcome {
        code: u8::from(failed),
        changed,
        path_problem,
    }
}

/// The hooks run whatever `saiife` is on PATH. Say so plainly when that is
/// nothing, or a different binary.
fn path_warning(exe: &Path) -> Option<PathProblem> {
    match which("saiife").map(|p| std::fs::canonicalize(&p).unwrap_or(p)) {
        None => Some(PathProblem::NotOnPath(
            "WARNING: `saiife` is not on your PATH, so the agents cannot run the hook and \
             their actions are NOT guarded. Put saiife in a PATH directory (e.g. ~/.local/bin), \
             then run `saiife init` again."
                .to_string(),
        )),
        Some(p) if p != exe => Some(PathProblem::OtherBinary(format!(
            "WARNING: the hooks will run {} (the saiife on your PATH), not this binary ({}). \
             Run `saiife init` with the saiife on your PATH.",
            saiife_win::display::shown(&p),
            saiife_win::display::shown(exe)
        ))),
        Some(_) => None,
    }
}

/// `system_root`: the hidden `--root` (tests); the real `/` otherwise. In
/// locked mode the project config stays (it sets this project's packs) and
/// the managed hooks are not touched.
pub fn off(system_root: Option<PathBuf>) -> ExitCode {
    let locked = locked_mode(system_root).is_some();
    let Ok(cwd) = std::env::current_dir() else {
        eprintln!("saiife: cannot read the current directory");
        return ExitCode::from(2);
    };
    let root = project_root(&cwd);
    let record_path = integrity::record_path(&root).ok().flatten();
    let mut record_unreadable = false;
    let mut failed = false;
    let record = match record_path.as_deref().map(Integrity::load) {
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            record_unreadable = true;
            failed = true;
            eprintln!(
                "saiife: WARNING: the integrity record is unreadable ({e}); it is kept for \
                 inspection. Without it saiife cannot tell what init created, so files are \
                 only un-hooked, never deleted."
            );
            None
        }
        None => None,
    };
    let created: Vec<String> = record
        .as_ref()
        .map(|r| r.created.clone())
        .unwrap_or_default();
    let mut lines = Vec::new();
    // Agents whose hook could not be removed, with the reason.
    // (agent, reason, the outside file when the config symlinks out,
    // whether the agent's earlier init had failed)
    let mut failed_agents: Vec<(Agent, String, Option<String>, bool)> = Vec::new();

    // Claude Code's blocking entry first: while it is there, the calls are
    // still guarded or blocked.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut blocking_failed = false;
    #[cfg(unix)]
    match crate::claude_blocking_cmd::take_out(&root, record.as_ref()) {
        Ok(false) => {}
        Ok(true) => lines.push(format!(
            "  {:<7} blocking entry removed from {}",
            "claude",
            saiife_agents::claude_blocking::LOCAL_REL
        )),
        Err(e) => {
            failed = true;
            blocking_failed = true;
            lines.push(format!("  {:<7} FAILED: {e}", "claude"));
        }
    }

    // The check after the run, in the personal settings file. The file goes
    // when saiife created it and nothing else is left in it.
    let local_ours = created.iter().any(|c| c == LOCAL_REL)
        || record
            .as_ref()
            .and_then(|r| r.claude_blocking.as_ref())
            .is_some_and(|b| b.created_file);
    match claude_path::remove(&root, local_ours) {
        Ok(Change::Unchanged) => {}
        Ok(_) => lines.push(format!(
            "  {:<7} check of which saiife PATH finds removed from {LOCAL_REL}",
            "claude"
        )),
        Err(e) => {
            failed = true;
            lines.push(format!("  {:<7} FAILED: {e}", "claude"));
        }
    }
    match claude::remove_after_run(&root, local_ours) {
        Ok(Change::Unchanged) => {}
        Ok(_) => lines.push(format!(
            "  {:<7} check after each run removed from {LOCAL_REL}",
            "claude"
        )),
        Err(e) => {
            failed = true;
            lines.push(format!("  {:<7} FAILED: {e}", "claude"));
        }
    }

    for agent in Agent::ALL {
        // Only agents saiife hooked (recorded, or a saiife entry in the
        // config). The config of any other agent is not ours: leave it
        // alone, whatever it is (an outside or dangling symlink included).
        let recorded = record
            .as_ref()
            .is_some_and(|r| r.hooks.contains_key(agent.name()));
        let found = agent.entries(&root).is_ok_and(|e| !e.is_empty())
            || (agent == Agent::Claude
                && claude::shared_after_run_entries(&root).is_ok_and(|e| !e.is_empty()));
        if !recorded && !found {
            continue;
        }
        let ours = created.iter().any(|c| c == agent.config_rel());
        match agent.remove(&root, ours) {
            Ok(Change::Unchanged) => {}
            Ok(Change::Deleted) => lines.push(format!(
                "  {:<7} hook removed; {} deleted (saiife created it)",
                agent.name(),
                agent.config_rel()
            )),
            Ok(_) => lines.push(format!(
                "  {:<7} hook removed from {}",
                agent.name(),
                agent.config_rel()
            )),
            Err(e) => {
                failed = true;
                let mut line = format!("  {:<7} FAILED: {e}", agent.name());
                let outside = e.outside_target().map(|p| p.display().to_string());
                // The earlier `init` for this agent failed (or an earlier
                // `--off` already knew it had): the hook may never have
                // been written.
                let init_failed = record
                    .as_ref()
                    .and_then(|r| r.hooks.get(agent.name()))
                    .is_some_and(|h| h.init_failed || (h.error.is_some() && !h.off_failed));
                if outside.is_some() && init_failed {
                    line.push_str(
                        "\n          saiife did not change that file. Its earlier `saiife init` \
                         failed, so the saiife hook may still be there: check it by hand and \
                         remove the saiife hook entry (the `saiife check` command) if it is.",
                    );
                } else if outside.is_some() {
                    line.push_str(
                        "\n          saiife did not change that file. To finish, remove the \
                         saiife hook entry (the `saiife check` command) from it by hand.",
                    );
                }
                lines.push(line);
                failed_agents.push((agent, e.to_string(), outside, init_failed));
            }
        }
    }

    let config_path = root.join(CONFIG_REL);
    if config_path.exists() && locked {
        lines.push(format!(
            "  config  {CONFIG_REL} kept (locked mode: it sets this project's packs)"
        ));
    } else if config_path.exists() && !failed_agents.is_empty() {
        lines.push(format!(
            "  config  {CONFIG_REL} kept (saiife is still on for the agent(s) above)"
        ));
    } else if config_path.exists() {
        let unchanged = record.as_ref().is_some_and(|r| {
            !r.config_written_sha256.is_empty()
                && config::read_config_bytes(&root)
                    .is_ok_and(|b| b.is_some_and(|b| sha256_hex(&b) == r.config_written_sha256))
        });
        if created.iter().any(|c| c == CONFIG_REL) && unchanged {
            match std::fs::remove_file(&config_path) {
                Ok(()) => lines.push(format!("  config  {CONFIG_REL} deleted")),
                Err(e) => {
                    failed = true;
                    lines.push(format!("  config  FAILED to delete {CONFIG_REL}: {e}"));
                }
            }
        } else {
            lines.push(format!(
                "  config  {CONFIG_REL} kept (saiife did not create it, or it was edited); \
                 delete it yourself if you no longer need it"
            ));
        }
    }
    // Directories saiife created, innermost first; only empty ones go.
    for rel in created.iter().rev() {
        let p = root.join(rel);
        if p.is_dir() {
            let _ = std::fs::remove_dir(&p);
        }
    }
    if !failed && !record_unreadable {
        if let Some(p) = &record_path {
            if let Err(e) = Integrity::delete(p) {
                failed = true;
                lines.push(format!("  integrity record FAILED: {e}"));
            }
        }
    } else if let (Some(mut rec), Some(p), true) = (
        record,
        &record_path,
        blocking_failed || !failed_agents.is_empty(),
    ) {
        if !blocking_failed {
            rec.claude_blocking = None;
        }
        // Partly off: keep the record for the agents still hooked, so
        // `status` warns about them and nothing else.
        rec.hooks = failed_agents
            .iter()
            .map(|(a, e, outside, init_failed)| {
                (
                    a.name().to_string(),
                    HookRecord {
                        file: a.config_rel().to_string(),
                        sha256: String::new(),
                        error: Some(e.clone()),
                        off_failed: true,
                        off_outside: outside.clone(),
                        init_failed: *init_failed,
                    },
                )
            })
            .collect();
        rec.created.retain(|rel| root.join(rel).exists());
        if let Err(e) = rec.save(p) {
            lines.push(format!("  integrity record FAILED: {e}"));
        }
    }

    let shown = crate::text::sanitize(&root.display().to_string());
    if failed {
        outln!("saiife could not be turned off completely for {shown}; see FAILED below");
    } else {
        outln!("saiife is off for {shown}");
    }
    if lines.is_empty() {
        outln!("  nothing to remove");
    }
    for l in &lines {
        outln!("{l}");
    }
    if locked {
        outln!("managed hooks stay (remove them with: sudo saiife system uninstall)");
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Why there is no path check; `failed`: it should be there.
struct NoPathCheck {
    failed: bool,
    text: String,
}

fn shown_or_empty(p: Option<PathBuf>) -> String {
    p.map(|p| p.display().to_string()).unwrap_or_default()
}

/// Writes Claude Code's path check into `dir`'s personal settings file.
fn write_path_check(dir: &Path) -> Result<(PathCheckRecord, Change), NoPathCheck> {
    let named = claude_path::this_saiife().filter(|p| claude_path::command(p).is_some());
    let Some(saiife) = named else {
        return Err(NoPathCheck {
            failed: false,
            text: format!("note: {}", crate::status_cmd::UNNAMEABLE),
        });
    };
    match claude_path::install(dir) {
        Ok(change) => Ok((
            PathCheckRecord {
                sha256: claude_path::expected_entry(),
                saiife: saiife.display().to_string(),
                home: shown_or_empty(saiife_win::profile::home_dir()),
                audit_dir: shown_or_empty(saiife_audit::store::default_dir()),
            },
            change,
        )),
        Err(e) => Err(NoPathCheck {
            failed: true,
            text: format!(
                "FAILED: the guard is on, but the check of which saiife PATH finds could not be added: {e}"
            ),
        }),
    }
}

/// Whether the Claude Code that `PATH` finds knows `PostToolUseFailure`. Not
/// found or no readable version: no (an older one would ignore the whole
/// personal settings file, blocking entry and all).
fn knows_failure_event() -> bool {
    saiife_agents::detect::which("claude")
        .and_then(|p| crate::status_cmd::version_line(&p))
        .and_then(|l| saiife_agents::claude_blocking::parse_version_output(&l))
        .is_some_and(|v| v >= claude::FAILURE_MIN_VERSION)
}

/// Remember what a write created: its new directories, then the file.
fn note_created(created: &mut Vec<String>, change: &Change, file: &str) {
    if let Change::Created { created_dirs } = change {
        for rel in created_dirs.iter().map(String::as_str).chain([file]) {
            if !created.iter().any(|c| c == rel) {
                created.push(rel.to_string());
            }
        }
    }
}

fn describe(change: &Change, updated: &str, unchanged: &str) -> String {
    match change {
        Change::Created { .. } => "created".into(),
        Change::Updated => updated.into(),
        Change::Unchanged => unchanged.into(),
        Change::Deleted => "deleted".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{locked_mode_with, Trust};
    use std::path::Path;

    /// A record that lists an agent, which would make `init` skip its project hook.
    const LISTED: &str = "[[agents]]\nagent = \"claude\"\nsha256 = \"ab\"\n";

    /// What the DACL check says decides, before the record is read.
    #[test]
    fn a_planted_installed_toml_cannot_silence_init() {
        let root = tempfile::tempdir().unwrap();
        // The layout's own spelling: a test on Windows has the Windows tree.
        let installed = saiife_system::Layout::under(root.path()).at(super::INSTALLED);
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::write(&installed, LISTED).unwrap();
        let on = || Some(root.path().to_path_buf());
        let with = |t: Trust| locked_mode_with(&move |_: &Path| t.clone(), on());
        assert_eq!(with(Trust::NotOurs("owned by me".into())), None);
        assert_eq!(with(Trust::Damaged("loose".into())), Some(Vec::new()));
        // A record that is trusted but unreadable is locked mode with no agent, as ever.
        std::fs::write(&installed, "not toml [").unwrap();
        assert_eq!(with(Trust::Trusted), Some(Vec::new()));
    }
}
